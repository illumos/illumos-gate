/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Oxide Computer Company
 */

/*
 * Deliver frames into RX buffers described by indirect descriptor tables
 * placed so that individual entries straddle a guest page boundary. The
 * Virtio specification doesn't specify any alignment requirement on an
 * indirect table, "the driver can store a table of indirect descriptors
 * anywhere in memory". Each frame must arrive intact in the buffers that
 * the split descriptors name.
 *
 * The RX ring is built by hand in guest memory and frames are injected
 * from the peered simnet.
 */

#include <stdio.h>
#include <stddef.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <libgen.h>
#include <errno.h>
#include <time.h>
#include <arpa/inet.h>

#include <sys/debug.h>
#include <sys/atomic.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/ethernet.h>
#include <sys/vmm.h>
#include <sys/viona_io.h>
#include <vmmapi.h>
#include <virtio_spec.h>

#include "common.h"
#include "in_guest.h"
#include "viona_suite.h"

/*
 * A legacy queue needs every part page aligned, and with 256 entries the
 * available ring starts on the page after the descriptor table.
 */
#define	RX_QSZ		256
#define	RX_RING_GPA	0x100000

/* Page boundaries around which each case places its table */
#define	TABLE_GPA	0x110000
#define	TABLE_STRIDE	0x2000

/* Buffers named by each case's table, and by the warmup head */
#define	BUF_GPA		0x140000
#define	BUF_STRIDE	0x1000
#define	WARMUP_BUF_GPA	0x180000

#define	MAP_LEN		(0x190000 - RX_RING_GPA)
CTASSERT(RX_RING_GPA + MAP_LEN <= MEM_LOC_PAGE_TABLE_2M);

/* Legacy virtio-net header, VIRTIO_NET_F_MRG_RXBUF not negotiated */
#define	VNET_HDR_SZ	10

#define	NENT		3
#define	HDR_OFF		0x000
#define	DATA1_OFF	0x100
#define	DATA1_LEN	32
#define	DATA2_OFF	0x200
#define	DATA2_LEN	2048
CTASSERT(DATA2_OFF + DATA2_LEN + 1 <= BUF_STRIDE);
CTASSERT(DATA1_LEN < ETHERMIN);

#define	FILL		0xa5
#define	TEST_ETHERTYPE	0x88b5
static const uint8_t test_magic[4] = { 'v', 'I', 'S', 't' };

#define	POLL_INTERVAL_NS	MSEC2NSEC(10)
#define	WARMUP_RETRY_NS		MSEC2NSEC(100)
#define	DELIVER_TIMEOUT_NS	SEC2NSEC(5)
#define	SETTLE_NS		MSEC2NSEC(250)

typedef struct straddle_case {
	const char	*sc_name;
	/* Offset of the table from its page boundary, possibly negative */
	int		sc_off;
	/* Table indices in chain order */
	uint16_t	sc_chain[NENT];
} straddle_case_t;

static const straddle_case_t cases[] = {
	{ "page aligned",			0,	{ 0, 1, 2 } },
	{ "first entry split 8/8",		-8,	{ 0, 1, 2 } },
	{ "first entry split 1/15",		-1,	{ 0, 1, 2 } },
	{ "first entry split 15/1",		-15,	{ 0, 1, 2 } },
	{ "middle entry split",			-24,	{ 0, 1, 2 } },
	{ "middle entry split, chain 0-2-1",	-24,	{ 0, 2, 1 } },
	{ "last entry split",			-40,	{ 0, 1, 2 } },
	{ "last entry split, chain 0-2-1",	-40,	{ 0, 2, 1 } },
};

static uint8_t *gbase;
static virtio_vq_desc_t *rx_desc;
static volatile virtio_vq_driver_t *rx_avail;
static volatile virtio_vq_device_t *rx_used;
static uint16_t next_avail;
static uint16_t last_used;

static dlpi_handle_t peer_dh;
static uint8_t peer_mac[ETHERADDRL];
static uint8_t viona_mac[ETHERADDRL];

static uint8_t *
gpa2hva(uint64_t gpa)
{
	VERIFY3U(gpa, >=, RX_RING_GPA);
	VERIFY3U(gpa, <, RX_RING_GPA + MAP_LEN);
	return (gbase + (gpa - RX_RING_GPA));
}

static void
build_frame(uint8_t frame[ETHERMIN], uint32_t seq)
{
	struct ether_header hdr = { 0 };

	(void) memset(frame, 0, ETHERMIN);
	(void) memcpy(&hdr.ether_dhost, viona_mac, ETHERADDRL);
	(void) memcpy(&hdr.ether_shost, peer_mac, ETHERADDRL);
	hdr.ether_type = htons(TEST_ETHERTYPE);
	(void) memcpy(frame, &hdr, sizeof (hdr));
	(void) memcpy(&frame[sizeof (hdr)], test_magic, sizeof (test_magic));
	(void) memcpy(&frame[sizeof (hdr) + sizeof (test_magic)], &seq,
	    sizeof (seq));
}

static void
send_frame(const uint8_t frame[ETHERMIN])
{
	int err = dlpi_send(peer_dh, NULL, 0, frame, ETHERMIN, NULL);

	if (err != DLPI_SUCCESS)
		test_fail_msg("dlpi_send failed: %s", dlpi_strerror(err));
}

static void
poll_delay(void)
{
	struct timespec ts = {
		.tv_sec = 0,
		.tv_nsec = POLL_INTERVAL_NS,
	};

	(void) nanosleep(&ts, NULL);
}

static void
post_head(uint16_t slot)
{
	rx_avail->vqdr_ring[next_avail & (RX_QSZ - 1)] = slot;
	next_avail++;
	membar_producer();
	rx_avail->vqdr_index = next_avail;
}

static bool
wait_used(hrtime_t timeout)
{
	const hrtime_t start = gethrtime();

	while (rx_used->vqde_index == last_used) {
		if (gethrtime() - start >= timeout)
			return (false);
		poll_delay();
	}
	membar_consumer();
	return (true);
}

static void
setup_rx_ring(int vfd)
{
	const size_t desc_sz = RX_QSZ * sizeof (virtio_vq_desc_t);
	const size_t avail_sz = sizeof (virtio_vq_driver_t) +
	    (RX_QSZ + 1) * sizeof (uint16_t);
	const size_t used_off = P2ROUNDUP(desc_sz + avail_sz,
	    VIRTIO_PAGE_SIZE);

	rx_desc = (virtio_vq_desc_t *)gbase;
	rx_avail = (volatile virtio_vq_driver_t *)(gbase + desc_sz);
	rx_used = (volatile virtio_vq_device_t *)(gbase + used_off);
	next_avail = 0;
	last_used = 0;

	vioc_ring_init_modern_t ring_ioc = {
		.rim_index = 0,
		.rim_qsize = RX_QSZ,
		.rim_qaddr_desc = RX_RING_GPA,
		.rim_qaddr_avail = RX_RING_GPA + desc_sz,
		.rim_qaddr_used = RX_RING_GPA + used_off,
	};
	if (ioctl(vfd, VNA_IOC_RING_INIT_MODERN, &ring_ioc) != 0)
		test_fail_errno(errno, "VNA_IOC_RING_INIT_MODERN");
	if (ioctl(vfd, VNA_IOC_RING_KICK, 0) != 0)
		test_fail_errno(errno, "VNA_IOC_RING_KICK");
}

/*
 * The ring worker starts asynchronously and drops frames until it is
 * running. Offer a single direct buffer and probe until a frame lands in it.
 * Probes which arrive after that find no buffer and are dropped, so the
 * indirect heads posted afterwards see only the frames sent for them.
 */
static void
warmup(void)
{
	const uint_t max_attempts = DELIVER_TIMEOUT_NS / WARMUP_RETRY_NS;
	uint8_t frame[ETHERMIN];
	bool delivered = false;

	rx_desc[0].vqd_addr = WARMUP_BUF_GPA;
	rx_desc[0].vqd_len = DATA2_LEN;
	rx_desc[0].vqd_flags = VIRTQ_DESC_F_WRITE;
	post_head(0);

	build_frame(frame, UINT32_MAX);
	for (uint_t i = 0; i < max_attempts && !delivered; i++) {
		send_frame(frame);
		delivered = wait_used(WARMUP_RETRY_NS);
	}
	if (!delivered)
		test_fail_msg("no traffic delivered to RX ring after warmup");

	const hrtime_t start = gethrtime();
	while (gethrtime() - start < SETTLE_NS)
		poll_delay();

	if (rx_used->vqde_index != 1) {
		test_fail_msg("warmup: expected 1 used entry, got %u",
		    rx_used->vqde_index);
	}
	last_used = 1;
}

static void
check_bytes(const char *name, const char *what, const uint8_t *got,
    const uint8_t *want, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (got[i] != want[i]) {
			test_fail_msg("%s: %s byte %zu is 0x%02x, expected "
			    "0x%02x", name, what, i, got[i], want[i]);
		}
	}
}

static void
run_case(uint16_t slot, uint_t idx)
{
	const straddle_case_t *sc = &cases[idx];
	const uint64_t table_gpa = TABLE_GPA + idx * TABLE_STRIDE + sc->sc_off;
	const uint64_t buf_gpa = BUF_GPA + idx * BUF_STRIDE;
	const uint32_t offs[NENT] = { HDR_OFF, DATA1_OFF, DATA2_OFF };
	const uint32_t lens[NENT] = { VNET_HDR_SZ, DATA1_LEN, DATA2_LEN };
	virtio_vq_desc_t table[NENT];
	uint8_t frame[ETHERMIN];
	uint8_t *buf = gpa2hva(buf_gpa);

	(void) memset(buf, FILL, BUF_STRIDE);
	(void) memset(gpa2hva(table_gpa - 64), FILL, sizeof (table) + 128);

	for (uint_t pos = 0; pos < NENT; pos++) {
		virtio_vq_desc_t *d = &table[sc->sc_chain[pos]];

		d->vqd_addr = buf_gpa + offs[pos];
		d->vqd_len = lens[pos];
		d->vqd_flags = VIRTQ_DESC_F_WRITE;
		d->vqd_next = 0;
		if (pos + 1 < NENT) {
			d->vqd_flags |= VIRTQ_DESC_F_NEXT;
			d->vqd_next = sc->sc_chain[pos + 1];
		}
	}
	(void) memcpy(gpa2hva(table_gpa), table, sizeof (table));

	rx_desc[slot].vqd_addr = table_gpa;
	rx_desc[slot].vqd_len = sizeof (table);
	rx_desc[slot].vqd_flags = VIRTQ_DESC_F_INDIRECT;
	rx_desc[slot].vqd_next = 0;
	post_head(slot);

	build_frame(frame, idx);
	send_frame(frame);

	if (!wait_used(DELIVER_TIMEOUT_NS)) {
		test_fail_msg("%s: table at 0x%lx, frame not delivered",
		    sc->sc_name, table_gpa);
	}

	const volatile virtio_vq_elem_t *elem =
	    &rx_used->vqde_ring[last_used & (RX_QSZ - 1)];
	const uint32_t id = elem->vqe_start;
	const uint32_t len = elem->vqe_len;

	last_used++;

	if (id != slot) {
		test_fail_msg("%s: used entry id %u, expected %u", sc->sc_name,
		    id, slot);
	}
	if (len != VNET_HDR_SZ + ETHERMIN) {
		test_fail_msg("%s: used entry len %u, expected %u",
		    sc->sc_name, len, VNET_HDR_SZ + ETHERMIN);
	}

	const uint8_t zero[VNET_HDR_SZ] = { 0 };
	const uint8_t fill[1] = { FILL };

	check_bytes(sc->sc_name, "header", buf + HDR_OFF, zero, VNET_HDR_SZ);
	check_bytes(sc->sc_name, "after header", buf + HDR_OFF + VNET_HDR_SZ,
	    fill, 1);
	check_bytes(sc->sc_name, "data1", buf + DATA1_OFF, frame, DATA1_LEN);
	check_bytes(sc->sc_name, "after data1", buf + DATA1_OFF + DATA1_LEN,
	    fill, 1);
	check_bytes(sc->sc_name, "data2", buf + DATA2_OFF, frame + DATA1_LEN,
	    ETHERMIN - DATA1_LEN);
	check_bytes(sc->sc_name, "after data2",
	    buf + DATA2_OFF + ETHERMIN - DATA1_LEN, fill, 1);

	(void) printf("%s: table at 0x%lx ok\n", sc->sc_name, table_gpa);
}

int
main(int argc, char *argv[])
{
	const char *suite_name = basename(argv[0]);
	struct vmctx *ctx;
	int err;

	ctx = test_initialize_plain(suite_name);
	if (ctx == NULL)
		test_fail_errno(errno, "could not open test VM");
	err = vm_setup_memory(ctx, MEM_TOTAL_SZ, VM_MMAP_ALL);
	if (err != 0)
		test_fail_errno(err, "could not set up VM memory");

	gbase = vm_map_gpa(ctx, RX_RING_GPA, MAP_LEN);
	if (gbase == NULL)
		test_fail_msg("could not map guest memory for RX ring");
	(void) memset(gbase, 0, MAP_LEN);

	int vfd = open_viona();
	if (vfd < 0)
		test_fail_errno(errno, "could not open viona device");

	datalink_id_t dlid;
	dladm_status_t dls = query_dlid(VIONA_TEST_IFACE_NAME, &dlid);
	if (dls != DLADM_STATUS_OK) {
		char errbuf[DLADM_STRSIZE];

		test_fail_msg("could not query datalink id for %s: %s",
		    VIONA_TEST_IFACE_NAME, dladm_status2str(dls, errbuf));
	}

	query_mac(VIONA_TEST_IFACE_NAME, viona_mac);
	create_link(vfd, ctx, dlid);

	uint64_t features = VIRTIO_F_RING_INDIRECT_DESC;
	if (ioctl(vfd, VNA_IOC_SET_FEATURES, &features) != 0)
		test_fail_errno(errno, "VNA_IOC_SET_FEATURES");

	setup_rx_ring(vfd);

	err = dlpi_open(VIONA_TEST_PEER_NAME, &peer_dh, DLPI_RAW);
	if (err != DLPI_SUCCESS) {
		test_fail_msg("could not open %s: %s", VIONA_TEST_PEER_NAME,
		    dlpi_strerror(err));
	}
	err = dlpi_bind(peer_dh, TEST_ETHERTYPE, NULL);
	if (err != DLPI_SUCCESS) {
		test_fail_msg("could not bind %s: %s", VIONA_TEST_PEER_NAME,
		    dlpi_strerror(err));
	}
	query_mac(VIONA_TEST_PEER_NAME, peer_mac);

	warmup();

	for (uint_t i = 0; i < ARRAY_SIZE(cases); i++)
		run_case(i + 1, i);

	dlpi_close(peer_dh);
	delete_link(vfd);

	test_pass();
	return (EXIT_SUCCESS);
}
