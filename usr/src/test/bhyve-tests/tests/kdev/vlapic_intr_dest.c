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
 * Check which vCPUs receive interrupts from MSIs (VM_LAPIC_MSI), the IOAPIC and
 * IPIs, for the various ways the destination may be encoded:
 *
 * - The legacy 8-bit destination ID, in MSI address bits 19:12, RTE bits 63:56
 *   or ICR bits 63:56 of an xAPIC.
 * - The 15-bit Extended Destination ID, adding bits 14:8 of the ID in address
 *   bits 11:5 (or RTE bits 55:49).
 * - The 32-bit destination ID in the ICR bits 63:32 of an x2APIC.
 *
 * Each target vLAPIC interprets a logical destination according to its own
 * mode, and a legacy destination of 0xff is a broadcast only to vLAPICs in
 * xAPIC mode: to an x2APIC it's APIC ID 255 or logical cluster 0, members
 * 0-7.  A broadcast with lowest priority delivery selects a single vCPU, except
 * for the physical broadcast destination, which is delivered as Fixed.
 *
 * Without an emulated IOMMU, an MSI or RTE in the remappable format is not
 * delivered at all.
 *
 * vCPUs are placed into the desired mode by importing vLAPIC state, which also
 * clears any pending interrupts between cases.  Delivery is then checked by
 * looking at the IRR of each vCPU.  Only the vCPUs sending IPIs ever run, with
 * interrupts disabled so that an IPI to themselves remains pending.
 */

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <errno.h>
#include <stdbool.h>
#include <strings.h>
#include <sys/sysmacros.h>

#include <sys/vmm.h>
#include <sys/vmm_dev.h>
#include <sys/vmm_data.h>
#include <vmmapi.h>

#include "in_guest.h"

#define	APICBASE_X2APIC		(1UL << 10)
#define	APICBASE_ENABLED	(1UL << 11)
#define	APICBASE_STATE_MASK	(APICBASE_ENABLED | APICBASE_X2APIC)

#define	APIC_SVR_ENABLE		(1U << 8)
#define	APIC_DFR_FLAT		0xffffffffU
#define	APIC_DFR_CLUSTER	0x0fffffffU

#define	MSI_ADDR_BASE		0xfee00000UL
#define	MSI_ADDR_LOG		(1UL << 2)
#define	MSI_ADDR_RH		(1UL << 3)
#define	MSI_ADDR_IF		(1UL << 4)
#define	MSI_DATA_LOWPRI		(1UL << 8)

#define	IOART_DESTLOG		(1UL << 11)
#define	IOART_DELLOPRI		(1UL << 8)
#define	IOART_INTMSET		(1UL << 16)
#define	IOART_INTFMT		(1UL << 48)

/* A fixed, edge-triggered IPI with no shorthand, to a logical destination */
#define	ICR_DESTLOG		(1U << 11)

#define	TEST_VECTOR		0x40
#define	TEST_PIN		4

/*
 * Test vCPU IDs covering:
 * - APIC ID of 255 (legacy broadcast ID in xAPIC or vCPU 255 in x2APIC)
 * - APIC IDs above 255 (requiring more than 8 bits of destination ID)
 * - x2APIC logical cluster 0 (vCPUs 0-2 & 8): vCPU 8 would not be
 *   addressable in xAPIC cluster mode.
 */
static const int vcpu_ids[] = { 0, 1, 2, 8, 255, 256, 257 };
#define	NVCPU	ARRAY_SIZE(vcpu_ids)

static struct vcpu *vcpus[NVCPU];

static uint_t
vcpu_index(int vcpuid)
{
	for (uint_t i = 0; i < NVCPU; i++) {
		if (vcpu_ids[i] == vcpuid) {
			return (i);
		}
	}
	test_fail_msg("vcpu%d is not one of the test vCPUs\n", vcpuid);
	/* NOTREACHED */
	return (0);
}

/*
 * Sets of vCPUs are bitmasks, indexed like vcpu_ids.  This is the set holding
 * just the vCPU with the given ID.
 */
static uint_t
vset(int vcpuid)
{
	return (1U << vcpu_index(vcpuid));
}

#define	V0	vset(0)
#define	V1	vset(1)
#define	V2	vset(2)
#define	V8	vset(8)
#define	V255	vset(255)
#define	V256	vset(256)
#define	V257	vset(257)
#define	VALL	((1U << NVCPU) - 1)

/*
 * The vCPUs which run the payload to send IPIs: in the mixed setups, vCPU 0
 * is in xAPIC mode and vCPU 1 in x2APIC mode.  Each needs its own stack, as
 * one is left paused partway through the payload while the other runs.
 */
struct sender {
	int		s_vcpuid;
	struct vcpu	*s_vcpu;
	struct vm_entry	s_entry;
	struct vm_exit	s_exit;
};

#define	SENDER_STACK_SIZE	0x10000

static struct sender sender0 = { .s_vcpuid = 0 };
static struct sender sender1 = { .s_vcpuid = 1 };

/* How each vCPU's vLAPIC should be configured for a set of cases */
enum setup_mode {
	SM_X2APIC,	/* all vCPUs in x2APIC mode */
	SM_XAPIC,	/* all vCPUs in xAPIC mode */
	SM_MIXED,	/* vCPU 0 in xAPIC mode, the rest in x2APIC mode */
};

struct lapic_setup {
	const char	*ls_desc;
	enum setup_mode	ls_mode;
	/* LDR in xAPIC mode for each vCPU (indexed like vcpu_ids) */
	uint32_t	ls_ldr[NVCPU];
	uint32_t	ls_dfr;
};

static int vmfd;
static const struct lapic_setup *cur_setup;

static void
lapic_xfer(int vcpuid, struct vdi_lapic_v1 *lapic, bool write)
{
	struct vm_data_xfer xfer = {
		.vdx_vcpuid = vcpuid,
		.vdx_class = VDC_LAPIC,
		.vdx_version = 1,
		.vdx_len = sizeof (*lapic),
		.vdx_data = lapic,
	};

	if (ioctl(vmfd, write ? VM_DATA_WRITE : VM_DATA_READ, &xfer) != 0) {
		test_fail_msg("VM_DATA_%s of vcpu%d lapic failed: %s\n",
		    write ? "WRITE" : "READ", vcpuid, strerror(errno));
	}
}

static void
ioapic_xfer(struct vdi_ioapic_v1 *ioapic, bool write)
{
	struct vm_data_xfer xfer = {
		.vdx_vcpuid = -1,
		.vdx_class = VDC_IOAPIC,
		.vdx_version = 1,
		.vdx_len = sizeof (*ioapic),
		.vdx_data = ioapic,
	};

	if (ioctl(vmfd, write ? VM_DATA_WRITE : VM_DATA_READ, &xfer) != 0) {
		test_fail_msg("VM_DATA_%s of ioapic failed: %s\n",
		    write ? "WRITE" : "READ", strerror(errno));
	}
}

/*
 * (Re-)apply the current setup to every vCPU, which also clears any pending or
 * in-service interrupts.
 */
static void
apply_setup(void)
{
	const struct lapic_setup *s = cur_setup;

	for (uint_t i = 0; i < NVCPU; i++) {
		const int vcpuid = vcpu_ids[i];
		const bool x2apic = s->ls_mode == SM_X2APIC ||
		    (s->ls_mode == SM_MIXED && vcpuid != 0);
		struct vdi_lapic_v1 lapic;

		lapic_xfer(vcpuid, &lapic, false);
		lapic.vl_msr_apicbase =
		    (lapic.vl_msr_apicbase & ~APICBASE_STATE_MASK) |
		    APICBASE_ENABLED | (x2apic ? APICBASE_X2APIC : 0);
		/*
		 * The xAPIC ID only holds the low 8 bits of the vCPU ID, which
		 * the import must accept.
		 */
		lapic.vl_lapic.vlp_id = x2apic ?
		    (uint32_t)vcpuid : ((uint32_t)vcpuid & 0xff) << 24;
		lapic.vl_lapic.vlp_svr = APIC_SVR_ENABLE | 0xff;
		lapic.vl_lapic.vlp_tpr = 0;
		/* Ignored (and generated from the ID) in x2APIC mode */
		lapic.vl_lapic.vlp_ldr = x2apic ? 0 : s->ls_ldr[i];
		lapic.vl_lapic.vlp_dfr = s->ls_dfr;
		bzero(lapic.vl_lapic.vlp_isr, sizeof (lapic.vl_lapic.vlp_isr));
		bzero(lapic.vl_lapic.vlp_tmr, sizeof (lapic.vl_lapic.vlp_tmr));
		bzero(lapic.vl_lapic.vlp_irr, sizeof (lapic.vl_lapic.vlp_irr));
		lapic_xfer(vcpuid, &lapic, true);

		lapic_xfer(vcpuid, &lapic, false);
		const uint32_t exp_id = x2apic ?
		    (uint32_t)vcpuid : ((uint32_t)vcpuid & 0xff) << 24;
		if (lapic.vl_lapic.vlp_id != exp_id) {
			test_fail_msg("%s: vcpu%d has ID 0x%x != 0x%x\n",
			    s->ls_desc, vcpuid, lapic.vl_lapic.vlp_id, exp_id);
		}
	}
}

/* Bitmask (indexed as vcpu_ids) of vCPUs with TEST_VECTOR pending */
static uint_t
pending_vcpus(void)
{
	uint_t pending = 0;

	for (uint_t i = 0; i < NVCPU; i++) {
		struct vdi_lapic_v1 lapic;

		lapic_xfer(vcpu_ids[i], &lapic, false);
		if ((lapic.vl_lapic.vlp_irr[TEST_VECTOR / 32] &
		    (1U << (TEST_VECTOR % 32))) != 0) {
			pending |= 1U << i;
		}
	}
	return (pending);
}

static void
print_vcpus(FILE *fp, uint_t mask)
{
	const char *sep = "";

	(void) fprintf(fp, "{");
	for (uint_t i = 0; i < NVCPU; i++) {
		if ((mask & (1U << i)) != 0) {
			(void) fprintf(fp, "%s%d", sep, vcpu_ids[i]);
			sep = ", ";
		}
	}
	(void) fprintf(fp, "}");
}

/*
 * Check the vCPUs the interrupt was delivered to.  With 'one_of', it should
 * have been delivered to exactly one of the 'expected' vCPUs (i.e., with lowest
 * priority delivery) otherwise, to exactly the 'expected' vCPUs.
 */
static void
check_delivery(const char *desc, uint_t expected, bool one_of)
{
	const uint_t pending = pending_vcpus();
	bool ok;

	if (one_of) {
		ok = (pending & ~expected) == 0 && pending != 0 &&
		    (pending & (pending - 1)) == 0;
	} else {
		ok = pending == expected;
	}

	if (!ok) {
		(void) fprintf(stderr, "%s: %s: delivered to ",
		    cur_setup->ls_desc, desc);
		print_vcpus(stderr, pending);
		(void) fprintf(stderr, ", expected %s",
		    one_of ? "one of " : "");
		print_vcpus(stderr, expected);
		(void) fprintf(stderr, "\n");
		test_fail();
	}
}

static void
test_msi(const char *desc, uint64_t addr, uint64_t data, uint_t expected,
    bool one_of, struct vmctx *ctx)
{
	apply_setup();
	if (vm_lapic_msi(ctx, addr, data | TEST_VECTOR) != 0) {
		test_fail_msg("%s: VM_LAPIC_MSI (addr 0x%lx) failed: %s\n",
		    desc, addr, strerror(errno));
	}
	check_delivery(desc, expected, one_of);
}

static void
test_msi_rejected(const char *desc, uint64_t addr, struct vmctx *ctx)
{
	apply_setup();
	if (vm_lapic_msi(ctx, addr, TEST_VECTOR) == 0) {
		test_fail_msg("%s: VM_LAPIC_MSI (addr 0x%lx) unexpectedly "
		    "succeeded\n", desc, addr);
	}
	check_delivery(desc, 0, false);
}

static void
test_ioapic(const char *desc, uint64_t rte, uint_t expected, bool one_of,
    struct vmctx *ctx)
{
	struct vdi_ioapic_v1 ioapic;

	apply_setup();

	/* Edge-triggered, active-high and unmasked */
	ioapic_xfer(&ioapic, false);
	ioapic.vi_pin_reg[TEST_PIN] = rte | TEST_VECTOR;
	ioapic.vi_pin_level[TEST_PIN] = 0;
	ioapic_xfer(&ioapic, true);

	if (vm_ioapic_pulse_irq(ctx, TEST_PIN) != 0) {
		test_fail_msg("%s: could not pulse IOAPIC pin %d: %s\n", desc,
		    TEST_PIN, strerror(errno));
	}
	check_delivery(desc, expected, one_of);

	ioapic_xfer(&ioapic, false);
	ioapic.vi_pin_reg[TEST_PIN] = IOART_INTMSET;
	ioapic_xfer(&ioapic, true);
}

/*
 * Have the sender vCPU send an IPI of TEST_VECTOR, with the low half of ICR
 * otherwise given by 'icr_lo', to 'dest'.  Once sent, the vCPU is left paused.
 */
static void
send_ipi(struct vmctx *ctx, struct sender *s, uint32_t icr_lo, uint32_t dest)
{
	for (;;) {
		const enum vm_exit_kind kind =
		    test_run_vcpu(s->s_vcpu, &s->s_entry, &s->s_exit);

		switch (kind) {
		case VEK_REENTR:
			break;
		case VEK_TEST_MSG:
			test_msg_print(ctx);
			break;
		case VEK_TEST_FAIL:
			test_fail();
			break;
		case VEK_UNHANDLED:
			if (vexit_match_inout(&s->s_exit, true,
			    IOP_TEST_PARAM0, 4, NULL)) {
				ventry_fulfill_inout(&s->s_exit, &s->s_entry,
				    icr_lo | TEST_VECTOR);
			} else if (vexit_match_inout(&s->s_exit, true,
			    IOP_TEST_PARAM1, 4, NULL)) {
				ventry_fulfill_inout(&s->s_exit, &s->s_entry,
				    dest);
			} else if (vexit_match_inout(&s->s_exit, false,
			    IOP_TEST_VALUE, 4, NULL)) {
				ventry_fulfill_inout(&s->s_exit, &s->s_entry,
				    0);
				return;
			} else {
				test_fail_vmexit(&s->s_exit);
			}
			break;
		default:
			test_fail_vmexit(&s->s_exit);
			break;
		}
	}
}

static void
test_ipi(const char *desc, struct sender *s, uint32_t dest, bool logical,
    uint_t expected, struct vmctx *ctx)
{
	char ipi_desc[80];

	(void) snprintf(ipi_desc, sizeof (ipi_desc), "IPI from vcpu%d %s",
	    s->s_vcpuid, desc);

	apply_setup();
	send_ipi(ctx, s, logical ? ICR_DESTLOG : 0, dest);
	check_delivery(ipi_desc, expected, false);
}

/* An MSI address for an 8-bit destination ID in physical mode */
static uint64_t
msi_phys(uint8_t dest)
{
	return (MSI_ADDR_BASE | ((uint64_t)dest << 12));
}

/* An MSI address for a 15-bit Extended Destination ID */
static uint64_t
msi_ext(uint16_t dest, bool logical)
{
	return (MSI_ADDR_BASE | ((uint64_t)(dest & 0xff) << 12) |
	    ((uint64_t)((dest >> 8) & 0x7f) << 5) |
	    (logical ? (MSI_ADDR_LOG | MSI_ADDR_RH) : 0));
}

/* An IOAPIC RTE (sans vector) with a 15-bit Extended Destination ID */
static uint64_t
rte_ext(uint16_t dest, bool logical, bool lowpri)
{
	return (((uint64_t)(dest & 0xff) << 56) |
	    ((uint64_t)((dest >> 8) & 0x7f) << 49) |
	    (logical ? IOART_DESTLOG : 0) |
	    (lowpri ? IOART_DELLOPRI : 0));
}

static uint32_t
xapic_cluster_ldr(uint8_t cluster, uint8_t bits)
{
	return ((uint32_t)((cluster << 4) | (bits & 0xf)) << 24);
}

static const struct lapic_setup setup_x2apic = {
	.ls_desc = "x2APIC",
	.ls_mode = SM_X2APIC,
	.ls_dfr = APIC_DFR_FLAT,
};

static const struct lapic_setup setup_xapic_flat = {
	.ls_desc = "xAPIC flat",
	.ls_mode = SM_XAPIC,
	/* vCPUs 0, 1, 2 get logical IDs 0x01, 0x02, 0x04 */
	.ls_ldr = { 0x01 << 24, 0x02 << 24, 0x04 << 24 },
	.ls_dfr = APIC_DFR_FLAT,
};

static const struct lapic_setup setup_xapic_cluster = {
	.ls_desc = "xAPIC cluster",
	.ls_mode = SM_XAPIC,
	.ls_dfr = APIC_DFR_CLUSTER,
};

static const struct lapic_setup setup_mixed = {
	.ls_desc = "mixed",
	/*
	 * vCPU 0 is left in xAPIC mode, with no logical ID, so that it can
	 * only receive a logical interrupt as a broadcast.
	 */
	.ls_mode = SM_MIXED,
	.ls_dfr = APIC_DFR_FLAT,
};

static const struct lapic_setup setup_mixed_ldr = {
	.ls_desc = "mixed with LDR",
	/*
	 * As above, but vCPU 0 has flat logical ID 0x04: the same bit as vCPU
	 * 2's x2APIC logical ID (cluster 0, member 2).
	 */
	.ls_mode = SM_MIXED,
	.ls_ldr = { 0x04 << 24 },
	.ls_dfr = APIC_DFR_FLAT,
};

static void
run_x2apic(struct vmctx *ctx)
{
	cur_setup = &setup_x2apic;

	/* Physical destinations, in each encoding */
	test_msi("legacy phys 1", msi_phys(1), 0, V1, false, ctx);
	test_msi("ext phys 256", msi_ext(256, false), 0, V256, false, ctx);
	test_msi("ext phys 257", msi_ext(257, false), 0, V257, false, ctx);

	/*
	 * Physical destinations with no such vCPU (vCPU 511 is never created,
	 * and 0x7fff is beyond any VM's limit).  Neither may be truncated to
	 * fewer bits (selecting vCPU 255), nor be treated as a broadcast for
	 * having 0xff in its low 8 bits.
	 */
	test_msi("ext phys 0x1ff", msi_ext(0x1ff, false), 0, 0, false, ctx);
	test_msi("ext phys 0x7fff", msi_ext(0x7fff, false), 0, 0, false, ctx);

	/*
	 * Logical destinations are x2APIC logical IDs: cluster in bits 31:16,
	 * member bitmap in 15:0.
	 */
	test_msi("ext logical 0x0105", msi_ext(0x0105, true), 0, V0 | V2 | V8,
	    false, ctx);

	/*
	 * A legacy destination of 0xff is not a broadcast to an x2APIC: it is
	 * APIC ID 255, or cluster 0 members 0-7.
	 */
	test_msi("legacy phys 0xff", msi_phys(0xff), 0, V255, false, ctx);
	test_msi("legacy logical 0xff", msi_ext(0xff, true), 0, V0 | V1 | V2,
	    false, ctx);

	/* The same, via the IOAPIC */
	test_ioapic("ioapic ext phys 256", rte_ext(256, false, false), V256,
	    false, ctx);
	test_ioapic("ioapic ext phys 0x1ff", rte_ext(0x1ff, false, false), 0,
	    false, ctx);
	test_ioapic("ioapic ext logical 0x0105", rte_ext(0x0105, true, false),
	    V0 | V2 | V8, false, ctx);
	test_ioapic("ioapic legacy phys 0xff", rte_ext(0xff, false, false),
	    V255, false, ctx);
	test_ioapic("ioapic logical lowpri 0x03", rte_ext(0x03, true, true),
	    V0 | V1, true, ctx);

	/*
	 * We don't emulate an IOMMU, so remappable-format MSI or RTEs are
	 * rejected and not delivered anywhere.
	 */
	test_msi_rejected("remappable phys 1", msi_phys(1) | MSI_ADDR_IF, ctx);
	test_ioapic("ioapic remappable phys 1",
	    rte_ext(1, false, false) | IOART_INTFMT, 0, false, ctx);

	/*
	 * An IPI from an x2APIC carries a 32-bit destination, for which only
	 * 0xffffffff is a broadcast (including to the sender itself).
	 */
	test_ipi("phys 1", &sender0, 1, false, V1, ctx);
	test_ipi("phys 256", &sender0, 256, false, V256, ctx);
	test_ipi("phys 0xff", &sender0, 0xff, false, V255, ctx);
	test_ipi("phys 0x80000001", &sender0, 0x80000001, false, 0, ctx);
	test_ipi("phys 0xffffffff", &sender0, 0xffffffff, false, VALL, ctx);
	test_ipi("logical 0xff", &sender0, 0xff, true, V0 | V1 | V2, ctx);
	test_ipi("logical 0x0105", &sender0, 0x0105, true, V0 | V2 | V8, ctx);
	test_ipi("logical 0x100003", &sender0, 0x100003, true, V256 | V257,
	    ctx);
}

static void
run_xapic(struct vmctx *ctx)
{
	cur_setup = &setup_xapic_flat;

	/* A legacy destination of 0xff is a broadcast to xAPICs */
	test_msi("legacy phys 0xff", msi_phys(0xff), 0, VALL, false, ctx);
	test_msi("legacy phys lowpri 0xff", msi_phys(0xff), MSI_DATA_LOWPRI,
	    VALL, false, ctx);
	test_msi("legacy logical lowpri 0xff", msi_ext(0xff, true),
	    MSI_DATA_LOWPRI, VALL, true, ctx);
	test_ioapic("ioapic legacy phys 0xff", rte_ext(0xff, false, false),
	    VALL, false, ctx);
	test_ipi("phys 0xff", &sender0, 0xff, false, VALL, ctx);

	/* ... but not with Extended Destination ID bits set */
	test_msi("ext phys 0x1ff", msi_ext(0x1ff, false), 0, 0, false, ctx);

	test_msi("legacy phys 2", msi_phys(2), 0, V2, false, ctx);
	test_msi("flat logical 0x06", msi_ext(0x06, true), 0, V1 | V2, false,
	    ctx);
	test_msi("flat logical lowpri 0x06", msi_ext(0x06, true),
	    MSI_DATA_LOWPRI, V1 | V2, true, ctx);
	test_ipi("phys 2", &sender0, 2, false, V2, ctx);
	test_ipi("flat logical 0x06", &sender0, 0x06, true, V1 | V2, ctx);

	/* vCPUs 0 and 1 in cluster 0, vCPU 2 in cluster 1 */
	struct lapic_setup cluster = setup_xapic_cluster;
	cluster.ls_ldr[0] = xapic_cluster_ldr(0, 0x1);
	cluster.ls_ldr[1] = xapic_cluster_ldr(0, 0x2);
	cluster.ls_ldr[2] = xapic_cluster_ldr(1, 0x1);
	cur_setup = &cluster;

	test_msi("cluster logical 0x03", msi_ext(0x03, true), 0, V0 | V1, false,
	    ctx);
	test_msi("cluster logical 0x11", msi_ext(0x11, true), 0, V2, false,
	    ctx);
	test_ipi("cluster logical 0x11", &sender0, 0x11, true, V2, ctx);
}

static void
run_mixed(struct vmctx *ctx)
{
	cur_setup = &setup_mixed;

	/*
	 * A legacy destination of 0xff is a broadcast only to vCPU 0 (in
	 * xAPIC mode), and otherwise APIC ID 255 or cluster 0 members 0-7.
	 */
	test_msi("legacy phys 0xff", msi_phys(0xff), 0, V0 | V255, false, ctx);
	test_msi("legacy logical 0xff", msi_ext(0xff, true), 0, V0 | V1 | V2,
	    false, ctx);
	test_msi("legacy phys lowpri 0xff", msi_phys(0xff), MSI_DATA_LOWPRI,
	    V0 | V255, false, ctx);
	test_msi("legacy logical lowpri 0xff", msi_ext(0xff, true),
	    MSI_DATA_LOWPRI, V0 | V1 | V2, true, ctx);

	/*
	 * An IPI to 0xff from vCPU 0 (in xAPIC mode) is likewise a broadcast
	 * only to itself, and otherwise APIC ID 255 or cluster 0 members 0-7.
	 * From vCPU 1 (in x2APIC mode), 0xff is only APIC ID 255, and
	 * 0xffffffff is a broadcast to every vCPU.
	 */
	test_ipi("phys 0xff", &sender0, 0xff, false, V0 | V255, ctx);
	test_ipi("logical 0xff", &sender0, 0xff, true, V0 | V1 | V2, ctx);
	test_ipi("phys 0xff", &sender1, 0xff, false, V255, ctx);
	test_ipi("phys 0xffffffff", &sender1, 0xffffffff, false, VALL, ctx);

	/*
	 * Each vCPU interprets a logical destination according to its own
	 * mode, whichever vCPU sent it: 0x04 is flat logical ID 0x04 to vCPU 0
	 * (in xAPIC mode), and cluster 0 member 2 to the rest.
	 */
	cur_setup = &setup_mixed_ldr;
	test_msi("legacy logical 0x04", msi_ext(0x04, true), 0, V0 | V2, false,
	    ctx);
	test_ioapic("ioapic legacy logical 0x04", rte_ext(0x04, true, false),
	    V0 | V2, false, ctx);
	test_ipi("logical 0x04", &sender0, 0x04, true, V0 | V2, ctx);
	test_ipi("logical 0x04", &sender1, 0x04, true, V0 | V2, ctx);
}

static void
setup_sender(struct sender *s, uint64_t rsp)
{
	s->s_vcpu = vcpus[vcpu_index(s->s_vcpuid)];

	if (test_setup_vcpu(s->s_vcpu, MEM_LOC_PAYLOAD, rsp) != 0) {
		test_fail_msg("could not initialize sender vcpu%d: %s\n",
		    s->s_vcpuid, strerror(errno));
	}
}

int
main(int argc, char *argv[])
{
	const char *suite_name = basename(argv[0]);
	uint16_t sockets, cores, threads, maxcpus;
	struct vmctx *ctx;
	int max_vcpuid = 0;

	ctx = test_initialize(suite_name);
	vmfd = vm_get_device_fd(ctx);

	if (vm_get_topology(ctx, &sockets, &cores, &threads, &maxcpus) != 0)
		test_fail_errno(errno, "could not query vm_get_topology()");

	for (uint_t i = 0; i < NVCPU; i++)
		max_vcpuid = MAX(max_vcpuid, vcpu_ids[i]);

	if (maxcpus <= max_vcpuid) {
		test_skip_msg("test requires vcpu%d but VMs are limited to %u "
		    "vCPUs (see vmm_maxcpus)\n", max_vcpuid, maxcpus);
	}

	for (uint_t i = 0; i < NVCPU; i++) {
		struct vcpu *vcpu;

		if ((vcpu = vm_vcpu_open(ctx, vcpu_ids[i])) == NULL) {
			test_fail_msg("could not open vcpu%d: %s\n",
			    vcpu_ids[i], strerror(errno));
		}
		if (vm_activate_cpu(vcpu) != 0) {
			test_fail_msg("could not activate vcpu%d: %s\n",
			    vcpu_ids[i], strerror(errno));
		}
		if (vm_set_x2apic_state(vcpu, X2APIC_ENABLED) != 0) {
			test_fail_msg("could not enable x2APIC on vcpu%d: %s\n",
			    vcpu_ids[i], strerror(errno));
		}
		vcpus[i] = vcpu;
	}

	setup_sender(&sender0, MEM_LOC_STACK);
	setup_sender(&sender1, MEM_LOC_STACK - SENDER_STACK_SIZE);

	run_x2apic(ctx);
	run_xapic(ctx);
	run_mixed(ctx);

	test_pass();
}
