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
 * Verifies the legacy CPUID emulation correctly reports a VM's topology for
 * vCPU IDs (APIC IDs) above 255.  The legacy 8-bit fields must saturate or
 * truncate as appropriate.  Extended topology leaves 1Fh (Intel) and
 * 8000_0026h (AMD) should not report the host's topology and must be zeroed.
 */

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <libgen.h>
#include <err.h>

#include <sys/sysmacros.h>
#include <sys/vmm.h>
#include <sys/vmm_dev.h>
#include <vmmapi.h>
#include <x86/specialreg.h>

#include "common.h"

#define	SOCKETS		1
#define	CORES		150
#define	THREADS		2
#define	LPROC		(CORES * THREADS)
#define	NVCPU		(SOCKETS * LPROC)

#define	SMT_SHIFT	1	/* ceil(log2(THREADS)) */
#define	PKG_SHIFT	9	/* ceil(log2(LPROC)) */

static const uint32_t vcpu_ids[] = { 0, 1, 2, 254, 255, 256, NVCPU - 1 };

static int vmfd;

static void
legacy_cpuid(int vcpuid, uint32_t leaf, uint32_t subleaf, uint32_t regs[4])
{
	struct vm_legacy_cpuid vlc = {
		.vlc_vcpuid = vcpuid,
		.vlc_eax = leaf,
		.vlc_ecx = subleaf,
	};

	if (ioctl(vmfd, VM_LEGACY_CPUID, &vlc) != 0) {
		err(EXIT_FAILURE, "VM_LEGACY_CPUID(%#x, %#x) on vcpu %d",
		    leaf, subleaf, vcpuid);
	}
	regs[0] = vlc.vlc_eax;
	regs[1] = vlc.vlc_ebx;
	regs[2] = vlc.vlc_ecx;
	regs[3] = vlc.vlc_edx;
}

static void
check_field(int vcpuid, uint32_t leaf, uint32_t subleaf, const char *field,
    uint32_t got, uint32_t want)
{
	if (got == want)
		return;

	errx(EXIT_FAILURE, "vcpu %d leaf %#x.%u: %s is %#x, want %#x",
	    vcpuid, leaf, subleaf, field, got, want);
}

/*
 * Leaf 0Bh has two levels: the threads in a core, and then the whole socket.
 */
static void
check_leaf_Bh_topo(int vcpuid, uint32_t leaf)
{
	static const uint_t types[] = { 1, 2 };
	uint32_t regs[4];

	for (uint_t sub = 0; sub <= ARRAY_SIZE(types); sub++) {
		uint32_t want[4] = { 0, 0, sub, 0 };

		legacy_cpuid(vcpuid, leaf, sub, regs);
		if (sub < ARRAY_SIZE(types)) {
			want[0] = (sub == 0) ? SMT_SHIFT : PKG_SHIFT;
			want[1] = (sub == 0) ? THREADS : LPROC;
			want[2] |= (types[sub] << 8);
			want[3] = vcpuid;
		}

		if (memcmp(regs, want, sizeof (regs)) != 0) {
			errx(EXIT_FAILURE, "vcpu %d leaf %#x.%u: "
			    "got %#08x %#08x %#08x %#08x, "
			    "want %#08x %#08x %#08x %#08x",
			    vcpuid, leaf, sub,
			    regs[0], regs[1], regs[2], regs[3],
			    want[0], want[1], want[2], want[3]);
		}
	}
}

/*
 * Leaves 1Fh (Intel) and 8000_0026h (AMD) report no levels at all, rather than
 * the host's topology, so that a guest falls back to leaf 0Bh.
 */
static void
check_no_levels(int vcpuid, uint32_t leaf)
{
	static const uint32_t all_zeros[4] = { 0 };
	uint32_t regs[4];

	legacy_cpuid(vcpuid, leaf, 0, regs);
	if (memcmp(regs, all_zeros, sizeof (regs)) != 0) {
		errx(EXIT_FAILURE, "vcpu %d leaf %#x: "
		    "got %08x %08x %08x %08x, want 0 0 0 0",
		    vcpuid, leaf, regs[0], regs[1], regs[2], regs[3]);
	}
}

int
main(int argc, char *argv[])
{
	const char *suite_name = basename(argv[0]);
	struct vmctx *ctx;
	uint32_t host[4], regs[4];
	uint32_t std_max, ext_max;
	uint16_t sockets, cores, threads, maxcpus;
	uint_t family;
	bool amd, intel, topoext;

	ctx = create_test_vm(suite_name);
	if (ctx == NULL)
		err(EXIT_FAILURE, "could not open test VM");
	vmfd = vm_get_device_fd(ctx);

	if (vm_get_topology(ctx, &sockets, &cores, &threads, &maxcpus) != 0)
		err(EXIT_FAILURE, "could not query vm_get_topology()");
	if (maxcpus < NVCPU) {
		(void) fprintf(stderr, "test requires %d vCPUs but VMs are "
		    "limited to %d (see vmm_maxcpus)\n", NVCPU, maxcpus);
		(void) printf("%s\tSKIP\n", suite_name);
		vm_destroy(ctx);
		return (EXIT_SKIP);
	}

	if (vm_set_topology(ctx, SOCKETS, CORES, THREADS, 0) != 0) {
		err(EXIT_FAILURE, "could not set a topology of %u sockets, "
		    "%u cores and %u threads", SOCKETS, CORES, THREADS);
	}

	amd = cpu_vendor_amd();
	intel = cpu_vendor_intel();

	cpuid_count(0, 0, host);
	std_max = host[0];

	cpuid_count(1, 0, host);
	family = CPUID_TO_FAMILY(host[0]);

	cpuid_count(0x80000000, 0, host);
	ext_max = host[0];

	legacy_cpuid(0, 0x80000001, 0, regs);
	topoext = amd && (regs[2] & AMDID2_TOPOLOGY) != 0;

	for (uint_t i = 0; i < ARRAY_SIZE(vcpu_ids); i++) {
		const uint32_t id = vcpu_ids[i];

		/*
		 * Leaf 1 has only the low 8 bits of the APIC ID, and an 8-bit
		 * logical processor count which saturates.
		 */
		legacy_cpuid(id, 1, 0, regs);
		check_field(id, 1, 0, "EBX[31:24] (8-bit APIC ID)",
		    regs[1] >> 24, id & 0xff);
		check_field(id, 1, 0, "EBX[23:16] (logical CPUs)",
		    (regs[1] >> 16) & 0xff, MIN(LPROC, 0xff));

		/* Intel's deterministic cache parameters. */
		if (intel && std_max >= 4) {
			for (uint32_t sub = 0; ; sub++) {
				uint_t level;
				uint32_t sharing;

				legacy_cpuid(id, 4, sub, regs);
				if ((regs[0] & 0x1f) == 0)
					break;

				level = (regs[0] >> 5) & 0x7;
				sharing = (regs[0] >> 14) & 0xfff;

				check_field(id, 4, sub, "EAX[31:26] (cores)",
				    regs[0] >> 26, MIN(CORES - 1, 0x3f));

				if (level < 3)
					check_field(id, 4, sub,
					    "EAX[25:14] (L1/L2 sharing)",
					    sharing, MIN(THREADS - 1, 0xfff));
				else
					check_field(id, 4, sub,
					    "EAX[25:14] (L3 sharing)",
					    sharing, MIN(LPROC - 1, 0xfff));
			}
		}

		if (std_max >= 0xb)
			check_leaf_Bh_topo(id, 0xb);
		if (intel && std_max >= 0x1f)
			check_no_levels(id, 0x1f);
		if (amd && ext_max >= 0x80000026)
			check_no_levels(id, 0x80000026);

		if (family >= 0x16 && topoext) {
			legacy_cpuid(id, 0x8000001e, 0, regs);
			check_field(id, 0x8000001e, 0, "EAX (32-bit APIC ID)",
			    regs[0], id);
			check_field(id, 0x8000001e, 0, "EBX[15:0] (Core ID)",
			    regs[1] & 0xffff,
			    ((THREADS - 1) << 8) | ((id >> SMT_SHIFT) & 0xff));
			/*
			 * bhyve does not support more than one node (die) per
			 * socket and always leaves this zeroed.
			 *
			 * ECX[7:0]  = Node ID = 0
			 * ECX[10:8] = NodesPerProcessor - 1 = 0
			 */
			check_field(id, 0x8000001e, 0, "ECX (Node Info)",
			    regs[2], 0);
		}
	}

	vm_destroy(ctx);
	(void) printf("%s\tPASS\n", suite_name);
	return (EXIT_SUCCESS);
}
