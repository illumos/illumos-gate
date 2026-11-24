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
 * Send IPIs on behalf of the host.
 *
 * The harness provides the low half of ICR and a destination via reads of
 * IOP_TEST_PARAM0/1, respectively.  The IPI is then sent according to the
 * current mode (which may change between iterations).  A write to
 * IOP_TEST_VALUE signals the host to check where the IPI was delivered.
 */

#include "payload_common.h"
#include "payload_utils.h"
#include "test_defs.h"

#define	MSR_APICBASE		0x1b
#define	MSR_X2APIC_ICR		0x830

#define	APICBASE_X2APIC		(1UL << 10)

#define	XAPIC_OFFSET_ICR_LO	0x300
#define	XAPIC_OFFSET_ICR_HI	0x310

static void
xapic_write(uint_t offset, uint32_t val)
{
	volatile uint32_t *reg =
	    (volatile uint32_t *)(MMIO_LAPIC_BASE + offset);

	*reg = val;
}

void
start(void)
{
	idt_init();

	for (;;) {
		const uint32_t icr_lo = inl(IOP_TEST_PARAM0);
		const uint32_t dest = inl(IOP_TEST_PARAM1);

		if ((rdmsr(MSR_APICBASE) & APICBASE_X2APIC) != 0) {
			wrmsr(MSR_X2APIC_ICR, ((uint64_t)dest << 32) | icr_lo);
		} else {
			xapic_write(XAPIC_OFFSET_ICR_HI, dest << 24);
			xapic_write(XAPIC_OFFSET_ICR_LO, icr_lo);
		}

		outl(IOP_TEST_VALUE, 0);
	}
}
