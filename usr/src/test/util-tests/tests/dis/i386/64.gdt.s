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
 * Test descriptor table (gdt, idt, etc.) related instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	lgdt (%rax)
	lgdt 0x40(%r10)
	lgdt 0x7777(%r11, %r12, 4)
	lidt (%rax)
	lidt 0x40(%r10)
	lidt 0x7777(%r11, %r12, 4)
	sgdt (%rax)
	sgdt 0x40(%r10)
	sgdt 0x7777(%r11, %r12, 4)
	sidt (%rax)
	sidt 0x40(%r10)
	sidt 0x7777(%r11, %r12, 4)
.size libdis_test, [.-libdis_test]
