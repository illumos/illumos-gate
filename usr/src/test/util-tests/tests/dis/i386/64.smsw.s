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
 * Test machine status word instructions.
 */


.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	lmsw	%ax
	lmsw	%bx
	lmsw	%cx
	lmsw	%cx
	lmsw	(%rcx)
	lmsw	0x42(%rcx)
	lmsw	0x42(%rcx, %rax, 4)
	smsw	%rax
	smsw	%rbx
	smsw	%rcx
	smsw	(%rcx)
	smsw	0x42(%rcx)
	smsw	0x42(%rcx, %rax, 4)
	.byte	0x66, 0x0f, 0x01, 0xe0
	.byte	0xf2, 0x0f, 0x01, 0xe0
	.byte	0xf3, 0x0f, 0x01, 0xe0
.size libdis_test, [.-libdis_test]
