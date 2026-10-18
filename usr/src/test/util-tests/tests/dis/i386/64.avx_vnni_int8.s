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
 * Test AVX VNNI INT8 instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	vpdpbssd %ymm0, %ymm1, %ymm2
	vpdpbssd (%rax), %ymm3, %ymm4
	vpdpbssd 0x23(%rax), %ymm5, %ymm6
	vpdpbssd 0x80(%rdx), %ymm7, %ymm8
	vpdpbssd 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbssd %xmm0, %xmm1, %xmm2
	vpdpbssd (%rax), %xmm3, %xmm4
	vpdpbssd 0x23(%rax), %xmm5, %xmm6
	vpdpbssd 0x80(%rdx), %xmm7, %xmm8
	vpdpbssd 0x7777(%r8, %r9, 8), %xmm9, %xmm10

	vpdpbssds %ymm0, %ymm1, %ymm2
	vpdpbssds (%rax), %ymm3, %ymm4
	vpdpbssds 0x23(%rax), %ymm5, %ymm6
	vpdpbssds 0x80(%rdx), %ymm7, %ymm8
	vpdpbssds 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbssds %xmm0, %xmm1, %xmm2
	vpdpbssds (%rax), %xmm3, %xmm4
	vpdpbssds 0x23(%rax), %xmm5, %xmm6
	vpdpbssds 0x80(%rdx), %xmm7, %xmm8
	vpdpbssds 0x7777(%r8, %r9, 8), %xmm9, %xmm10

	vpdpbsud %ymm0, %ymm1, %ymm2
	vpdpbsud (%rax), %ymm3, %ymm4
	vpdpbsud 0x23(%rax), %ymm5, %ymm6
	vpdpbsud 0x80(%rdx), %ymm7, %ymm8
	vpdpbsud 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbsud %xmm0, %xmm1, %xmm2
	vpdpbsud (%rax), %xmm3, %xmm4
	vpdpbsud 0x23(%rax), %xmm5, %xmm6
	vpdpbsud 0x80(%rdx), %xmm7, %xmm8
	vpdpbsud 0x7777(%r8, %r9, 8), %xmm9, %xmm10

	vpdpbsuds %ymm0, %ymm1, %ymm2
	vpdpbsuds (%rax), %ymm3, %ymm4
	vpdpbsuds 0x23(%rax), %ymm5, %ymm6
	vpdpbsuds 0x80(%rdx), %ymm7, %ymm8
	vpdpbsuds 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbsuds %xmm0, %xmm1, %xmm2
	vpdpbsuds (%rax), %xmm3, %xmm4
	vpdpbsuds 0x23(%rax), %xmm5, %xmm6
	vpdpbsuds 0x80(%rdx), %xmm7, %xmm8
	vpdpbsuds 0x7777(%r8, %r9, 8), %xmm9, %xmm10

	vpdpbuud %ymm0, %ymm1, %ymm2
	vpdpbuud (%rax), %ymm3, %ymm4
	vpdpbuud 0x23(%rax), %ymm5, %ymm6
	vpdpbuud 0x80(%rdx), %ymm7, %ymm8
	vpdpbuud 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbuud %xmm0, %xmm1, %xmm2
	vpdpbuud (%rax), %xmm3, %xmm4
	vpdpbuud 0x23(%rax), %xmm5, %xmm6
	vpdpbuud 0x80(%rdx), %xmm7, %xmm8
	vpdpbuud 0x7777(%r8, %r9, 8), %xmm9, %xmm10

	vpdpbuuds %ymm0, %ymm1, %ymm2
	vpdpbuuds (%rax), %ymm3, %ymm4
	vpdpbuuds 0x23(%rax), %ymm5, %ymm6
	vpdpbuuds 0x80(%rdx), %ymm7, %ymm8
	vpdpbuuds 0x7777(%r8, %r9, 8), %ymm9, %ymm10
	vpdpbuuds %xmm0, %xmm1, %xmm2
	vpdpbuuds (%rax), %xmm3, %xmm4
	vpdpbuuds 0x23(%rax), %xmm5, %xmm6
	vpdpbuuds 0x80(%rdx), %xmm7, %xmm8
	vpdpbuuds 0x7777(%r8, %r9, 8), %xmm9, %xmm10
.size libdis_test, [.-libdis_test]
