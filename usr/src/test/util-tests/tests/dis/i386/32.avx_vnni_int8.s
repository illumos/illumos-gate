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
	vpdpbssd (%eax), %ymm3, %ymm4
	vpdpbssd 0x23(%eax), %ymm5, %ymm6
	vpdpbssd 0x80(%edx), %ymm7, %ymm0
	vpdpbssd 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbssd %xmm0, %xmm1, %xmm2
	vpdpbssd (%eax), %xmm3, %xmm4
	vpdpbssd 0x23(%eax), %xmm5, %xmm6
	vpdpbssd 0x80(%edx), %xmm7, %xmm0
	vpdpbssd 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2

	vpdpbssds %ymm0, %ymm1, %ymm2
	vpdpbssds (%eax), %ymm3, %ymm4
	vpdpbssds 0x23(%eax), %ymm5, %ymm6
	vpdpbssds 0x80(%edx), %ymm7, %ymm0
	vpdpbssds 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbssds %xmm0, %xmm1, %xmm2
	vpdpbssds (%eax), %xmm3, %xmm4
	vpdpbssds 0x23(%eax), %xmm5, %xmm6
	vpdpbssds 0x80(%edx), %xmm7, %xmm0
	vpdpbssds 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2

	vpdpbsud %ymm0, %ymm1, %ymm2
	vpdpbsud (%eax), %ymm3, %ymm4
	vpdpbsud 0x23(%eax), %ymm5, %ymm6
	vpdpbsud 0x80(%edx), %ymm7, %ymm0
	vpdpbsud 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbsud %xmm0, %xmm1, %xmm2
	vpdpbsud (%eax), %xmm3, %xmm4
	vpdpbsud 0x23(%eax), %xmm5, %xmm6
	vpdpbsud 0x80(%edx), %xmm7, %xmm0
	vpdpbsud 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2

	vpdpbsuds %ymm0, %ymm1, %ymm2
	vpdpbsuds (%eax), %ymm3, %ymm4
	vpdpbsuds 0x23(%eax), %ymm5, %ymm6
	vpdpbsuds 0x80(%edx), %ymm7, %ymm0
	vpdpbsuds 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbsuds %xmm0, %xmm1, %xmm2
	vpdpbsuds (%eax), %xmm3, %xmm4
	vpdpbsuds 0x23(%eax), %xmm5, %xmm6
	vpdpbsuds 0x80(%edx), %xmm7, %xmm0
	vpdpbsuds 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2

	vpdpbuud %ymm0, %ymm1, %ymm2
	vpdpbuud (%eax), %ymm3, %ymm4
	vpdpbuud 0x23(%eax), %ymm5, %ymm6
	vpdpbuud 0x80(%edx), %ymm7, %ymm0
	vpdpbuud 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbuud %xmm0, %xmm1, %xmm2
	vpdpbuud (%eax), %xmm3, %xmm4
	vpdpbuud 0x23(%eax), %xmm5, %xmm6
	vpdpbuud 0x80(%edx), %xmm7, %xmm0
	vpdpbuud 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2

	vpdpbuuds %ymm0, %ymm1, %ymm2
	vpdpbuuds (%eax), %ymm3, %ymm4
	vpdpbuuds 0x23(%eax), %ymm5, %ymm6
	vpdpbuuds 0x80(%edx), %ymm7, %ymm0
	vpdpbuuds 0x7777(%ebx, %ecx, 8), %ymm3, %ymm2
	vpdpbuuds %xmm0, %xmm1, %xmm2
	vpdpbuuds (%eax), %xmm3, %xmm4
	vpdpbuuds 0x23(%eax), %xmm5, %xmm6
	vpdpbuuds 0x80(%edx), %xmm7, %xmm0
	vpdpbuuds 0x7777(%ebx, %ecx, 8), %xmm3, %xmm2
.size libdis_test, [.-libdis_test]
