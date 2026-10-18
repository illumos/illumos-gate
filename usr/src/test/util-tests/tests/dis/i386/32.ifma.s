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
 * AVX-512 Integer Fused Multiply Accumulate (IFMA) instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	vpmadd52huq	%xmm0, %xmm1, %xmm2
	vpmadd52huq	%xmm3, %xmm4, %xmm5{%k1}
	vpmadd52huq	%xmm3, %xmm4, %xmm5{%k2}{z}
	vpmadd52huq	(%eax), %xmm0, %xmm7{%k5}{z}
	vpmadd52huq	0x23(%eax), %xmm3, %xmm2{%k3}
	vpmadd52huq	0x123(%eax,%ebx,4), %xmm3, %xmm6
	vpmadd52huq	(%eax){1to2}, %xmm6, %xmm7
	vpmadd52huq	0x54(%eax){1to2}, %xmm6, %xmm7{%k4}

	vpmadd52huq	%ymm0, %ymm1, %ymm2
	vpmadd52huq	%ymm3, %ymm4, %ymm5{%k1}
	vpmadd52huq	%ymm3, %ymm4, %ymm5{%k2}{z}
	vpmadd52huq	(%eax), %ymm0, %ymm7{%k5}{z}
	vpmadd52huq	0x23(%eax), %ymm3, %ymm2{%k3}
	vpmadd52huq	0x123(%eax,%ebx,4), %ymm3, %ymm6
	vpmadd52huq	(%eax){1to4}, %ymm6, %ymm7
	vpmadd52huq	0x54(%eax){1to4}, %ymm6, %ymm7{%k4}

	vpmadd52huq	%zmm0, %zmm1, %zmm2
	vpmadd52huq	%zmm3, %zmm4, %zmm5{%k1}
	vpmadd52huq	%zmm3, %zmm4, %zmm5{%k2}{z}
	vpmadd52huq	(%eax), %zmm0, %zmm7{%k5}{z}
	vpmadd52huq	0x23(%eax), %zmm3, %zmm2{%k3}
	vpmadd52huq	0x123(%eax,%ebx,4), %zmm3, %zmm6
	vpmadd52huq	(%eax){1to8}, %zmm6, %zmm7
	vpmadd52huq	0x54(%eax){1to8}, %zmm6, %zmm7{%k4}

	vpmadd52luq	%xmm0, %xmm1, %xmm2
	vpmadd52luq	%xmm3, %xmm4, %xmm5{%k1}
	vpmadd52luq	%xmm3, %xmm4, %xmm5{%k2}{z}
	vpmadd52luq	(%eax), %xmm0, %xmm7{%k5}{z}
	vpmadd52luq	0x23(%eax), %xmm3, %xmm2{%k3}
	vpmadd52luq	0x123(%eax,%ebx,4), %xmm3, %xmm6
	vpmadd52luq	(%eax){1to2}, %xmm6, %xmm7
	vpmadd52luq	0x54(%eax){1to2}, %xmm6, %xmm7{%k4}

	vpmadd52luq	%ymm0, %ymm1, %ymm2
	vpmadd52luq	%ymm3, %ymm4, %ymm5{%k1}
	vpmadd52luq	%ymm3, %ymm4, %ymm5{%k2}{z}
	vpmadd52luq	(%eax), %ymm0, %ymm7{%k5}{z}
	vpmadd52luq	0x23(%eax), %ymm3, %ymm2{%k3}
	vpmadd52luq	0x123(%eax,%ebx,4), %ymm3, %ymm6
	vpmadd52luq	(%eax){1to4}, %ymm6, %ymm7
	vpmadd52luq	0x54(%eax){1to4}, %ymm6, %ymm7{%k4}

	vpmadd52luq	%zmm0, %zmm1, %zmm2
	vpmadd52luq	%zmm3, %zmm4, %zmm5{%k1}
	vpmadd52luq	%zmm3, %zmm4, %zmm5{%k2}{z}
	vpmadd52luq	(%eax), %zmm0, %zmm7{%k5}{z}
	vpmadd52luq	0x23(%eax), %zmm3, %zmm2{%k3}
	vpmadd52luq	0x123(%eax,%ebx,4), %zmm3, %zmm6
	vpmadd52luq	(%eax){1to8}, %zmm6, %zmm7
	vpmadd52luq	0x54(%eax){1to8}, %zmm6, %zmm7{%k4}

	/*
	 * Most of the above end up as EVEX encoded so ensure we force the VEX
	 * variants here.
	 */
	{vex} vpmadd52huq %ymm0, %ymm1, %ymm2
	{vex} vpmadd52huq (%eax), %ymm3, %ymm4
	{vex} vpmadd52huq 0x23(%eax), %ymm5, %ymm6
	{vex} vpmadd52huq 0x80(%edx), %ymm7, %ymm6
	{vex} vpmadd52huq 0x7777(%esi, %ebx, 8), %ymm5, %ymm4

	{vex} vpmadd52huq %xmm0, %xmm1, %xmm2
	{vex} vpmadd52huq (%eax), %xmm3, %xmm4
	{vex} vpmadd52huq 0x23(%eax), %xmm5, %xmm6
	{vex} vpmadd52huq 0x80(%edx), %xmm7, %xmm6
	{vex} vpmadd52huq 0x7777(%ecx, %edi, 8), %xmm5, %xmm4

	{vex} vpmadd52luq %ymm0, %ymm1, %ymm2
	{vex} vpmadd52luq (%eax), %ymm3, %ymm4
	{vex} vpmadd52luq 0x23(%eax), %ymm5, %ymm6
	{vex} vpmadd52luq 0x80(%edx), %ymm7, %ymm6
	{vex} vpmadd52luq 0x7777(%esi, %ebx, 8), %ymm5, %ymm4

	{vex} vpmadd52luq %xmm0, %xmm1, %xmm2
	{vex} vpmadd52luq (%eax), %xmm3, %xmm4
	{vex} vpmadd52luq 0x23(%eax), %xmm5, %xmm6
	{vex} vpmadd52luq 0x80(%edx), %xmm7, %xmm6
	{vex} vpmadd52luq 0x7777(%ecx, %edi, 8), %xmm5, %xmm4
.size libdis_test, [.-libdis_test]
