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
 * Test AVX NE Convert instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	vcvtneebf162ps (%rax), %ymm3
	vcvtneebf162ps 0x23(%rax), %ymm5
	vcvtneebf162ps 0x80(%rdx), %ymm7
	vcvtneebf162ps 0x7777(%r8, %r9, 8), %ymm9
	vcvtneebf162ps (%rax), %xmm3
	vcvtneebf162ps 0x23(%rax), %xmm5
	vcvtneebf162ps 0x80(%rdx), %xmm7
	vcvtneebf162ps 0x7777(%r8, %r9, 8), %xmm9

	vbcstnebf162ps (%rax), %ymm3
	vbcstnebf162ps 0x23(%rax), %ymm5
	vbcstnebf162ps 0x80(%rdx), %ymm7
	vbcstnebf162ps 0x7777(%r8, %r9, 8), %ymm9
	vbcstnebf162ps (%rax), %xmm3
	vbcstnebf162ps 0x23(%rax), %xmm5
	vbcstnebf162ps 0x80(%rdx), %xmm7
	vbcstnebf162ps 0x7777(%r8, %r9, 8), %xmm9

	vcvtneeph2ps (%rax), %ymm3
	vcvtneeph2ps 0x23(%rax), %ymm5
	vcvtneeph2ps 0x80(%rdx), %ymm7
	vcvtneeph2ps 0x7777(%r8, %r9, 8), %ymm9
	vcvtneeph2ps (%rax), %xmm3
	vcvtneeph2ps 0x23(%rax), %xmm5
	vcvtneeph2ps 0x80(%rdx), %xmm7
	vcvtneeph2ps 0x7777(%r8, %r9, 8), %xmm9

	vbcstnesh2ps (%rax), %ymm3
	vbcstnesh2ps 0x23(%rax), %ymm5
	vbcstnesh2ps 0x80(%rdx), %ymm7
	vbcstnesh2ps 0x7777(%r8, %r9, 8), %ymm9
	vbcstnesh2ps (%rax), %xmm3
	vbcstnesh2ps 0x23(%rax), %xmm5
	vbcstnesh2ps 0x80(%rdx), %xmm7
	vbcstnesh2ps 0x7777(%r8, %r9, 8), %xmm9

	vcvtneobf162ps (%rax), %ymm3
	vcvtneobf162ps 0x23(%rax), %ymm5
	vcvtneobf162ps 0x80(%rdx), %ymm7
	vcvtneobf162ps 0x7777(%r8, %r9, 8), %ymm9
	vcvtneobf162ps (%rax), %xmm3
	vcvtneobf162ps 0x23(%rax), %xmm5
	vcvtneobf162ps 0x80(%rdx), %xmm7
	vcvtneobf162ps 0x7777(%r8, %r9, 8), %xmm9

	vcvtneoph2ps (%rax), %ymm3
	vcvtneoph2ps 0x23(%rax), %ymm5
	vcvtneoph2ps 0x80(%rdx), %ymm7
	vcvtneoph2ps 0x7777(%r8, %r9, 8), %ymm9
	vcvtneoph2ps (%rax), %xmm3
	vcvtneoph2ps 0x23(%rax), %xmm5
	vcvtneoph2ps 0x80(%rdx), %xmm7
	vcvtneoph2ps 0x7777(%r8, %r9, 8), %xmm9

	{vex} vcvtneps2bf16 %ymm1, %xmm2
	{vex} vcvtneps2bf16y (%rax), %xmm3
	{vex} vcvtneps2bf16y 0x23(%rax), %xmm5
	{vex} vcvtneps2bf16y 0x80(%rdx), %xmm7
	{vex} vcvtneps2bf16y 0x7777(%r8, %r9, 8), %xmm9

	{vex} vcvtneps2bf16 %xmm10, %xmm15
	{vex} vcvtneps2bf16x (%rax), %xmm3
	{vex} vcvtneps2bf16x 0x23(%rax), %xmm5
	{vex} vcvtneps2bf16x 0x80(%rdx), %xmm7
	{vex} vcvtneps2bf16x 0x7777(%r8, %r9, 8), %xmm9
.size libdis_test, [.-libdis_test]
