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
 * Test invlpg related instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	invlpg (%eax)
	invlpg (%ebx)
	invlpg 0x42(%ecx)
	invlpg 0x7777(%esi, %edx, 8)
	invlpga
	invlpgb
.size libdis_test, [.-libdis_test]
