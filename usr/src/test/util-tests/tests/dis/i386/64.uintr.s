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
 * Test CET related instructions. Currently this only covers the 0f 01 section
 * instructions.
 */

.text
.align 16
.globl libdis_test
.type libdis_test, @function
libdis_test:
	clui
	stui
	testui
	uiret
.size libdis_test, [.-libdis_test]
