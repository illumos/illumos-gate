#!/bin/ksh -p
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# http://www.illumos.org/license/CDDL.
#

#
# Copyright 2026 Oxide Computer Company
#

. $STF_SUITE/include/libtest.shlib

#
# DESCRIPTION:
# msync(MS_SYNC) of a mapped file in a snapshot succeeds.
#
# STRATEGY:
# 1. Write a file and snapshot the file system.
# 2. Map the file in the snapshot, read a page and msync(MS_SYNC) it,
#    once opened plain and once with O_SYNC.
#

verify_runnable "global"

function cleanup
{
	snapexists $TESTPOOL/$TESTFS@$TESTSNAP && \
	    destroy_snapshot $TESTPOOL/$TESTFS@$TESTSNAP
	log_must rm -f $TESTDIR/file
}

log_assert "msync(MS_SYNC) of a mapped file in a snapshot succeeds."
log_onexit cleanup

log_must dd if=/dev/urandom of=$TESTDIR/file bs=128k count=1
log_must zfs snapshot $TESTPOOL/$TESTFS@$TESTSNAP

typeset snapfile=$TESTDIR/.zfs/snapshot/$TESTSNAP/file
log_must mmap_read_sync $snapfile
log_must mmap_read_sync -s $snapfile

log_pass "msync(MS_SYNC) of a mapped file in a snapshot succeeds."
