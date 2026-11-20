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
# On a pool opened with a missing top-level vdev (zfs_max_missing_tvds),
# 'zdb -R' of a block on the missing vdev reports a failed read instead
# of aborting.
#
# STRATEGY:
# 1. Create a pool of two files and export the pool
# 2. Remove the second file
# 3. zdb -R of a block on the remaining vdev succeeds
# 4. zdb -R of a block on the missing vdev reports "Read of ... failed"
#

verify_runnable "global"

VDEVDIR="$TEST_BASE_DIR/zdb_read_missing_top"
OUT="$VDEVDIR/zdb.out"

function cleanup
{
	poolexists $TESTPOOL && destroy_pool $TESTPOOL
	rm -rf $VDEVDIR
}

log_onexit cleanup
log_assert "zdb -R reports a failed read of a missing top-level vdev"

log_must mkdir -p $VDEVDIR
log_must truncate -s $MINVDEVSIZE $VDEVDIR/a $VDEVDIR/b
log_must zpool create -f $TESTPOOL $VDEVDIR/a $VDEVDIR/b
log_must zpool export $TESTPOOL
log_must rm $VDEVDIR/b

typeset zdb_cmd="zdb -e -p $VDEVDIR -o zfs_max_missing_tvds=1 -R $TESTPOOL"
log_must eval "$zdb_cmd 0:400000:1000 >$OUT"
log_must grep -q '^0:400000:1000$' $OUT
log_must eval "$zdb_cmd 1:400000:1000 >$OUT"
log_must grep 'Read of 1:400000:1000 failed, error: 6' $OUT

log_pass "zdb -R reports a failed read of a missing top-level vdev"
