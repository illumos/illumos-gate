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
# 'zdb -R <pool> <top>.<child>:<offset>:<size>' reports a failed read of
# a mirror child instead of printing the buffer as if it had been read.
#
# STRATEGY:
# 1. Create a mirror of two files and export the pool
# 2. Remove the second file
# 3. zdb -R of the remaining child succeeds
# 4. zdb -R of the removed child reports "Read of ... failed"
#

verify_runnable "global"

VDEVDIR="$TEST_BASE_DIR/zdb_read_child_error"
OUT="$VDEVDIR/zdb.out"

function cleanup
{
	poolexists $TESTPOOL && destroy_pool $TESTPOOL
	rm -rf $VDEVDIR
}

log_onexit cleanup
log_assert "zdb -R reports a failed read of a mirror child"

log_must mkdir -p $VDEVDIR
log_must truncate -s $MINVDEVSIZE $VDEVDIR/a $VDEVDIR/b
log_must zpool create -f $TESTPOOL mirror $VDEVDIR/a $VDEVDIR/b
log_must zpool export $TESTPOOL
log_must rm $VDEVDIR/b

log_must eval "zdb -e -p $VDEVDIR -R $TESTPOOL 0.0:400000:1000 >$OUT"
log_must grep -q '^0.0:400000:1000$' $OUT
log_must eval "zdb -e -p $VDEVDIR -R $TESTPOOL 0.1:400000:1000 >$OUT"
log_must grep 'Read of 0.1:400000:1000 failed, error: 6' $OUT

log_pass "zdb -R reports a failed read of a mirror child"
