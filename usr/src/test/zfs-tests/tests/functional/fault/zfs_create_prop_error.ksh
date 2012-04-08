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

#
# DESCRIPTION:
#	"zfs create" fails, rather than panicking the system, when it can't
#	read its parent's normalization, utf8only and casesensitivity
#	properties.  The new file system takes them from its parent's master
#	node, and the read can fail with a checksum or I/O error.
#
# STRATEGY:
#	1. Create a file system.  Disable embedded_data, so that its master
#	   node is stored in a block of its own.
#	2. Export the pool and import it without mounting, so that nothing
#	   has read the master node.
#	3. Inject read errors on the master node, flush the ARC, and check
#	   that creating a file system in it fails.
#	4. Clear the injection, and check that the create now succeeds.
#

. $STF_SUITE/include/libtest.shlib

verify_runnable "global"

DISK=${DISKS%% *}
PARENT=$TESTPOOL/parent

function cleanup
{
	zinject -c all >/dev/null 2>&1
	destroy_pool $TESTPOOL
}

log_assert "zfs create fails if it can't read its parent's properties"
log_onexit cleanup

log_must zpool create -f -o feature@embedded_data=disabled $TESTPOOL $DISK
log_must zfs create $PARENT
typeset objset=$(get_prop objsetid $PARENT)
[[ -n $objset ]] || log_fail "cannot get the objsetid of $PARENT"

log_must zpool export $TESTPOOL
log_must zpool import -N $TESTPOOL
log_must zinject -b $(printf "%x:1:0:0" $objset) $TESTPOOL
log_must zinject -a

# Without the fix, the failed read panics the system.
log_mustnot zfs create $PARENT/child
datasetexists $PARENT/child && log_fail "$PARENT/child exists"

log_must zinject -c all
log_must zfs create $PARENT/child

log_pass "zfs create fails if it can't read its parent's properties"
