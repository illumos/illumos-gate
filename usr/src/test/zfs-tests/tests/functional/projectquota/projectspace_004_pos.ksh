#!/bin/ksh -p
#
# CDDL HEADER START
#
# The contents of this file are subject to the terms of the
# Common Development and Distribution License (the "License").
# You may not use this file except in compliance with the License.
#
# You can obtain a copy of the license at usr/src/OPENSOLARIS.LICENSE
# or http://www.opensolaris.org/os/licensing.
# See the License for the specific language governing permissions
# and limitations under the License.
#
# When distributing Covered Code, include this CDDL HEADER in each
# file and include the License file at usr/src/OPENSOLARIS.LICENSE.
# If applicable, add the following below this CDDL HEADER, with the
# fields enclosed by brackets "[]" replaced with your own identifying
# information: Portions Copyright [yyyy] [name of copyright owner]
#
# CDDL HEADER END
#

#
# Copyright 2009 Sun Microsystems, Inc.  All rights reserved.
# Use is subject to license terms.
#

#
# Copyright (c) 2017 by Fan Yong. Fan rights reserved.
# Copyright 2019 Joyent, Inc.
# Copyright 2026 Oxide Computer Company
#

. $STF_SUITE/tests/functional/projectquota/projectquota_common.kshlib

#
# DESCRIPTION:
#	Check 'df' command on a file system whose root directory has the
#	INHERIT (project ID) flag
#
#	On illumos, statvfs(2) is given no vnode, so ZFS reports the project
#	quota of the file system's root directory (see zfs_statvfs()); and
#	df(8) takes the total size of a ZFS file system from its dataset
#	quotas, so check the available space and the file counts instead.
#
# STRATEGY:
#	1. set project [obj]quota on the file system
#	2. set project ID and inherit flag on the file system's root
#	3. write 50m as that project
#	4. run 'df -b' and 'df -g' on the directory and check the result
#

function cleanup
{
	log_must zfs project -C $TESTDIR
	log_must cleanup_projectquota
}

log_onexit cleanup

log_assert "Check 'df' on fs with inherit project root shows the project quota"

log_must zfs set projectquota@$PRJID1=100m $QFS
log_must zfs set projectobjquota@$PRJID1=100 $QFS
mkmount_writable $QFS
log_must zfs project -s -p $PRJID1 $TESTDIR
log_must user_run $PUSER mkdir $PRJDIR
log_must user_run $PUSER mkfile 50m $PRJDIR/qf
sync_pool

#
# Compare with the project's own usage rather than fixed numbers: objects
# removed by earlier tests in this file system can still be charged to the
# project until they are reclaimed.
#
used=$(get_value "projectused@$PRJID1" $QFS)
objused=$(get_value "projectobjused@$PRJID1" $QFS)
(( used >= 50 * 1024 * 1024 && objused >= 3 )) || \
    log_fail "projectused $used or projectobjused $objused too small"

# 100m quota - used, in KB
exp_avail=$(((100 * 1024 * 1024 - used) / 1024))
avail=$(df -b $PRJDIR | awk 'END { print $2 }')
(( avail == exp_avail )) || \
    log_fail "expect '$exp_avail' KB available, but got '$avail'"

exp_ffree=$((100 - objused))
set -- $(df -g $PRJDIR | awk '/total files/ { f = $(NF-2) }
    /free files/ { ff = $1 } END { print f, ff }')
files=$1 ffree=$2
(( files == 100 )) || log_fail "expect '100' total files, but got '$files'"
(( ffree == exp_ffree )) || \
    log_fail "expect '$exp_ffree' free files, but got '$ffree'"

log_pass "'df' on the fs with inherit project ID root flag pass as expect"
