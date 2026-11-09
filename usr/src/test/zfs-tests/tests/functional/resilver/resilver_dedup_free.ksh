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

. $STF_SUITE/include/libtest.shlib

#
# DESCRIPTION:
#	Freeing one reference to a deduplicated block while a resilver has
#	queued the block must not drop the queued read. The block still has
#	another reference, and the resilver must copy it.
#
# STRATEGY:
#	1. Write a large file, then a one-block file and a deduplicated copy
#	   of it.
#	2. Delay reads of the source, and attach a new device. The sorted
#	   resilver issues the largest extents first, the large file's, so the
#	   shared block stays queued after traversal has finished.
#	3. Remove the copy while its block is queued.
#	4. Detach the source, and verify the remaining file cold.
#

verify_runnable "global"

function cleanup
{
	zinject -c all >/dev/null 2>&1
	poolexists $pool && destroy_pool $pool
	[[ -n $orig_legacy ]] &&
	    set_tunable32 zfs_scan_legacy $orig_legacy >/dev/null 2>&1
	[[ -n $orig_strategy ]] && set_tunable32 zfs_scan_issue_strategy \
	    $orig_strategy >/dev/null 2>&1
	[[ -n $orig_vdev_limit ]] &&
	    set_tunable64 zfs_scan_vdev_limit $orig_vdev_limit >/dev/null 2>&1
	[[ -n $orig_suspend ]] && set_tunable32 zfs_scan_suspend_progress \
	    $orig_suspend >/dev/null 2>&1
	rm -rf $workdir
}

#
# Print a field of the test pool's in-core dsl_scan_t, in decimal.
#
function scan_field
{
	typeset spa=$(mdb -ke "::spa" | awk -v p=$pool '$NF == p { print $1 }')
	[[ -n $spa ]] || return 1
	mdb -ke "$spa::print -d spa_t spa_dsl_pool->dp_scan->$1" |
	    awk '{ sub(/^0t/, "", $NF); print $NF }'
}

#
# Attaching sets scn_restart_txg; the restart happens when that txg syncs,
# even while zfs_scan_suspend_progress holds the scan.
#
function restart_pending
{
	typeset txg=$(scan_field scn_restart_txg)
	[[ $txg != 0 ]]
}

#
# scn_done_txg is set once the scan has traversed the whole pool, and is
# reset when a scan is set up.
#
function traversal_finished
{
	typeset txg=$(scan_field scn_done_txg)
	[[ -n $txg && $txg != 0 ]]
}

log_assert "A queued resilver read survives a freed reference to its block"

workdir=$TEST_BASE_DIR/resilver_dedup_free.$$
pool=$TESTPOOL1
log_onexit cleanup

orig_legacy=$(get_tunable zfs_scan_legacy)
orig_strategy=$(get_tunable zfs_scan_issue_strategy)
orig_vdev_limit=$(get_tunable zfs_scan_vdev_limit)
orig_suspend=$(get_tunable zfs_scan_suspend_progress)
[[ -n $orig_legacy && -n $orig_strategy && -n $orig_vdev_limit &&
    -n $orig_suspend ]] || log_fail "cannot read the scan tunables"
# Issuing in LBA order could read the shared block before the large file.
log_must set_tunable32 zfs_scan_legacy 0
log_must set_tunable32 zfs_scan_issue_strategy 2
# Keep the 128K shared block queued behind the 64M filler after traversal.
log_must set_tunable64 zfs_scan_vdev_limit 1048576

log_must mkdir -p $workdir
log_must file_write -o create -f $workdir/expected -b 131072 -c 1 -d 65
log_must mkfile -n 512m $workdir/disk-0 $workdir/disk-1
log_must zpool create $pool $workdir/disk-0
log_must zfs create -o compression=off -o recordsize=128k -o dedup=off \
    $pool/$TESTFS
mntpnt=$(get_prop mountpoint $pool/$TESTFS)
# Keep the filler allocated independently of the shared block.
log_must file_write -o create -f $mntpnt/filler -b 1048576 -c 64 -d 90
sync_pool $pool
log_must zfs set dedup=on $pool/$TESTFS
log_must cp $workdir/expected $mntpnt/file
sync_pool $pool
log_must dd if=$mntpnt/file of=$mntpnt/copy bs=128k
sync_pool $pool
ratio=$(zpool list -Ho dedupratio $pool)
[[ $ratio == "2.00x" ]] || log_fail "files do not share their block: $ratio"

#
# Attaching schedules a resilver restart a few txgs later. Hold the scan
# until the restart has happened, so the block is queued by the final
# resilver.
#
log_must set_tunable32 zfs_scan_suspend_progress 1
log_must zpool attach $pool $workdir/disk-0 $workdir/disk-1
typeset -i i
for (( i = 0; i < 100; i++ )); do
	restart_pending || break
	sync_pool $pool
done
(( i == 100 )) && log_fail "resilver did not restart"
log_mustnot traversal_finished
log_must zinject -d $workdir/disk-0 -D 200:1 $pool
log_must set_tunable32 zfs_scan_suspend_progress 0
for (( i = 0; i < 600; i++ )); do
	traversal_finished && break
	sleep 0.1
done
(( i == 600 )) && log_fail "resilver traversal did not finish"
log_must rm $mntpnt/copy
sync_pool $pool
# The free must have synced while the delayed resilver was still issuing.
log_must is_pool_resilvering $pool
log_must zinject -c all
log_must zpool wait -t resilver $pool

log_must zpool detach $pool $workdir/disk-0
log_must zpool export $pool
log_must zpool import -d $workdir $pool
log_must cmp $workdir/expected $mntpnt/file

log_pass "A queued resilver read survived a freed reference to its block"
