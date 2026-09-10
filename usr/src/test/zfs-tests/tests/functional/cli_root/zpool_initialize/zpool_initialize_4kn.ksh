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
. $STF_SUITE/tests/functional/cli_root/zpool_initialize/zpool_initialize.kshlib

#
# DESCRIPTION:
# Initializing a disk with logical sectors larger than 512 bytes (e.g. 4Kn)
# writes the initializing pattern when zfs_initialize_chunk_size is smaller
# than the sector size.
#
# STRATEGY:
# 1. Find a disk in $DISKS whose logical sector size is larger than 512
#    bytes; the test is unsupported if there is none.
# 2. Create a pool on a small slice of it.
# 3. Set zfs_initialize_chunk_size to 512 bytes and zfs_initialize_value to
#    a pattern unique to this run.
# 4. Initialize the pool to completion.
# 5. Verify that the pool is healthy and that the pattern is on disk. The
#    disk rejects writes smaller than its sector size, so initializing must
#    not issue any.
#

verify_runnable "global"

function cleanup
{
	poolexists $TESTPOOL && destroy_pool $TESTPOOL
	# Restore the whole-disk label.
	[[ -n "$DISK" ]] && cleanup_devices $DISK
	[[ -n "$ORIG_CHUNK_SIZE" ]] && log_must set_tunable64 \
	    zfs_initialize_chunk_size $ORIG_CHUNK_SIZE
	[[ -n "$ORIG_PATTERN" ]] && log_must set_tunable64 \
	    zfs_initialize_value $ORIG_PATTERN
}

#
# Print the logical sector size of a disk, or nothing if it cannot be
# determined (e.g. the disk has no label).
#
function disk_sector_size # disk
{
	typeset dev=$DEV_RDSKDIR/$1

	[[ -e $dev ]] || dev=${dev}s2
	prtvtoc $dev 2>/dev/null | awk '/bytes\/sector/ { print $2; exit }'
}

typeset DISK= ORIG_CHUNK_SIZE= ORIG_PATTERN=
typeset disk secsize

for disk in $DISKS; do
	disk=${disk#$DEV_DSKDIR/}
	is_physical_device $disk || continue
	secsize=$(disk_sector_size $disk)
	if [[ -n "$secsize" ]] && (( secsize > 512 )); then
		DISK=$disk
		break
	fi
done
[[ -n "$DISK" ]] || \
    log_unsupported "No disk with logical sectors larger than 512 bytes"

log_note "Using $DISK with $secsize-byte logical sectors"
VDEV=${DISK}s0
RDEV=$DEV_RDSKDIR/$VDEV

#
# A random 32-bit word, written twice per 64-bit pattern so that "od -t x4"
# shows it the same way on either byte order. Leftovers from earlier runs
# can't match it.
#
typeset -i word=$(( ((RANDOM << 16) | RANDOM) | 16#10000001 ))
PATTERN=$(printf "%08x" $word)

ORIG_PATTERN=$(get_tunable zfs_initialize_value)
ORIG_CHUNK_SIZE=$(get_tunable zfs_initialize_chunk_size)
log_must set_tunable64 zfs_initialize_value $(( 16#$PATTERN$PATTERN ))
log_must set_tunable64 zfs_initialize_chunk_size 512

log_must set_partition 0 "" $((MINVDEVSIZE / 1024 / 1024))m $DISK
log_must zpool create -f $TESTPOOL $VDEV
log_must zpool initialize $TESTPOOL $VDEV

typeset -i tries=0
while ! initialize_prog_line $TESTPOOL $VDEV | grep -q "completed at"; do
	check_state $TESTPOOL $VDEV ONLINE || \
	    log_fail "$VDEV is not online: $(zpool status -v $TESTPOOL)"
	(( tries++ < 300 )) || \
	    log_fail "Initializing did not complete:" \
	    "$(zpool status -i $TESTPOOL)"
	sleep 1
done
zpool status -x $TESTPOOL | grep -q "is healthy" || \
    log_fail "Pool is not healthy: $(zpool status -v $TESTPOOL)"

#
# "zpool status" reports no initializing errors, so look for the pattern on
# disk, in the first 64 MiB after the 4 MiB of front labels and boot block.
#
log_must zpool sync $TESTPOOL
dd if=$RDEV bs=1024k iseek=4 count=64 2>/dev/null | od -t x4 | \
    grep -qE "$PATTERN +$PATTERN +$PATTERN +$PATTERN" || \
    log_fail "Initializing pattern not found on $VDEV"

log_pass "Initializing a ${secsize}-byte-sector disk with a 512-byte chunk" \
    "size writes the pattern"
