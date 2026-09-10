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
. $STF_SUITE/tests/functional/cli_root/zpool_initialize/zpool_initialize.kshlib

#
# DESCRIPTION:
# Initializing bounds, aligns, and snapshots the initialize chunk size.
#
# STRATEGY:
# 1. Start initializing with zero, a sub-sector value, a greater-than-16 MiB
#    value, and sector-unaligned values below and above the sector size.
#    Verify that initializing remains healthy.
# 2. Start with a sector-sized chunk, change the tunable while initializing,
#    and suspend the operation.
# 3. Change the tunable while suspended, resume, change it again while active,
#    and verify the same.
# 4. Attach a file with ashift=9 to a pool with ashift=12 on another file,
#    and initialize the new leaf with a 512-byte chunk size. Verify that it
#    writes no less than a top-level sector at a time.
#

DISK1="$(echo $DISKS | cut -d' ' -f1)"
VDEV_FILE1="$TEST_BASE_DIR/initialize_chunk_size.1"
VDEV_FILE2="$TEST_BASE_DIR/initialize_chunk_size.2"
DTOUT="$TEST_BASE_DIR/initialize_chunk_size.dtrace"

function cleanup
{
	zinject -c all
	poolexists $TESTPOOL && destroy_pool $TESTPOOL
	rm -f $VDEV_FILE1 $VDEV_FILE2 $DTOUT
	[[ -n "$ORIG_CHUNK_SIZE" ]] && log_must set_tunable64 \
	    zfs_initialize_chunk_size $ORIG_CHUNK_SIZE
}
log_onexit cleanup

ORIG_CHUNK_SIZE=$(get_tunable zfs_initialize_chunk_size)
max_chunk_sz=$((16 * 1024 * 1024))
sector_sz=4096

#
# "zpool status" does not report initializing errors, so check that
# initializing is not suspended and that the pool has no I/O errors.
#
function verify_initialize_healthy
{
	log_mustnot eval \
	    "initialize_prog_line $TESTPOOL $DISK1 | grep suspended"
	zpool status -x $TESTPOOL | grep -q "is healthy" || \
	    log_fail "Pool is not healthy: $(zpool status -v $TESTPOOL)"
}

#
# Print the number of bytes left to initialize in the pool. "zpool wait"
# prints it at once and then after every interval, so take the first line;
# zpool wait then exits on the closed pipe.
#
function initialize_remaining
{
	zpool wait -Hp -t initialize $TESTPOOL 0.1 | head -1
}

#
# Wait, for up to two minutes, until initializing has written another chunk.
# The injected delay applies to all I/O to the disk, despite -T write, so
# each txg sync's I/O is delayed too, and an initializing write can wait many
# seconds for its turn.
#
function wait_for_write
{
	typeset start left
	typeset -i deadline=$((SECONDS + 120))

	start=$(initialize_remaining)
	[[ -n "$start" ]] || \
	    log_fail "Could not read the bytes left to initialize"
	while (( SECONDS < deadline )); do
		left=$(initialize_remaining)
		[[ -n "$left" ]] && (( left < start )) && return
		sleep 0.1
	done
	log_fail "Initializing wrote nothing in two minutes"
}

function start_initialize
{
	log_must zpool initialize $TESTPOOL $DISK1
	[[ -z "$(initialize_progress $TESTPOOL $DISK1)" ]] && \
	    log_fail "Initializing did not start"
}

#
# Change the tunable while initializing is active. A completed write means
# that the thread has sampled the tunable, so wait for one before the change.
# Only one write is in flight at a time, and each write is sized before the
# one ahead of it completes, so the third write to complete after the change
# is the first one sized after it. Wait for that write before checking.
#
function change_while_active # chunk_size
{
	typeset i

	wait_for_write
	log_must set_tunable64 zfs_initialize_chunk_size $1
	for i in 1 2 3; do
		wait_for_write
	done
	verify_initialize_healthy
}

function test_chunk_size # chunk_size
{
	log_must set_tunable64 zfs_initialize_chunk_size $1
	log_must zpool create -f -m none -o ashift=12 $TESTPOOL $DISK1
	start_initialize
	sleep 1
	verify_initialize_healthy
	log_must zpool destroy -f $TESTPOOL
}

for chunk_size in 0 1 $((sector_sz - 1)) $((sector_sz + 1)) \
    $((max_chunk_sz + 1)); do
	test_chunk_size $chunk_size
done

log_must set_tunable64 zfs_initialize_chunk_size $sector_sz
log_must zpool create -f -m none -o ashift=12 $TESTPOOL $DISK1
log_must zinject -d $DISK1 -D 100:1 -T write $TESTPOOL
start_initialize

# Changing the tunable must not invalidate the active thread's allocation and
# write size.
change_while_active $((max_chunk_sz + 1))
log_must zpool initialize -s $TESTPOOL $DISK1
log_must eval "initialize_prog_line $TESTPOOL $DISK1 | grep suspended"

# Resuming starts a new thread, which samples the tunable again and writes
# 8 KiB chunks from where the suspended thread stopped. Changing the tunable
# while that thread is active must not invalidate its allocation or write size.
log_must set_tunable64 zfs_initialize_chunk_size $((2 * sector_sz + 1))
start_initialize
change_while_active 0
log_must zinject -c all
log_must zpool destroy -f $TESTPOOL

#
# Without -o, the attached leaf would get the pool's ashift property. Writes
# by initializing do not show up in "zpool iostat -r", so count them with
# DTrace, along with those smaller than a sector and any to a leaf whose
# ashift is not the one set up here.
#
log_must set_tunable64 zfs_initialize_chunk_size 512
log_must rm -f $VDEV_FILE1 $VDEV_FILE2 $DTOUT
log_must truncate -s $MINVDEVSIZE $VDEV_FILE1 $VDEV_FILE2
log_must zpool create -f -m none -o ashift=12 $TESTPOOL $VDEV_FILE1
log_must zpool attach -w -o ashift=9 $TESTPOOL $VDEV_FILE1 $VDEV_FILE2
log_must dtrace -q -o $DTOUT -n "
    fbt:zfs:vdev_initialize_write:entry { writes++; }
    fbt:zfs:vdev_initialize_write:entry /arg2 < $sector_sz/ { small++; }
    fbt:zfs:vdev_initialize_write:entry
    /args[0]->vdev_ashift != 9 || args[0]->vdev_top->vdev_ashift != 12/
    { other++; }
    END { printf(\"%d %d %d\\n\", writes, small, other); }" \
    -c "zpool initialize -w $TESTPOOL $VDEV_FILE2"
read writes small other < $DTOUT
log_note "Initializing issued $writes writes, $small smaller than $sector_sz" \
    "bytes, $other to a leaf with an unexpected ashift"
(( writes > 0 && other == 0 )) || log_fail "Initializing did not write to" \
    "a leaf with ashift 9 in a top-level vdev with ashift 12"
(( small == 0 )) || log_fail \
    "Initializing issued $small writes smaller than $sector_sz bytes"

log_pass "Initializing bounds, aligns, and snapshots its chunk size"
