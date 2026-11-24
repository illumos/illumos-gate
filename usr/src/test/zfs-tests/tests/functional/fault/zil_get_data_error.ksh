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
#	fsync must not return success for a write whose ZIL record could not
#	be built because zl_get_data() failed reading the file data back
#	before the txg holding the write has synced.  This is tested for both
#	an indirect (WR_INDIRECT) and an immediate (WR_NEED_COPY) record.
#
# STRATEGY:
#	1. Create a file system with primarycache=metadata, so a file block
#	   is evicted from memory as soon as spa_sync has written it.  With
#	   logbias=throughput a write is logged as a WR_INDIRECT record; with
#	   logbias=latency, a small write is logged as a WR_NEED_COPY record.
#	   Compression is off, so that a small block is not embedded in its
#	   block pointer.
#	   Create its ZIL with an fsync, so that zil_create() (which waits
#	   for a txg sync) does not run later.
#	2. Overwrite a block of a file without syncing it.
#	3. Inject checksum errors on reads of the file's data, and a delay
#	   on every I/O to the disk.  The delay makes the rest of spa_sync
#	   (metadata, labels, uberblock, flushes) take many times longer
#	   than the write of the file block itself.
#	4. Start a txg sync, and wait until the file block has been written
#	   and evicted while the txg is still syncing.
#	5. fsync the file.  Building the ZIL record reads the evicted block
#	   back, which fails with ECKSUM, so the record cannot be logged.
#	   fsync must not return before the txg holding the write has synced.
#	6. Clear the injection and verify the file data.
#

. $STF_SUITE/include/libtest.shlib

verify_runnable "global"

DISK=${DISKS%% *}
DELAY_MS=1000
typeset sync_pid=""

function cleanup
{
	zinject -c all >/dev/null 2>&1
	if [[ -n $sync_pid ]]; then
		wait $sync_pid
	fi
	destroy_pool $TESTPOOL
}

#
# Print the txg being synced and the last synced txg of a pool.
#
function pool_txgs # pool
{
	typeset spa=$(echo "::spa" | mdb -k | \
	    nawk -v pool=$1 '$NF == pool {print $1}')

	echo "$spa::print -d spa_t spa_syncing_txg spa_ubsync.ub_txg" | \
	    mdb -k | nawk '{sub(/^0t/, "", $NF); print $NF}' | xargs
}

function write_file # file offset length char [fsync]
{
	python -c "import os; \
	    fd = os.open('$1', os.O_WRONLY | os.O_CREAT, 0o644); \
	    assert os.pwrite(fd, b'$4' * $3, $2) == $3; \
	    '$5' == 'fsync' and os.fsync(fd); \
	    os.close(fd)"
}

function fsync_file # file
{
	python -c "import os; os.fsync(os.open('$1', os.O_RDONLY))"
}

function check_file # file length
{
	python -c "import sys; \
	    sys.exit(open('$1', 'rb').read() != b'B' * $2)"
}

#
# Run the test on a new file system whose writes of a recsize block are
# logged as the given kind of record.
#
function test_get_data_error # fs logbias recsize
{
	typeset fs=$1 logbias=$2 recsize=$3
	typeset file=/$fs/file

	log_note "logbias=$logbias recordsize=$recsize"
	log_must zfs create -o logbias=$logbias -o primarycache=metadata \
	    -o recordsize=$recsize -o compression=off $fs
	log_must write_file /$fs/zil 0 512 x fsync
	log_must write_file $file 0 $recsize A
	sync_pool $TESTPOOL

	log_must write_file $file 0 $recsize B
	log_must zinject -t data -e checksum -f 100 $file
	log_must zinject -d $DISK -D $DELAY_MS:100 $TESTPOOL
	zpool sync $TESTPOOL &
	sync_pid=$!
	sleep $((DELAY_MS * 4 / 1000))

	set -- $(pool_txgs $TESTPOOL)
	typeset -i txg=$1 synced=$2
	log_note "syncing txg $txg, last synced txg $synced"
	((txg > synced)) || log_fail "no txg sync in progress"

	log_must fsync_file $file
	set -- $(pool_txgs $TESTPOOL)
	synced=$2
	log_note "last synced txg after fsync: $synced"
	((synced >= txg)) || log_fail "fsync returned before txg $txg synced"

	log_must zinject -c all
	wait $sync_pid
	sync_pid=""
	log_must check_file $file $recsize
}

log_assert "fsync waits for the txg when zl_get_data() fails to read data"
log_onexit cleanup

log_must zpool create -f $TESTPOOL $DISK
test_get_data_error $TESTPOOL/indirect throughput 131072
test_get_data_error $TESTPOOL/immediate latency 4096

log_pass "fsync waits for the txg when zl_get_data() fails to read data"
