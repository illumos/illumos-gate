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

. $STF_SUITE/tests/functional/slog/slog.kshlib

#
# DESCRIPTION:
#	Offlining a log device after an import that found nothing to
#	replay must not panic.
#
#	When the first record of the log can't be claimed, import keeps
#	the first log block and gives the log chain a new GUID.  Claiming
#	the log read that block into the ARC.  Offlining the log device
#	then destroys the (empty) log, which reads the block again, and
#	the copy cached with the old GUID didn't match the block pointer:
#	"checksum of cached data doesn't match BP".
#
# STRATEGY:
#	1. Create a pool with a log device and write the ZIL header
#	2. Freeze the pool and write a block synchronously, which logs
#	   an indirect TX_WRITE as the first record of the log
#	3. Export the pool and overwrite the TX_WRITE's data block, so
#	   that the record can't be claimed
#	4. Import the pool, which claims the log and keeps its first block
#	5. Offline the log device
#

verify_runnable "global"

log_assert "Offlining a log device after a keep_first import doesn't panic."
log_onexit cleanup
log_must setup

typeset file=/$TESTPOOL/$TESTFS/file
set -A vdevs $VDIR/a $VDIR/e

#
# 1. Create the pool and the ZIL header.  logbias=throughput logs every
#    write indirect.  Once the txgs sync, the header points to the next
#    log block, which is not written yet.
#
log_must zpool create $TESTPOOL ${vdevs[0]} log ${vdevs[1]}
log_must zfs create -o compression=off -o recordsize=128k \
    -o logbias=throughput $TESTPOOL/$TESTFS
log_must dd if=/dev/urandom of=$file bs=128k count=1 oflag=dsync
log_must sync_pool $TESTPOOL
log_must sync_pool $TESTPOOL

#
# 2. Freeze the pool and log one indirect TX_WRITE.
#
log_must zpool freeze $TESTPOOL
log_must dd if=/dev/urandom of=$file bs=128k count=1 oflag=dsync \
    conv=notrunc

#
# 3. Export the pool and overwrite the record's data block.
#
log_must zpool export $TESTPOOL
typeset recs=$(zdb -e -p $VDIR -ivvvvv $TESTPOOL/$TESTFS)
echo "$recs" | grep -E "Block seqno|TX_WRITE +len"
typeset -i nw=$(echo "$recs" | grep -c "has blkptr")
((nw == 1)) || log_fail "expected one indirect TX_WRITE, found $nw"
typeset dva=$(echo "$recs" | grep "ZFS plain file" | \
    grep -oE "DVA\[0\]=<[0-9]+:[0-9a-f]+:[0-9a-f]+>" | head -1 | tr -d "<>")
[[ -n $dva ]] || log_fail "no DVA for the TX_WRITE"
log_note "TX_WRITE data block $dva"
# DVA vdev:offset:asize; the data starts after the 4M of labels.
dva=${dva#*=}
typeset rest=${dva#*:}
typeset -i off=$((16#${rest%%:*} + 4194304))
typeset -i asize=$((16#${rest#*:}))
log_must dd if=/dev/urandom of=${vdevs[0]} bs=512 oseek=$((off / 512)) \
    count=$((asize / 512)) conv=notrunc

#
# 4. Import.  The claim stops at the bad record, so there is nothing to
#    replay; the mount keeps the first log block, and the next txg gives
#    the log chain a new GUID.
#
log_must zpool import -d $VDIR $TESTPOOL
log_must sync_pool $TESTPOOL
log_must sync_pool $TESTPOOL

#
# 5. Offline the log device, which destroys the log.
#
log_must zpool offline $TESTPOOL ${vdevs[1]}
log_must zpool online $TESTPOOL ${vdevs[1]}
log_must zpool export $TESTPOOL
log_must zpool import -d $VDIR $TESTPOOL

log_pass "Offlining a log device after a keep_first import doesn't panic."
