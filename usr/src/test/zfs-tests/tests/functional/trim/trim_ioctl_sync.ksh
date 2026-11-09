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
. $STF_SUITE/tests/functional/trim/trim.kshlib

#
# DESCRIPTION:
# Verify that when a TRIM zio frees blocks on a disk with DKIOCFREE, the
# device has completed the free by the time the ioctl returns.  The TRIM
# zio completes at that point.  If the device is still working on the
# free, a later write to the same blocks can reach the device first and
# be lost.
#
# DTrace counts the DKIOCFREE ioctls that TRIM zios send to blkdev, the
# frees they submit to the device, and how many of those frees complete
# after their ioctl has returned.  Since such an ioctl waits for the device,
# it also checks that none of them runs in a zio interrupt taskq, where it
# would hold up the completion of other I/O.  Sync writes run during the
# TRIM, so that queued TRIMs are also started from the threads that
# complete those writes.
#
# STRATEGY:
# 1. Create a pool on a disk, write and remove some files, and TRIM it
#    for up to TRIM_SECS seconds while writing to files with sync=always.
# 2. Verify that TRIM issued DKIOCFREE, that no free completed after its
#    ioctl returned, and that none of the ioctls ran in a zio interrupt
#    taskq.  Fewer than MIN_IOCTLS ioctls is too few to rely on, and the
#    test is unsupported.
#

verify_runnable "global"

DISK1=${DISKS%% *}

OUT=$TEST_BASE_DIR/trim_ioctl_sync.out
ERR=$TEST_BASE_DIR/trim_ioctl_sync.err
DSCRIPT=$TEST_BASE_DIR/trim_ioctl_sync.d
STOP=$TEST_BASE_DIR/trim_ioctl_sync.stop

#
# TRIM for at most TRIM_SECS seconds and then cancel it, so that the test
# does not take longer on a bigger or slower disk.  On a 100GB emulated NVMe
# disk the whole TRIM finishes in less time and sends about 1000 DKIOCFREE
# ioctls.  A queued TRIM is started from a write's thread only for a few of
# them, so the test needs at least MIN_IOCTLS to have a fair chance of
# seeing one.
#
TRIM_SECS=60
MIN_IOCTLS=200

#
# With sync=always, each full record written is sent with its own sync write
# zio.  Sixteen writers keep more sync writes queued than the vdev queue lets
# run at once, so TRIMs queue behind them and are started when a sync write
# completes, in a zio_write_intr_high thread.  A writer stops once $STOP
# exists, so that no dd is left writing to the pool.
#
function sync_writer # file
{
	while [[ ! -e $STOP ]]; do
		dd if=/dev/urandom of=$1 bs=1024k count=4 2>/dev/null
	done
}

function stop_writers
{
	touch $STOP
	wait $wrpids
	wrpids=
}

function cleanup
{
	[[ -n "$wrpids" ]] && stop_writers
	[[ -n "$dtpid" ]] && kill -TERM $dtpid 2>/dev/null
	poolexists $TESTPOOL && destroy_pool $TESTPOOL
	rm -f $OUT $ERR $DSCRIPT $STOP
}

log_assert "DKIOCFREE from ZFS returns only after the device frees the blocks"
log_onexit cleanup

if [[ "$(readlink $DEV_RDSKDIR/${DISK1}s0)" != */blkdev@* ]]; then
	log_unsupported "$DISK1 is not a blkdev disk"
fi
if ! has_unmap $DEV_RDSKDIR/${DISK1}s0; then
	log_unsupported "$DISK1 does not support TRIM"
fi

cat >$DSCRIPT <<EOF
#pragma D option quiet
#pragma D option dynvarsize=16m

BEGIN
{
	@total = sum(0);
	@frees = sum(0);
	@late = sum(0);
	printf("ready\n");
}

/*
 * The only DKIOCFREE that vdev_disk_io_start() sends is for a TRIM zio, and
 * blkdev calls bd_free_space() only for DKIOCFREE.  Count only the test
 * pool's TRIMs.
 */
fbt::vdev_disk_io_start:entry
/stringof(args[0]->io_spa->spa_name) == "$TESTPOOL"/
{
	self->vdisk = 1;
}

fbt::vdev_disk_io_start:return { self->vdisk = 0; }

/*
 * Each ioctl gets an id, which active[] holds for the thread while the ioctl
 * runs.  A free records the id and thread of the ioctl that submitted it, so
 * its completion can tell whether that ioctl is still running.
 */
fbt::bd_free_space:entry
/self->vdisk/
{
	self->id = timestamp;
	active[curthread] = self->id;
	this->tq = (taskq_t *)curthread->t_taskq;
	@taskq[this->tq != NULL ? stringof(this->tq->tq_name) : "-"] = count();
}

fbt::bd_submit:entry
/self->id && args[1]->i_public.x_dfl != NULL/
{
	pending[args[1]->i_bp] = self->id;
	owner[args[1]->i_bp] = curthread;
	@frees = sum(1);
}

fbt::biodone:entry
/pending[args[0]]/
{
	@late = sum(active[owner[args[0]]] != pending[args[0]]);
	pending[args[0]] = 0;
	owner[args[0]] = 0;
}

fbt::bd_free_space:return
/self->id/
{
	@total = sum(1);
	active[curthread] = 0;
	self->id = 0;
}

END
{
	printa("%@d %@d %@d\n", @total, @frees, @late);
	printa("taskq %s %@d\n", @taskq);
}
EOF

dtrace -s $DSCRIPT -o $OUT 2>$ERR &
dtpid=$!
typeset -i tries=0
until grep -q '^ready$' $OUT 2>/dev/null; do
	((tries++ < 60)) || log_fail "dtrace did not start: $(cat $ERR)"
	sleep 1
done

log_must zpool create -f $TESTPOOL $DISK1
for i in {1..8}; do
	log_must mkfile 64m /$TESTPOOL/file.$i
done
sync_pool $TESTPOOL
log_must rm /$TESTPOOL/file.*
sync_pool $TESTPOOL
log_must zfs set sync=always $TESTPOOL
rm -f $STOP
for i in {1..16}; do
	sync_writer /$TESTPOOL/sync.$i &
	wrpids="$wrpids $!"
done
log_must zpool trim $TESTPOOL
typeset -i deadline=$(( $(date +%s) + TRIM_SECS ))
while ! trim_prog_line $TESTPOOL $DISK1 | grep -q completed &&
    (( $(date +%s) < deadline )); do
	sleep 1
done
#
# Cancelling waits for the TRIMs in flight, so every DKIOCFREE has returned
# when it does.  The TRIM may have completed just before.
#
if ! zpool trim -c $TESTPOOL 2>/dev/null &&
    ! trim_prog_line $TESTPOOL $DISK1 | grep -q completed; then
	log_fail "could not cancel the TRIM"
fi
stop_writers

kill -0 $dtpid 2>/dev/null || log_fail "dtrace exited early: $(cat $ERR)"
kill -TERM $dtpid
wait $dtpid
typeset -i dtstatus=$?
dtpid=
((dtstatus == 0)) || log_fail "dtrace exited with $dtstatus: $(cat $ERR)"
log_note "$(cat $OUT)"
#
# If DTrace dropped data or hit a probe error, an ioctl or a free may be
# missing, so the counts are not reliable.
#
if grep -qE 'drops|error' $ERR; then
	log_fail "dtrace lost data: $(cat $ERR)"
fi
read -r total frees late <<<"$(awk 'NF == 3 && $1 != "taskq"' $OUT)"
log_note "$total DKIOCFREE ioctls submitted $frees frees," \
    "$late completed after the ioctl returned"
((total > 0)) || log_fail "TRIM issued no DKIOCFREE"
((late == 0)) || log_fail "$late of $frees frees completed after their" \
    "DKIOCFREE returned"

#
# A zio interrupt taskq is named <type>_intr or <type>_intr_high, with a
# _<n> suffix when there is more than one of them.
#
intr=$(awk '$1 == "taskq" && $2 ~ /_intr(_high)?(_[0-9]+)?$/ { n += $3 }
    END { print n + 0 }' $OUT)
((intr == 0)) || log_fail "$intr DKIOCFREE ioctls ran in a zio interrupt" \
    "taskq"
((total >= MIN_IOCTLS)) || log_unsupported "only $total DKIOCFREE ioctls" \
    "in $TRIM_SECS seconds, fewer than $MIN_IOCTLS"

log_pass "DKIOCFREE from ZFS returns only after the device frees the blocks"
