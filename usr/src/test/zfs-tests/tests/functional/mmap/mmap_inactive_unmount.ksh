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
#	A forced unmount can run while zfs_inactive() writes out the dirty
#	pages of a file whose last mapping has just gone away.  The unmount
#	succeeds, and the file keeps the pages.
#
# STRATEGY:
#	1. Create a pool whose txgs sync only when something waits for them,
#	   and a file system holding a 1M file.  Mount it again, with name
#	   normalization, so that no name cache entry holds the file.  Turn
#	   off fsflush, so that dirty pages stay dirty.
#	2. Map the file shared, close it and dirty its pages, so that
#	   unmapping it drops its last hold, and zfs_inactive() writes the
#	   pages out.
#	3. Slow the pool's I/O with "zinject -D", and write another file, so
#	   that the zil_close() of "zfs unmount -f" waits for a txg that takes
#	   seconds to sync.
#	4. Unmap the file while that txg syncs (DTrace says when), so that
#	   the pages are written in the next txg.
#	5. The unmount succeeds, the page write isn't logged into the zil
#	   being closed, and the file has the new contents when it is mounted
#	   again.  The timing is checked from the DTrace output, and the test
#	   tries up to 3 times until it works out.
#

verify_runnable "global"

typeset DP_DIR=$TEST_BASE_DIR/inactive_unmount
typeset DP_VDEV=$DP_DIR/vdev
typeset DP_POOL=$TESTPOOL1
typeset DP_FS=$DP_POOL/$TESTFS
typeset DP_MNT=/$DP_FS
typeset DP_PY=$DP_DIR/unmap.py
typeset DP_D=$DP_DIR/inactive.d
typeset DP_OUT=$DP_DIR/inactive.out
typeset dp_hpid="" dp_dpid="" dp_opid=""
typeset dp_pageflush=$(get_tunable dopageflush)
typeset dp_txg_timeout=$(get_tunable zfs_txg_timeout)
typeset -i dp_hit=0

function dp_reap # pid ...
{
	typeset p
	typeset -i t

	for p in "$@"; do
		t=30
		while kill -0 $p 2>/dev/null && ((t-- > 0)); do
			sleep 1
		done
		kill -0 $p 2>/dev/null && log_note "process $p still running"
	done
}

function dp_stop
{
	zinject -c all >/dev/null 2>&1
	[[ -n $dp_hpid ]] && touch $DP_DIR/go
	[[ -n $dp_dpid ]] && kill $dp_dpid >/dev/null 2>&1
	dp_reap $dp_hpid $dp_dpid $dp_opid
	dp_hpid=""
	dp_dpid=""
	dp_opid=""
}

function cleanup
{
	set_tunable32 dopageflush $dp_pageflush
	set_tunable32 zfs_txg_timeout $dp_txg_timeout
	dp_stop
	poolexists $DP_POOL && destroy_pool $DP_POOL
	rm -rf $DP_DIR
}

function dp_mkfiles
{
	log_must mkdir -p $DP_DIR
	cat > $DP_PY <<'EOF'
# unmap.py <file> <dir>: map the file shared, close it, and dirty every page;
# write what the file should then hold to <dir>/expect and create
# <dir>/dirty.  Once <dir>/go exists, unmap it, which drops the file's last
# hold.  This uses mmap(2) through ctypes because Python's mmap module keeps
# a dup of the file descriptor, which would hold the file.
import ctypes, os, sys, time
path, d = sys.argv[1:3]
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, ctypes.c_long)
libc.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
fd = os.open(path, os.O_RDWR)
size = os.fstat(fd).st_size
# PROT_READ | PROT_WRITE, MAP_SHARED
p = libc.mmap(None, size, 3, 1, fd, 0)
if p is None or p == ctypes.c_void_p(-1).value:
	sys.exit("mmap: " + os.strerror(ctypes.get_errno()))
os.close(fd)
buf = (ctypes.c_ubyte * size).from_address(p)
for off in range(0, size, os.sysconf("SC_PAGESIZE")):
	buf[off] ^= 0xff
with open(os.path.join(d, "expect"), "wb") as f:
	f.write(ctypes.string_at(p, size))
open(os.path.join(d, "dirty"), "w").close()
while not os.path.exists(os.path.join(d, "go")):
	time.sleep(0.01)
if libc.munmap(p, size) != 0:
	sys.exit("munmap: " + os.strerror(ctypes.get_errno()))
EOF
	cat > $DP_D <<'EOF'
#pragma D option quiet
#pragma D option switchrate=100hz
/*
 * $1: pid that unmaps the file, $2: pool, $3: the file's object number.
 * "Z" lines are the unmount's zil_close() and its txg wait, "T" lines are
 * zfs_inactive()'s page write.  Each line starts with the time in
 * microseconds: lines from different CPUs can come out of order.
 */
inline string pool = $$2;
uint64_t waitfor, syncing, synced;

BEGIN
{
	printf("ready\n");
}

fbt::spa_sync:entry
/stringof(args[0]->spa_name) == pool/
{
	self->txg = arg1;
	syncing = arg1;
}

fbt::spa_sync:entry
/self->txg && waitfor != 0 && arg1 >= waitfor/
{
	printf("%d Z syncing %d\n", timestamp / 1000, arg1);
	waitfor = 0;
}

fbt::spa_sync:return
/self->txg/
{
	synced = self->txg;
	syncing = 0;
	self->txg = 0;
}

fbt::zil_close:entry
/stringof(args[0]->zl_spa->spa_name) == pool/
{
	self->zc = 1;
	printf("%d Z zil_close\n", timestamp / 1000);
}

fbt::zil_commit:entry
/self->zc/
{
	self->cm = 1;
}

fbt::zil_commit:return
/self->zc/
{
	self->cm = 0;
}

fbt::txg_wait_synced:entry
/self->zc && !self->cm/
{
	printf("%d Z waits for txg %d (syncing %d, synced %d)\n",
	    timestamp / 1000, arg1, syncing, synced);
	waitfor = arg1;
}

fbt::txg_wait_synced:entry
/self->zc && !self->cm && syncing != 0 && syncing >= arg1/
{
	printf("%d Z syncing %d\n", timestamp / 1000, syncing);
	waitfor = 0;
}

fbt::zil_close:return
/self->zc/
{
	printf("%d Z zil_close done\n", timestamp / 1000);
	self->zc = 0;
	self->cm = 0;
	waitfor = 0;
}

fbt::zfs_inactive:entry
/pid == $1 && ((znode_t *)args[0]->v_data)->z_id == $3/
{
	self->in = 1;
	printf("%d T inactive\n", timestamp / 1000);
}

fbt::dmu_tx_assign:entry
/self->in/
{
	self->tx = args[0];
}

fbt::dmu_tx_assign:return
/self->tx/
{
	printf("%d T assigned %d rc %d\n", timestamp / 1000,
	    self->tx->tx_txg, arg1);
	self->tx = 0;
}

fbt::zfs_log_write:entry
/self->in/
{
	printf("%d T log %x\n", timestamp / 1000, arg0);
}

fbt::zfs_inactive:return
/self->in/
{
	printf("%d T inactive done\n", timestamp / 1000);
	self->in = 0;
}
EOF
}

#
# Wait up to $1 seconds for a line of DTrace output that matches $2; give up
# early if one that matches $3 comes first.
#
function dp_wait
{
	typeset -i t=$(($1 * 10))

	while ! grep -q "$2" $DP_OUT 2>/dev/null; do
		[[ -n $3 ]] && grep -q "$3" $DP_OUT 2>/dev/null && return 1
		((t-- == 0)) && return 1
		sleep 0.1
	done
	return 0
}

# The time of the first line of DTrace output that matches $1, or 0.
function dp_time
{
	nawk -v p="$1" '$0 ~ p { t = $1; exit }
	    END { print (t == "" ? 0 : t) }' $DP_OUT
}

#
# Wait up to $1 seconds for the forced unmount, and return its exit status.
#
function dp_wait_op
{
	typeset -i t=$1

	while kill -0 $dp_opid 2>/dev/null; do
		((t-- == 0)) && log_fail "the forced unmount hung"
		sleep 1
	done
	wait $dp_opid
	typeset -i rc=$?
	dp_opid=""
	return $rc
}

#
# A pool with a file system holding a 1M file, mapped by unmap.py, with its
# pages dirty, and the DTrace program running.
#
function dp_setup
{
	typeset -i t
	typeset obj

	dp_stop
	poolexists $DP_POOL && destroy_pool $DP_POOL
	rm -f $DP_VDEV $DP_OUT $DP_DIR/dirty $DP_DIR/go $DP_DIR/expect

	log_must mkfile 256m $DP_VDEV
	log_must zpool create -f -O canmount=off $DP_POOL $DP_VDEV
	log_must zfs create -o recordsize=128k -o compression=off \
	    -o normalization=formD $DP_FS
	log_must dd if=/dev/urandom of=$DP_MNT/file bs=128k count=8
	# Mount it again, so that no name cache entry holds the file.
	log_must zfs unmount $DP_FS
	log_must zfs mount $DP_FS
	obj=$(ls -i $DP_MNT/file | nawk '{ print $1 }')

	python $DP_PY $DP_MNT/file $DP_DIR > $DP_DIR/unmap.out 2>&1 &
	dp_hpid=$!
	t=60
	until [[ -e $DP_DIR/dirty ]]; do
		kill -0 $dp_hpid 2>/dev/null ||
		    log_fail "unmap.py failed: $(cat $DP_DIR/unmap.out)"
		((t-- == 0)) && log_fail "unmap.py didn't map the file"
		sleep 0.5
	done

	dtrace -s $DP_D $dp_hpid $DP_POOL $obj > $DP_OUT 2>&1 &
	dp_dpid=$!
	t=60
	until grep -q "^ready" $DP_OUT 2>/dev/null; do
		kill -0 $dp_dpid 2>/dev/null ||
		    log_fail "dtrace failed: $(cat $DP_OUT)"
		((t-- == 0)) && log_fail "dtrace didn't start"
		sleep 0.5
	done
}

#
# One try: a forced unmount, with the file unmapped while zil_close() waits
# for a syncing txg.  Sets dp_hit if the timing worked out.
#
function dp_try
{
	typeset -li rc waited asg ta tc

	dp_setup
	#
	# Slow the pool's I/O.  Sync it first, so that no txg sync from the
	# remount is left to queue its writes ahead of the ones we time.
	#
	log_must zpool sync $DP_POOL
	log_must eval "zinject -d $DP_VDEV -D 300:1 $DP_POOL >/dev/null"
	#
	# Dirty the open txg, and the zil, so that zil_close() waits for a
	# txg whose (delayed) writes take seconds.
	#
	log_must dd if=/dev/urandom of=$DP_MNT/other bs=128k count=8
	zfs unmount -f $DP_FS > $DP_DIR/op.out 2>&1 &
	dp_opid=$!
	if dp_wait 60 " Z syncing " " Z zil_close done"; then
		log_must touch $DP_DIR/go
		dp_wait 30 " T inactive done"
	fi
	log_must zinject -c all
	dp_wait_op 120
	rc=$?
	dp_stop
	log_note "DTrace output:"
	cat $DP_OUT
	((rc == 0)) || log_fail "zfs unmount -f failed: $(cat $DP_DIR/op.out)"

	waited=$(nawk '/ Z waits for txg / { print $6; exit }' $DP_OUT)
	asg=$(nawk '/ T assigned / { print $4; exit }' $DP_OUT)
	ta=$(dp_time " T assigned ")
	tc=$(dp_time " Z zil_close done")
	if ((waited == 0 || asg <= waited)) ||
	    ((ta == 0 || tc == 0 || ta > tc)); then
		log_note "the pages weren't written while zil_close() waited"
		return
	fi
	dp_hit=1
	log_note "pages written in txg $asg while zil_close() waited for" \
	    "txg $waited"
	grep -q " T log " $DP_OUT &&
	    log_fail "the pages were logged into the zil being closed"
	log_must zfs mount $DP_FS
	[[ $(sha256digest $DP_MNT/file) == $(sha256digest $DP_DIR/expect) ]] ||
	    log_fail "the pages written during the forced unmount were lost"
}

log_assert "A forced unmount can run while zfs_inactive() writes out a" \
    "file's dirty pages"
log_onexit cleanup

[[ -n $dp_pageflush && -n $dp_txg_timeout ]] ||
    log_fail "can't read the tunables"
# No fsflush, so that the pages stay dirty; no txg syncs but those that
# something waits for.
log_must set_tunable32 dopageflush 0
log_must set_tunable32 zfs_txg_timeout 600

dp_mkfiles
for ((try = 1; try <= 3 && !dp_hit; try++)); do
	log_note "try $try"
	dp_try
done
((dp_hit)) || log_fail "the timing never worked out"

log_pass "A forced unmount can run while zfs_inactive() writes out a" \
    "file's dirty pages"
