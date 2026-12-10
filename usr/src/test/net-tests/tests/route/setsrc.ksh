#!/usr/bin/ksh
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
# Check that the source address of an RTF_SETSRC route is reported in the
# routing MIB, and that it matches what we get from the routing socket. Routes
# are added with and without a source address and then changed, for both IPv4
# and IPv6. Everything is done on a simnet using addresses reserved for
# documentation.
#

export PATH=/usr/sbin:/usr/bin

typeset -r dir=$(dirname "$0")
typeset -r link="rsrc$$_0"
typeset -i failures=0
typeset -a routes=()

function fatal {
	print -u2 -- "$*"
	exit 1
}

function cleanup {
	typeset r

	for r in "${routes[@]}"; do
		route -n delete $r >/dev/null 2>&1
	done
	ipadm delete-if "$link" >/dev/null 2>&1
	dladm delete-simnet "$link" >/dev/null 2>&1
}

trap cleanup EXIT

function run {
	print -- "+ $*"
	"$@" || fatal "Command failed"
}

function check {
	typeset net=$1 src=$2

	print -- "+ expect $net source $src"
	if ! "$dir/mibsrc" "$net" "$src"; then
		print -u2 -- "FAIL: $net source $src"
		((failures++))
	fi
}

function wait_addr {
	typeset obj=$1 state
	typeset -i i

	for ((i = 0; i < 20; i++)); do
		state=$(ipadm show-addr -p -o state "$obj")
		[[ "$state" == ok ]] && return
		sleep 1
	done
	fatal "$obj did not reach the ok state, last state '$state'"
}

function test_family {
	typeset af=$1 plen=$2 addr1=$3 addr2=$4 gw=$5 net1=$6 net2=$7

	run ipadm create-addr -t -T static -a "$addr1/$plen" "$link/${af}a"
	run ipadm create-addr -t -T static -a "$addr2/$plen" "$link/${af}b"
	wait_addr "$link/${af}a"
	wait_addr "$link/${af}b"

	routes+=("-$af $net1 $gw" "-$af $net2 $gw")

	run route -n add "-$af" "$net1" "$gw" -setsrc "$addr1"
	check "$net1" "$addr1"

	run route -n add "-$af" "$net2" "$gw"
	check "$net2" none

	run route -n change "-$af" "$net1" "$gw" -setsrc "$addr2"
	check "$net1" "$addr2"

	run route -n change "-$af" "$net2" "$gw" -setsrc "$addr1"
	check "$net2" "$addr1"
}

(($(id -u) == 0)) || fatal "This test must be run as root"

run dladm create-simnet -t "$link"
run ipadm create-if -t "$link"
# A static IPv6 address cannot be added without a link-local address.
run ipadm create-addr -t -T addrconf "$link/ll"

test_family inet 24 192.0.2.10 192.0.2.11 192.0.2.1 \
    198.51.100.0/24 203.0.113.0/24
test_family inet6 64 2001:db8:5e75:1::10 2001:db8:5e75:1::11 \
    2001:db8:5e75:1::1 2001:db8:5e75:2::/64 2001:db8:5e75:3::/64

((failures == 0)) || fatal "$failures check(s) failed"
print "All tests passed"
