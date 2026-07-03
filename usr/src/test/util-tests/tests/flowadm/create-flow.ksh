#! /usr/bin/ksh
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

# These tests assert that flow priorties and other properties configured on a
# flow during creation are accurately reflected in MAC itself.
#
# Since these rely on mdb output, these tests will need to be revisited if
# any of the data structures are modified, enums renumbered, etc. If these tests
# are significantly expanded in future it would be worth pulling these internal
# checks to a ktest(8) module.

unalias -a
set -o pipefail
export LANG=C.UTF-8

fl_exit=0
fl_stub="UTILtest_stub$$"
fl_vnic="UTILtest_vnic$$"
fl_flow="UTILtest_flow$$"

typeset -A fl_prio_opts
fl_prio_opts["none"]=""
fl_prio_opts["low"]="-ppriority=low"
fl_prio_opts["medium"]="-ppriority=medium"
fl_prio_opts["high"]="-ppriority=high"

typeset -A fl_prios
fl_prios["none"]=""
fl_prios["low"]="MPL_LOW"
fl_prios["medium"]="MPL_MEDIUM"
fl_prios["high"]="MPL_HIGH"

function fatal
{
	typeset msg="$*"
	echo "TEST FAILED: $msg" >&2
	exit 1
}

function warn
{
	typeset msg="$*"
	echo "TEST FAILED: $msg" >&2
	fl_exit=1
}

function cleanup
{
	dladm delete-vnic ${fl_vnic} 2> /dev/null
	dladm delete-etherstub ${fl_stub} 2>/dev/null
}

function setup
{
	dladm create-etherstub ${fl_stub} || \
		fatal "failed to create stub ${fl_stub}"

	if ! dladm create-vnic -l ${fl_stub} ${fl_vnic}; then
		cleanup
		fatal "failed to create vnic ${fl_vnic}"
	fi
}

# Within a struct/union type of name $1, extract the type name for its field $2
# and verify that it equals $3.
function assert_mdb_typename
{
	typeset ty=$(mdb -ke "::print -t $1 $2" | cut -d' ' -f1 | head -n 1)
	if [[ $ty != $3 ]]; then
		fatal $2 "type changed from" $3 "to" $ty
	fi
}

function kernel_types_match_expected
{
	# Check that these fields have the correct type and that the enum
	# variants we're looking for are still named. We need flow_entry_t to be
	# defined (AKA struct flow_entry_s), and the calculated priority will go
	# into fe_effective_props.
	#
	# Pulling these out of ctfdump output is less than ideal, in particular
	# because mac_priority_level_t is a typedef -> anonymous enum, so use
	# mdb to verify what we can.
	assert_mdb_typename flow_entry_t fe_effective_props mac_resource_props_t

	# Now, we want to check that fe_effective_props itself contains the
	# fields mrp_mask and mrp_priority and that these have the right types.
	assert_mdb_typename flow_entry_t fe_effective_props.mrp_mask uint32_t
	assert_mdb_typename flow_entry_t fe_effective_props.mrp_priority \
		mac_priority_level_t

	# Finally, ensure our expectations around enum variant naming are still
	# correct.
	typeset variants=$(mdb -ke '::enum mac_priority_level_t' | tail -n +2 |\
		tr -s ' ' | cut -d' ' -f3)
	for c in "${!fl_prios[@]}"; do
		typeset prio="${fl_prios[$c]}"
		if [[ -n $prio ]]; then
			if ! echo "${variants}" | grep -Fx $prio > /dev/null;
			then
				fatal "mac_priority_level_t did not contain" \
					"expected variant '$prio'"
			fi
		fi
	done

	# Sadly, MRP_PRIORITY is `#define`'d into being rather than a true enum,
	# so we can't verify that it equals 0x8 in the current bits.
}

function test_create_with_priority_inner
{
	typeset kdb_prio="${fl_prios[$2]}"

	typeset flow_addr=$(mdb -ke "::mac_flow" | \
		awk -v fname="${fl_flow}" '$2 == fname { print $1 }')

	if [[ -z $flow_addr ]]; then
		warn "$1($2) -- could not find flow ${fl_flow} in mdb"
		return
	fi

	typeset flow_flags=$(mdb -ke "${flow_addr}::print flow_entry_t \
		fe_effective_props.mrp_mask" | \
		awk '{ print $3 }')
	typeset flow_prio=$(mdb -ke "${flow_addr}::print flow_entry_t \
		fe_effective_props.mrp_priority" | \
		awk '{ print $4 }' | tr -d '()')

	typeset expt_prio="MPL_MEDIUM"
	if [[ $2 != "none" ]]; then
		expt_prio="${fl_prios[$2]}"
	fi

	if [[ $flow_flags != "0x8" ]] || [[ $flow_prio != $expt_prio ]]; then
		warn "$1($2) -- prio/flags are ${flow_prio}/${flow_flags}," \
			"wanted ${expt_prio}/0x8"
	fi
}

function test_create_with_priority
{
	typeset flags="${fl_prio_opts[$1]}"

	flowadm add-flow -l ${fl_vnic} -a transport=udp,local_port=2020 \
		${flags} ${fl_flow} || fatal "$0($1) -- failed to create flow"
	test_create_with_priority_inner $0 $1
	flowadm remove-flow ${fl_flow} || \
		fatal "$0($1) -- failed to delete flow"
}

trap cleanup EXIT

# Before running the tests themselves, verify that various types we'll be
# accessing in mdb are defined as we expect them to be.
kernel_types_match_expected

setup
for c in "${!fl_prio_opts[@]}"; do
	test_create_with_priority $c
done
cleanup

if (( fl_exit == 0 )); then
	printf "All tests passed successfully\n"
fi
exit $fl_exit
