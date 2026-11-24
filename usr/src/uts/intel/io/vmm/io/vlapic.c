/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2011 NetApp, Inc.
 * All rights reserved.
 * Copyright (c) 2019 Joyent, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY NETAPP, INC ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL NETAPP, INC OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */
/* This file is dual-licensed; see usr/src/contrib/bhyve/LICENSE */

/*
 * Copyright 2014 Pluribus Networks Inc.
 * Copyright 2018 Joyent, Inc.
 * Copyright 2026 Oxide Computer Company
 */

#include <sys/cdefs.h>

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/kmem.h>
#include <sys/mutex.h>
#include <sys/systm.h>

#include <x86/specialreg.h>
#include <x86/apicreg.h>

#include <machine/clock.h>

#include <machine/vmm.h>
#include <sys/vmm_kernel.h>

#include "vmm_lapic.h"
#include "vmm_stat.h"

#include "vlapic.h"
#include "vlapic_priv.h"
#include "vioapic.h"


/*
 * The 4 high bits of a given interrupt vector represent its priority.  The same
 * is true for the contents of the TPR when it is used to calculate the ultimate
 * PPR of an APIC - the 4 high bits hold the priority.
 */
#define	PRIO(x)			((x) & 0xf0)

#define	VLAPIC_VERSION		(0x14)

/*
 * The 'vlapic->timer_lock' is used to provide mutual exclusion between the
 * vlapic_callout_handler() and vcpu accesses to:
 * - timer_freq_bt, timer_period_bt, timer_fire_bt
 * - timer LVT register
 */
#define	VLAPIC_TIMER_LOCK(vlapic)	mutex_enter(&((vlapic)->timer_lock))
#define	VLAPIC_TIMER_UNLOCK(vlapic)	mutex_exit(&((vlapic)->timer_lock))
#define	VLAPIC_TIMER_LOCKED(vlapic)	MUTEX_HELD(&((vlapic)->timer_lock))

/*
 * APIC timer frequency:
 * - arbitrary but chosen to be in the ballpark of contemporary hardware.
 * - power-of-two to avoid loss of precision when calculating times
 */
#define	VLAPIC_BUS_FREQ		(128 * 1024 * 1024)

#define	APICBASE_ADDR_MASK	0xfffffffffffff000UL

#define	APICBASE_STATE_MASK	(APICBASE_X2APIC | APICBASE_ENABLED)

typedef enum apicbase_state {
	ABS_DISABLED = 0,
	ABS_XAPIC = APICBASE_ENABLED,
	ABS_X2APIC = APICBASE_ENABLED | APICBASE_X2APIC,
	ABS_INVALID = APICBASE_X2APIC,
} apicbase_state_t;

#define	APIC_VALID_MASK_ESR	(APIC_ESR_SEND_CS_ERROR | \
		APIC_ESR_RECEIVE_CS_ERROR | APIC_ESR_SEND_ACCEPT | \
		APIC_ESR_RECEIVE_ACCEPT | APIC_ESR_SEND_ILLEGAL_VECTOR | \
		APIC_ESR_RECEIVE_ILLEGAL_VECTOR | APIC_ESR_ILLEGAL_REGISTER)

static void vlapic_set_error(struct vlapic *, uint32_t, bool);
static void vlapic_callout_handler(void *arg);

static __inline bool
apicbase_x2mode(uint64_t base)
{
	return ((base & APICBASE_X2APIC) != 0);
}

static __inline bool
vlapic_x2mode(const struct vlapic *vlapic)
{
	return (apicbase_x2mode(vlapic->msr_apicbase));
}

bool
vlapic_hw_disabled(const struct vlapic *vlapic)
{
	return ((vlapic->msr_apicbase & APICBASE_ENABLED) == 0);
}

static __inline bool
vlapic_sw_disabled(const struct vlapic *vlapic)
{
	const struct LAPIC *lapic = vlapic->apic_page;

	return ((lapic->svr & APIC_SVR_ENABLE) == 0);
}

static __inline bool
vlapic_enabled(const struct vlapic *vlapic)
{
	return (!vlapic_hw_disabled(vlapic) && !vlapic_sw_disabled(vlapic));
}

static __inline uint32_t
vlapic_get_id_for_mode(const struct vlapic *vlapic, bool x2mode)
{
	/*
	 * The 8-bit APIC ID in xAPIC mode means that vCPUs above 255 will alias
	 * the low vCPUs and vCPU 255 gets the broadcast ID.  A guest is
	 * expected to switch to x2APIC mode to uniquely address those vCPUs.
	 */
	if (x2mode)
		return (vlapic->vcpuid);
	else
		return ((uint32_t)(vlapic->vcpuid & 0xff) << 24);
}

static __inline uint32_t
vlapic_get_id(const struct vlapic *vlapic)
{

	return (vlapic_get_id_for_mode(vlapic, vlapic_x2mode(vlapic)));
}

static uint32_t
x2apic_ldr(const struct vlapic *vlapic)
{
	int apicid;
	uint32_t ldr;

	apicid = vlapic_get_id(vlapic);
	ldr = 1 << (apicid & 0xf);
	ldr |= (apicid & 0xffff0) << 12;
	return (ldr);
}

static __inline apicbase_state_t
apicbase_get_state(uint64_t base)
{
	return (base & APICBASE_STATE_MASK);
}

/*
 * Should attempts to change the APIC base address be explicitly rejected, or
 * silently ignored?
 */
int vlapic_gp_on_addr_change = 1;

/*
 * Process a requested write to the APICBASE register.  This returns false if
 * the proposed new value is invalid (due to reserved bits being set, or if it
 * represents an illegal state change).
 */
static bool
vlapic_apicbase_write_handler(struct vlapic *vlapic, uint64_t val)
{
	struct LAPIC *lapic = vlapic->apic_page;
	const apicbase_state_t old =
	    apicbase_get_state(vlapic->msr_apicbase);
	const apicbase_state_t target = apicbase_get_state(val);

	/* Reject changes to reserved bits */
	if ((val & APICBASE_RESERVED) != 0) {
		return (false);
	}

	/*
	 * Reject invalid state transitions:
	 * - Anything -> Invalid
	 * - x2APIC -> xAPIC (must go through disabled first)
	 * - Disabled -> x2APIC (must go through xAPIC first)
	 *
	 * We do not allow the vLAPIC to enter the Invalid state and so
	 * attempting to transition from that state is a bug.
	 */
	VERIFY3U(old, !=, ABS_INVALID);
	if (target == ABS_INVALID ||
	    (target == ABS_XAPIC && old == ABS_X2APIC) ||
	    (target == ABS_X2APIC && old == ABS_DISABLED)) {
		return (false);
	}

	/* We do not presently allow the LAPIC access address to be modified. */
	if ((val & APICBASE_ADDR_MASK) != DEFAULT_APIC_BASE) {
		/*
		 * Explicitly rebuffing such requests with a #GP is the most
		 * straightforward way to handle the situation, but certain
		 * consumers (such as the KVM unit tests) may balk at the
		 * otherwise unexpected exception.
		 */
		if (vlapic_gp_on_addr_change) {
			return (false);
		}

		/* If silence is required, just ignore the address change. */
		val = (val & ~APICBASE_ADDR_MASK) | DEFAULT_APIC_BASE;
	}

	/* Ignore/override any attempt to change the read-only BSP flag */
	if (vlapic->vcpuid == 0) {
		val |= APICBASE_BSP;
	} else {
		val &= ~APICBASE_BSP;
	}

	vlapic->msr_apicbase = val;
	if (old != target) {
		/*
		 * The local APIC ID register contains the legacy local xAPIC ID
		 * in either the lower or upper 8 bits depending on the mode.
		 */
		lapic->id = vlapic_get_id(vlapic);
	}

	if (old == ABS_XAPIC && target == ABS_X2APIC) {
		/*
		 * APIC loads LDR with logical x2APIC ID during this transition,
		 * as the register becomes read-only.
		 */
		lapic->ldr = x2apic_ldr(vlapic);

		if (vlapic->ops.set_x2apic_mode) {
			(*vlapic->ops.set_x2apic_mode)(vlapic, true);
		}
	} else if (old == ABS_X2APIC && target == ABS_DISABLED) {
		/*
		 * Clear the previously calculated logical x2APIC ID.
		 *
		 * While the SDM/APM do not specify that this register be
		 * cleared when going through the x2APIC->Disabled transition,
		 * discarding a potentially nonsensical value seems reasonable.
		 */
		lapic->ldr = 0;

		if (vlapic->ops.set_x2apic_mode) {
			(*vlapic->ops.set_x2apic_mode)(vlapic, false);
		}
	} else if ((old == ABS_XAPIC && target == ABS_DISABLED) ||
	    (old == ABS_DISABLED && target == ABS_XAPIC)) {
		/*
		 * The Intel SDM says "prior initialization to the APIC may be
		 * lost" when transitioning to the Disabled state.
		 * For simplicity, we preserve the LAPIC state when
		 * transitioning between the xAPIC and Disabled states.
		 */
	} else {
		/* All valid transitions should be covered */
		VERIFY(old == target);
	}
	return (true);
}

/*
 * Place the vLAPIC in the specific `target` state while transitioning through
 * any necessary intermediate states.
 *
 * This is used by any non-guest initiated changes to the vLAPIC state to ensure
 * we always remain in a valid architectural state.
 */
static void
vlapic_apicbase_set_state(struct vlapic *vlapic, apicbase_state_t target)
{
	const apicbase_state_t old = apicbase_get_state(vlapic->msr_apicbase);

	VERIFY(target == ABS_DISABLED || target == ABS_XAPIC ||
	    target == ABS_X2APIC);

	if (old == ABS_X2APIC && target != ABS_X2APIC) {
		/* x2APIC -> xAPIC must go through Disabled first. */
		VERIFY(vlapic_apicbase_write_handler(vlapic,
		    DEFAULT_APIC_BASE | ABS_DISABLED));
	} else if (old == ABS_DISABLED && target == ABS_X2APIC) {
		/* Disabled -> x2APIC must go through xAPIC first. */
		VERIFY(vlapic_apicbase_write_handler(vlapic,
		    DEFAULT_APIC_BASE | ABS_XAPIC));
	}
	VERIFY(vlapic_apicbase_write_handler(vlapic,
	    DEFAULT_APIC_BASE | target));
}

void
vlapic_dfr_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic = vlapic->apic_page;

	lapic->dfr &= APIC_DFR_MODEL_MASK;
	lapic->dfr |= APIC_DFR_RESERVED;
}

void
vlapic_ldr_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic;

	lapic = vlapic->apic_page;

	/* LDR is read-only in x2apic mode */
	if (vlapic_x2mode(vlapic)) {
		/* Ignore write to LDR in x2APIC mode */
		lapic->ldr = x2apic_ldr(vlapic);
	} else {
		lapic->ldr &= ~APIC_LDR_RESERVED;
	}
}

void
vlapic_id_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic;

	/*
	 * In a departure from the architectural definition, we do not allow the
	 * APIC ID to be changed, so reset it back to our default value.
	 */
	lapic = vlapic->apic_page;
	lapic->id = vlapic_get_id(vlapic);
}

static int
vlapic_timer_divisor(uint32_t dcr)
{
	switch (dcr & 0xB) {
	case APIC_TDCR_1:
		return (1);
	case APIC_TDCR_2:
		return (2);
	case APIC_TDCR_4:
		return (4);
	case APIC_TDCR_8:
		return (8);
	case APIC_TDCR_16:
		return (16);
	case APIC_TDCR_32:
		return (32);
	case APIC_TDCR_64:
		return (64);
	case APIC_TDCR_128:
		return (128);
	default:
		panic("vlapic_timer_divisor: invalid dcr 0x%08x", dcr);
	}
}

static uint32_t
vlapic_get_ccr(struct vlapic *vlapic)
{
	struct LAPIC *lapic;
	uint32_t ccr;

	ccr = 0;
	lapic = vlapic->apic_page;

	VLAPIC_TIMER_LOCK(vlapic);
	if (callout_active(&vlapic->callout)) {
		/*
		 * If the timer is scheduled to expire in the future then
		 * compute the value of 'ccr' based on the remaining time.
		 */

		const hrtime_t now = gethrtime();
		if (vlapic->timer_fire_when > now) {
			ccr += hrt_freq_count(vlapic->timer_fire_when - now,
			    vlapic->timer_cur_freq);
		}
	}

	/*
	 * Clamp CCR value to that programmed in ICR - its theoretical maximum.
	 * Normal operation should never result in this being necessary.  Only
	 * strange circumstances due to state importation as part of instance
	 * save/restore or live-migration require such wariness.
	 */
	if (ccr > lapic->icr_timer) {
		ccr = lapic->icr_timer;
		vlapic->stats.vs_clamp_ccr++;
	}
	VLAPIC_TIMER_UNLOCK(vlapic);
	return (ccr);
}

static void
vlapic_update_divider(struct vlapic *vlapic)
{
	struct LAPIC *lapic = vlapic->apic_page;

	ASSERT(VLAPIC_TIMER_LOCKED(vlapic));

	vlapic->timer_cur_freq =
	    VLAPIC_BUS_FREQ / vlapic_timer_divisor(lapic->dcr_timer);
	vlapic->timer_period =
	    hrt_freq_interval(vlapic->timer_cur_freq, lapic->icr_timer);
}

void
vlapic_dcr_write_handler(struct vlapic *vlapic)
{
	/*
	 * Update the timer frequency and the timer period.
	 *
	 * XXX changes to the frequency divider will not take effect until
	 * the timer is reloaded.
	 */
	VLAPIC_TIMER_LOCK(vlapic);
	vlapic_update_divider(vlapic);
	VLAPIC_TIMER_UNLOCK(vlapic);
}

void
vlapic_esr_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic;

	lapic = vlapic->apic_page;
	lapic->esr = vlapic->esr_pending;
	vlapic->esr_pending = 0;
}

vcpu_notify_t
vlapic_set_intr_ready(struct vlapic *vlapic, int vector, bool level)
{
	struct LAPIC *lapic;
	uint32_t *irrptr, *tmrptr, mask, tmr;
	int idx;

	KASSERT(vector >= 0 && vector < 256, ("invalid vector %d", vector));

	lapic = vlapic->apic_page;
	if (!(lapic->svr & APIC_SVR_ENABLE)) {
		/* ignore interrupt on software-disabled APIC */
		return (VCPU_NOTIFY_NONE);
	}

	if (vector < 16) {
		vlapic_set_error(vlapic, APIC_ESR_RECEIVE_ILLEGAL_VECTOR,
		    false);

		/*
		 * If the error LVT is configured to interrupt the vCPU, it will
		 * have delivered a notification through that mechanism.
		 */
		return (VCPU_NOTIFY_NONE);
	}

	if (vlapic->ops.set_intr_ready) {
		return ((*vlapic->ops.set_intr_ready)(vlapic, vector, level));
	}

	idx = (vector / 32) * 4;
	mask = 1 << (vector % 32);
	tmrptr = &lapic->tmr0;
	irrptr = &lapic->irr0;

	/*
	 * Update TMR for requested vector, if necessary.
	 * This must be done prior to asserting the bit in IRR so that the
	 * proper TMR state is always visible before the to-be-queued interrupt
	 * can be injected.
	 */
	tmr = atomic_load_acq_32(&tmrptr[idx]);
	if ((tmr & mask) != (level ? mask : 0)) {
		if (level) {
			atomic_set_int(&tmrptr[idx], mask);
		} else {
			atomic_clear_int(&tmrptr[idx], mask);
		}
	}

	/* Now set the bit in IRR */
	atomic_set_int(&irrptr[idx], mask);

	return (VCPU_NOTIFY_EXIT);
}

static __inline uint32_t *
vlapic_get_lvtptr(struct vlapic *vlapic, uint32_t offset)
{
	struct LAPIC	*lapic = vlapic->apic_page;
	int		i;

	switch (offset) {
	case APIC_OFFSET_CMCI_LVT:
		return (&lapic->lvt_cmci);
	case APIC_OFFSET_TIMER_LVT ... APIC_OFFSET_ERROR_LVT:
		i = (offset - APIC_OFFSET_TIMER_LVT) >> 2;
		return ((&lapic->lvt_timer) + i);
	default:
		panic("vlapic_get_lvt: invalid LVT\n");
	}
}

static __inline int
lvt_off_to_idx(uint32_t offset)
{
	int index;

	switch (offset) {
	case APIC_OFFSET_CMCI_LVT:
		index = APIC_LVT_CMCI;
		break;
	case APIC_OFFSET_TIMER_LVT:
		index = APIC_LVT_TIMER;
		break;
	case APIC_OFFSET_THERM_LVT:
		index = APIC_LVT_THERMAL;
		break;
	case APIC_OFFSET_PERF_LVT:
		index = APIC_LVT_PMC;
		break;
	case APIC_OFFSET_LINT0_LVT:
		index = APIC_LVT_LINT0;
		break;
	case APIC_OFFSET_LINT1_LVT:
		index = APIC_LVT_LINT1;
		break;
	case APIC_OFFSET_ERROR_LVT:
		index = APIC_LVT_ERROR;
		break;
	default:
		index = -1;
		break;
	}
	KASSERT(index >= 0 && index <= VLAPIC_MAXLVT_INDEX, ("lvt_off_to_idx: "
	    "invalid lvt index %d for offset %x", index, offset));

	return (index);
}

static __inline uint32_t
vlapic_get_lvt(struct vlapic *vlapic, uint32_t offset)
{
	int idx;
	uint32_t val;

	idx = lvt_off_to_idx(offset);
	val = atomic_load_acq_32(&vlapic->lvt_last[idx]);
	return (val);
}

void
vlapic_lvt_write_handler(struct vlapic *vlapic, uint32_t offset)
{
	uint32_t *lvtptr, mask, val;
	struct LAPIC *lapic;
	int idx;

	lapic = vlapic->apic_page;
	lvtptr = vlapic_get_lvtptr(vlapic, offset);
	val = *lvtptr;
	idx = lvt_off_to_idx(offset);

	if (!(lapic->svr & APIC_SVR_ENABLE))
		val |= APIC_LVT_M;
	mask = APIC_LVT_M | APIC_LVT_DS | APIC_LVT_VECTOR;
	switch (offset) {
	case APIC_OFFSET_TIMER_LVT:
		mask |= APIC_LVTT_TM;
		break;
	case APIC_OFFSET_ERROR_LVT:
		break;
	case APIC_OFFSET_LINT0_LVT:
	case APIC_OFFSET_LINT1_LVT:
		mask |= APIC_LVT_TM | APIC_LVT_RIRR | APIC_LVT_IIPP;
		/* FALLTHROUGH */
	default:
		mask |= APIC_LVT_DM;
		break;
	}
	val &= mask;
	*lvtptr = val;
	atomic_store_rel_32(&vlapic->lvt_last[idx], val);
}

static void
vlapic_refresh_lvts(struct vlapic *vlapic)
{
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_CMCI_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_TIMER_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_THERM_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_PERF_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_LINT0_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_LINT1_LVT);
	vlapic_lvt_write_handler(vlapic, APIC_OFFSET_ERROR_LVT);
}

static void
vlapic_mask_lvts(struct vlapic *vlapic)
{
	struct LAPIC *lapic = vlapic->apic_page;

	lapic->lvt_cmci |= APIC_LVT_M;
	lapic->lvt_timer |= APIC_LVT_M;
	lapic->lvt_thermal |= APIC_LVT_M;
	lapic->lvt_pcint |= APIC_LVT_M;
	lapic->lvt_lint0 |= APIC_LVT_M;
	lapic->lvt_lint1 |= APIC_LVT_M;
	lapic->lvt_error |= APIC_LVT_M;
	vlapic_refresh_lvts(vlapic);
}

static int
vlapic_fire_lvt(struct vlapic *vlapic, uint_t lvt)
{
	uint32_t mode, reg, vec;
	vcpu_notify_t notify;

	reg = atomic_load_acq_32(&vlapic->lvt_last[lvt]);

	if (reg & APIC_LVT_M)
		return (0);
	vec = reg & APIC_LVT_VECTOR;
	mode = reg & APIC_LVT_DM;

	switch (mode) {
	case APIC_LVT_DM_FIXED:
		if (vec < 16) {
			vlapic_set_error(vlapic, APIC_ESR_SEND_ILLEGAL_VECTOR,
			    lvt == APIC_LVT_ERROR);
			return (0);
		}
		notify = vlapic_set_intr_ready(vlapic, vec, false);
		vcpu_notify_event_type(vlapic->vcpu, notify);
		break;
	case APIC_LVT_DM_NMI:
		(void) vm_inject_nmi(vlapic->vcpu);
		break;
	case APIC_LVT_DM_EXTINT:
		(void) vm_inject_extint(vlapic->vcpu);
		break;
	default:
		// Other modes ignored
		return (0);
	}
	return (1);
}

static uint_t
vlapic_active_isr(struct vlapic *vlapic)
{
	int i;
	uint32_t *isrp;

	isrp = &vlapic->apic_page->isr7;

	for (i = 7; i >= 0; i--, isrp -= 4) {
		uint32_t reg = *isrp;

		if (reg != 0) {
			uint_t vec = (i * 32) + bsrl(reg);

			if (vec < 16) {
				/*
				 * Truncate the illegal low vectors to value of
				 * 0, indicating that no active ISR was found.
				 */
				return (0);
			}
			return (vec);
		}
	}

	return (0);
}

/*
 * After events which might arbitrarily change the value of PPR, such as a TPR
 * write or an EOI, calculate that new PPR value and store it in the APIC page.
 */
static void
vlapic_update_ppr(struct vlapic *vlapic)
{
	int isrvec, tpr, ppr;

	isrvec = vlapic_active_isr(vlapic);
	tpr = vlapic->apic_page->tpr;

	/*
	 * Algorithm adopted from section "Interrupt, Task and Processor
	 * Priority" in Intel Architecture Manual Vol 3a.
	 */
	if (PRIO(tpr) >= PRIO(isrvec)) {
		ppr = tpr;
	} else {
		ppr = PRIO(isrvec);
	}

	vlapic->apic_page->ppr = ppr;
}

/*
 * When a vector is asserted in ISR as in-service, the PPR must be raised to the
 * priority of that vector, as the vCPU would have been at a lower priority in
 * order for the vector to be accepted.
 */
static void
vlapic_raise_ppr(struct vlapic *vlapic, int vec)
{
	struct LAPIC *lapic = vlapic->apic_page;
	int ppr;

	ppr = PRIO(vec);

	lapic->ppr = ppr;
}

void
vlapic_sync_tpr(struct vlapic *vlapic)
{
	vlapic_update_ppr(vlapic);
}

static VMM_STAT(VLAPIC_GRATUITOUS_EOI, "EOI without any in-service interrupt");

static void
vlapic_process_eoi(struct vlapic *vlapic)
{
	struct LAPIC	*lapic = vlapic->apic_page;
	uint32_t	*isrptr, *tmrptr;
	int		i;
	uint_t		idx, bitpos, vector;

	isrptr = &lapic->isr0;
	tmrptr = &lapic->tmr0;

	for (i = 7; i >= 0; i--) {
		idx = i * 4;
		if (isrptr[idx] != 0) {
			bitpos = bsrl(isrptr[idx]);
			vector = i * 32 + bitpos;

			isrptr[idx] &= ~(1 << bitpos);
			vlapic_update_ppr(vlapic);
			if ((tmrptr[idx] & (1 << bitpos)) != 0) {
				vioapic_process_eoi(vlapic->vm, vector);
			}
			return;
		}
	}
	vmm_stat_incr(vlapic->vcpu, VLAPIC_GRATUITOUS_EOI, 1);
}

static __inline int
vlapic_get_lvt_field(uint32_t lvt, uint32_t mask)
{

	return (lvt & mask);
}

static __inline int
vlapic_periodic_timer(struct vlapic *vlapic)
{
	uint32_t lvt;

	lvt = vlapic_get_lvt(vlapic, APIC_OFFSET_TIMER_LVT);

	return (vlapic_get_lvt_field(lvt, APIC_LVTT_TM_PERIODIC));
}

static VMM_STAT(VLAPIC_INTR_ERROR, "error interrupts generated by vlapic");

static void
vlapic_set_error(struct vlapic *vlapic, uint32_t mask, bool lvt_error)
{

	vlapic->esr_pending |= mask;

	/*
	 * Avoid infinite recursion if the error LVT itself is configured with
	 * an illegal vector.
	 */
	if (lvt_error)
		return;

	if (vlapic_fire_lvt(vlapic, APIC_LVT_ERROR)) {
		vmm_stat_incr(vlapic->vcpu, VLAPIC_INTR_ERROR, 1);
	}
}

static VMM_STAT(VLAPIC_INTR_TIMER, "timer interrupts generated by vlapic");

static void
vlapic_fire_timer(struct vlapic *vlapic)
{
	ASSERT(VLAPIC_TIMER_LOCKED(vlapic));

	if (vlapic_fire_lvt(vlapic, APIC_LVT_TIMER)) {
		vmm_stat_incr(vlapic->vcpu, VLAPIC_INTR_TIMER, 1);
	}
}

static VMM_STAT(VLAPIC_INTR_CMC,
	"corrected machine check interrupts generated by vlapic");

void
vlapic_fire_cmci(struct vlapic *vlapic)
{

	if (vlapic_fire_lvt(vlapic, APIC_LVT_CMCI)) {
		vmm_stat_incr(vlapic->vcpu, VLAPIC_INTR_CMC, 1);
	}
}

static VMM_STAT_ARRAY(LVTS_TRIGGERRED, VLAPIC_MAXLVT_INDEX + 1,
	"lvts triggered");

int
vlapic_trigger_lvt(struct vlapic *vlapic, int vector)
{
	if (!vlapic_enabled(vlapic)) {
		/*
		 * When the local APIC is global/hardware disabled,
		 * LINT[1:0] pins are configured as INTR and NMI pins,
		 * respectively.
		 */
		switch (vector) {
			case APIC_LVT_LINT0:
				(void) vm_inject_extint(vlapic->vcpu);
				break;
			case APIC_LVT_LINT1:
				(void) vm_inject_nmi(vlapic->vcpu);
				break;
			default:
				break;
		}
		return (0);
	}

	switch (vector) {
	case APIC_LVT_LINT0:
	case APIC_LVT_LINT1:
	case APIC_LVT_TIMER:
	case APIC_LVT_ERROR:
	case APIC_LVT_PMC:
	case APIC_LVT_THERMAL:
	case APIC_LVT_CMCI:
		if (vlapic_fire_lvt(vlapic, vector)) {
			vmm_stat_array_incr(vlapic->vcpu,
			    LVTS_TRIGGERRED, vector, 1);
		}
		break;
	default:
		return (EINVAL);
	}
	return (0);
}

static void
vlapic_callout_reset(struct vlapic *vlapic)
{
	callout_reset_hrtime(&vlapic->callout, vlapic->timer_fire_when,
	    vlapic_callout_handler, vlapic, C_ABSOLUTE);
}

static void
vlapic_callout_handler(void *arg)
{
	struct vlapic *vlapic = arg;

	VLAPIC_TIMER_LOCK(vlapic);
	if (callout_pending(&vlapic->callout))	/* callout was reset */
		goto done;

	if (!callout_active(&vlapic->callout))	/* callout was stopped */
		goto done;

	callout_deactivate(&vlapic->callout);

	vlapic_fire_timer(vlapic);

	/*
	 * We should not end up here with timer_period == 0, but to prevent a
	 * runaway periodic timer, it is checked anyways.
	 */
	if (vlapic_periodic_timer(vlapic) && vlapic->timer_period != 0) {
		/*
		 * Compute the delta between when the timer was supposed to
		 * fire and the present time.  We can depend on the fact that
		 * cyclics (which underly these callouts) will never be called
		 * early.
		 */
		const hrtime_t now = gethrtime();
		const hrtime_t delta = now - vlapic->timer_fire_when;
		if (delta >= vlapic->timer_period) {
			/*
			 * If we are so behind that we have missed an entire
			 * timer period, reset the time base rather than
			 * attempting to catch up.
			 */
			vlapic->timer_fire_when = now + vlapic->timer_period;
		} else {
			vlapic->timer_fire_when += vlapic->timer_period;
		}
		vlapic_callout_reset(vlapic);
	} else {
		/*
		 * Clear the target time so that logic can distinguish from a
		 * timer which has fired (where the value is zero) from one
		 * which is held pending due to the instance being paused (where
		 * the value is non-zero, but the callout is not pending).
		 */
		vlapic->timer_fire_when = 0;
	}
done:
	VLAPIC_TIMER_UNLOCK(vlapic);
}

void
vlapic_icrtmr_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic = vlapic->apic_page;

	VLAPIC_TIMER_LOCK(vlapic);
	vlapic->timer_period = hrt_freq_interval(vlapic->timer_cur_freq,
	    lapic->icr_timer);
	if (vlapic->timer_period != 0) {
		vlapic->timer_fire_when = gethrtime() + vlapic->timer_period;
		vlapic_callout_reset(vlapic);
	} else {
		vlapic->timer_fire_when = 0;
		callout_stop(&vlapic->callout);
	}
	VLAPIC_TIMER_UNLOCK(vlapic);
}

/*
 * Returns whether the given logical destination matches this APIC.
 *
 * The MDA (dest) is interpreted according to the APIC's own mode.  An x2APIC
 * treats a legacy (IOAPIC/MSI) destination as a zero-extended x2APIC ID (which
 * may carry more than 8 bits when a guest supports Extended Destination IDs;
 * see lapic_intr_msi()).
 */
static bool
vlapic_ldest_match(const struct vlapic *vlapic, uint32_t dest)
{
	const uint32_t ldr = vlapic->apic_page->ldr;
	const bool x2mode = vlapic_x2mode(vlapic);
	/* Cluster model is implied for x2APIC */
	const uint32_t dmodel = x2mode ?
	    APIC_DFR_MODEL_CLUSTER :
	    (vlapic->apic_page->dfr & APIC_DFR_MODEL_MASK);

	uint32_t ldest, mda_ldest;
	if (dmodel == APIC_DFR_MODEL_FLAT) {
		/*
		 * In the "Flat Model" the MDA is interpreted as an 8-bit wide
		 * bitmask. This model is only available in the xAPIC mode.
		 */
		ldest = ldr >> 24;
		mda_ldest = dest & 0xff;
	} else if (dmodel == APIC_DFR_MODEL_CLUSTER) {
		/*
		 * In the "Cluster Model" the MDA is used to identify a
		 * specific cluster and a set of APICs in that cluster.
		 */
		uint32_t cluster, mda_cluster;
		if (x2mode) {
			cluster = ldr >> 16;
			ldest = ldr & 0xffff;
			mda_cluster = dest >> 16;
			mda_ldest = dest & 0xffff;
		} else {
			cluster = ldr >> 28;
			ldest = (ldr >> 24) & 0xf;
			mda_cluster = (dest >> 4) & 0xf;
			mda_ldest = dest & 0xf;
		}
		if (cluster != mda_cluster)
			return (false);
	} else {
		/* Guest has configured a bad logical model for this vcpu. */
		return (false);
	}

	return ((mda_ldest & ldest) != 0);
}

/*
 * This function populates 'dmask' with the set of vcpus that match the
 * addressing specified by the (dest, phys, lowprio) tuple.  With 'lowprio',
 * at most one of the matching vcpus is selected.
 *
 * 'x2apic_bcast' specifies whether 'dest' is an x2APIC (32-bit) destination,
 * for which 0xffffffff is a broadcast, or a legacy (non-x2APIC) one, for which
 * 0xff is a broadcast to APICs in xAPIC mode.  Otherwise, 'dest' is
 * interpreted according to each target APIC's own mode.
 */
void
vlapic_calcdest(struct vm *vm, vcpuset_t *dmask, uint32_t dest, bool phys,
    bool lowprio, bool x2apic_bcast)
{
	vcpuset_t amask;
	int vcpuid;

	amask = vm_active_cpus(vm);

	if (x2apic_bcast && dest == 0xffffffff) {
		/*
		 * Broadcast in both logical and physical modes.
		 *
		 * Only an IPI may generate such a destination and it will
		 * never set 'lowprio' as that combination is unsupported.
		 */
		*dmask = amask;
		return;
	}

	/*
	 * A legacy destination of 0xff (from an IOAPIC or MSI with no extended
	 * destination bits, or an IPI from an APIC in xAPIC mode) is a
	 * broadcast only to APICs in xAPIC mode.
	 *
	 * Unlike real hardware though, we support delivering interrupts to
	 * APIC IDs 255+ in x2APIC mode without interrupt remapping by way of
	 * Extended Destination IDs.  In that case, 0xff may represent a dest
	 * of physical APIC ID 255 or logical cluster 0, members 0-7.
	 */
	const bool legacy_bcast = !x2apic_bcast && dest == 0xff;

	vcpuset_zero(dmask);
	if (phys && !legacy_bcast) {
		/*
		 * Physical mode: destination is APIC ID.
		 */
		vcpuid = vm_apicid2vcpuid(vm, dest);
		if (vcpuid >= 0 && vcpuid < VM_MAXCPU &&
		    vcpuset_isset(&amask, vcpuid)) {
			vcpuset_add(dmask, vcpuid);
		}
		return;
	}

	/*
	 * Logical mode, or a legacy broadcast in either mode: check each APIC
	 * individually.  In logical mode, an APIC matches if its LDR has a bit
	 * set that matches a bit in the ldest.
	 */
	for (vcpuid = vcpuset_find(&amask, 0); vcpuid != -1;
	    vcpuid = vcpuset_find(&amask, vcpuid + 1)) {
		const struct vlapic *vlapic = vm_lapic(vm_vcpu(vm, vcpuid));
		bool match;

		if (legacy_bcast && !vlapic_x2mode(vlapic)) {
			match = true;
		} else if (phys) {
			match = vcpuid == vm_apicid2vcpuid(vm, dest);
		} else {
			match = vlapic_ldest_match(vlapic, dest);
		}

		if (match) {
			vcpuset_add(dmask, vcpuid);
			if (lowprio)
				break;
		}
	}
}

static VMM_STAT(VLAPIC_IPI_SEND, "ipis sent from vcpu");
static VMM_STAT(VLAPIC_IPI_RECV, "ipis received by vcpu");

static void
vlapic_set_tpr(struct vlapic *vlapic, uint8_t val)
{
	struct LAPIC *lapic = vlapic->apic_page;

	if (lapic->tpr != val) {
		lapic->tpr = val;
		vlapic_update_ppr(vlapic);
	}
}

void
vlapic_set_cr8(struct vlapic *vlapic, uint64_t val)
{
	uint8_t tpr;

	if (val & ~0xf) {
		vm_inject_gp(vlapic->vcpu);
		return;
	}

	tpr = val << 4;
	vlapic_set_tpr(vlapic, tpr);
}

uint64_t
vlapic_get_cr8(const struct vlapic *vlapic)
{
	const struct LAPIC *lapic = vlapic->apic_page;

	return (lapic->tpr >> 4);
}

static bool
vlapic_is_icr_valid(uint64_t icrval)
{
	uint32_t mode = icrval & APIC_DELMODE_MASK;
	uint32_t level = icrval & APIC_LEVEL_MASK;
	uint32_t trigger = icrval & APIC_TRIGMOD_MASK;
	uint32_t shorthand = icrval & APIC_DEST_MASK;

	switch (mode) {
	case APIC_DELMODE_FIXED:
		if (trigger == APIC_TRIGMOD_EDGE)
			return (true);
		/*
		 * AMD allows a level assert IPI and Intel converts a level
		 * assert IPI into an edge IPI.
		 */
		if (trigger == APIC_TRIGMOD_LEVEL && level == APIC_LEVEL_ASSERT)
			return (true);
		break;
	case APIC_DELMODE_LOWPRIO:
	case APIC_DELMODE_SMI:
	case APIC_DELMODE_NMI:
	case APIC_DELMODE_INIT:
		if (trigger == APIC_TRIGMOD_EDGE &&
		    (shorthand == APIC_DEST_DESTFLD ||
		    shorthand == APIC_DEST_ALLESELF)) {
			return (true);
		}
		/*
		 * AMD allows a level assert IPI and Intel converts a level
		 * assert IPI into an edge IPI.
		 */
		if (trigger == APIC_TRIGMOD_LEVEL &&
		    level == APIC_LEVEL_ASSERT &&
		    (shorthand == APIC_DEST_DESTFLD ||
		    shorthand == APIC_DEST_ALLESELF)) {
			return (true);
		}
		/*
		 * An level triggered deassert INIT is defined in the Intel
		 * Multiprocessor Specification and the Intel Software Developer
		 * Manual. Due to the MPS it's required to send a level assert
		 * INIT to a cpu and then a level deassert INIT. Some operating
		 * systems e.g. FreeBSD or Linux use that algorithm. According
		 * to the SDM a level deassert INIT is only supported by Pentium
		 * and P6 processors. It's always send to all cpus regardless of
		 * the destination or shorthand field. It resets the arbitration
		 * id register. This register is not software accessible and
		 * only required for the APIC bus arbitration. So, the level
		 * deassert INIT doesn't need any emulation and we should ignore
		 * it. The SDM also defines that newer processors don't support
		 * the level deassert INIT and it's not valid any more. As it's
		 * defined for older systems, it can't be invalid per se.
		 * Otherwise, backward compatibility would be broken. However,
		 * when returning false here, it'll be ignored which is the
		 * desired behaviour.
		 */
		if (mode == APIC_DELMODE_INIT &&
		    trigger == APIC_TRIGMOD_LEVEL &&
		    level == APIC_LEVEL_DEASSERT) {
			return (false);
		}
		break;
	case APIC_DELMODE_STARTUP:
		if (shorthand == APIC_DEST_DESTFLD ||
		    shorthand == APIC_DEST_ALLESELF) {
			return (true);
		}
		break;
	case APIC_DELMODE_RR:
		/* Only available on AMD! */
		if (trigger == APIC_TRIGMOD_EDGE &&
		    shorthand == APIC_DEST_DESTFLD) {
			return (true);
		}
		break;
	case APIC_DELMODE_RESV:
		return (false);
	default:
		panic("vlapic_is_icr_valid: invalid mode 0x%08x", mode);
	}

	return (false);
}

void
vlapic_icrlo_write_handler(struct vlapic *vlapic)
{
	int i;
	vcpuset_t dmask;
	uint64_t icrval;
	uint32_t dest, vec, mode, dsh;
	struct LAPIC *lapic;

	lapic = vlapic->apic_page;
	lapic->icr_lo &= ~APIC_DELSTAT_PEND;
	icrval = ((uint64_t)lapic->icr_hi << 32) | lapic->icr_lo;

	/*
	 * Ignore invalid combinations of the icr.
	 */
	if (!vlapic_is_icr_valid(icrval))
		return;

	if (vlapic_x2mode(vlapic))
		dest = icrval >> 32;
	else
		dest = icrval >> (32 + 24);
	vec = icrval & APIC_VECTOR_MASK;
	mode = icrval & APIC_DELMODE_MASK;
	dsh = icrval & APIC_DEST_MASK;

	if (mode == APIC_DELMODE_FIXED && vec < 16) {
		vlapic_set_error(vlapic, APIC_ESR_SEND_ILLEGAL_VECTOR, false);
		return;
	}

	if (mode == APIC_DELMODE_INIT &&
	    (icrval & APIC_LEVEL_MASK) == APIC_LEVEL_DEASSERT) {
		/* No work required to deassert INIT */
		return;
	}

	switch (dsh) {
	case APIC_DEST_DESTFLD:
		vlapic_calcdest(vlapic->vm, &dmask, dest,
		    (icrval & APIC_DESTMODE_LOG) == 0, false,
		    vlapic_x2mode(vlapic));
		break;
	case APIC_DEST_SELF:
		vcpuset_only(&dmask, vlapic->vcpuid);
		break;
	case APIC_DEST_ALLISELF:
		dmask = vm_active_cpus(vlapic->vm);
		break;
	case APIC_DEST_ALLESELF:
		dmask = vm_active_cpus(vlapic->vm);
		vcpuset_del(&dmask, vlapic->vcpuid);
		break;
	default:
		/*
		 * All possible delivery notations are covered above.
		 * We should never end up here.
		 */
		panic("unknown delivery shorthand: %x", dsh);
	}

	for (i = vcpuset_find(&dmask, 0); i != -1;
	    i = vcpuset_find(&dmask, i + 1)) {
		struct vcpu *dvcpu = vm_vcpu(vlapic->vm, i);

		switch (mode) {
		case APIC_DELMODE_FIXED:
			(void) lapic_intr_edge(dvcpu, vec);
			vmm_stat_incr(vlapic->vcpu, VLAPIC_IPI_SEND, 1);
			vmm_stat_incr(dvcpu, VLAPIC_IPI_RECV, 1);
			break;
		case APIC_DELMODE_NMI:
			(void) vm_inject_nmi(dvcpu);
			break;
		case APIC_DELMODE_INIT:
			(void) vm_inject_init(dvcpu);
			break;
		case APIC_DELMODE_STARTUP:
			(void) vm_inject_sipi(dvcpu, vec);
			break;
		case APIC_DELMODE_LOWPRIO:
		case APIC_DELMODE_SMI:
		default:
			/* Unhandled IPI modes (for now) */
			break;
		}
	}
}

void
vlapic_self_ipi_handler(struct vlapic *vlapic, uint32_t val)
{
	const int vec = val & 0xff;

	/* self-IPI is only exposed via x2APIC */
	ASSERT(vlapic_x2mode(vlapic));

	(void) lapic_intr_edge(vlapic->vcpu, vec);
	vmm_stat_incr(vlapic->vcpu, VLAPIC_IPI_SEND, 1);
	vmm_stat_incr(vlapic->vcpu, VLAPIC_IPI_RECV, 1);
}

int
vlapic_pending_intr(struct vlapic *vlapic, int *vecptr)
{
	struct LAPIC	*lapic = vlapic->apic_page;
	int		 idx, i, bitpos, vector;
	uint32_t	*irrptr, val;

	if (vlapic->ops.sync_state) {
		(*vlapic->ops.sync_state)(vlapic);
	}

	irrptr = &lapic->irr0;

	for (i = 7; i >= 0; i--) {
		idx = i * 4;
		val = atomic_load_acq_int(&irrptr[idx]);
		bitpos = fls(val);
		if (bitpos != 0) {
			vector = i * 32 + (bitpos - 1);
			if (PRIO(vector) > PRIO(lapic->ppr)) {
				if (vecptr != NULL)
					*vecptr = vector;
				return (1);
			} else
				break;
		}
	}
	return (0);
}

void
vlapic_intr_accepted(struct vlapic *vlapic, int vector)
{
	struct LAPIC	*lapic = vlapic->apic_page;
	uint32_t	*irrptr, *isrptr;
	int		idx;

	KASSERT(vector >= 16 && vector < 256, ("invalid vector %d", vector));

	if (vlapic->ops.intr_accepted)
		return ((*vlapic->ops.intr_accepted)(vlapic, vector));

	/*
	 * clear the ready bit for vector being accepted in irr
	 * and set the vector as in service in isr.
	 */
	idx = (vector / 32) * 4;

	irrptr = &lapic->irr0;
	atomic_clear_int(&irrptr[idx], 1 << (vector % 32));

	isrptr = &lapic->isr0;
	isrptr[idx] |= 1 << (vector % 32);

	/*
	 * The only way a fresh vector could be accepted into ISR is if it was
	 * of a higher priority than the current PPR.  With that vector now
	 * in-service, the PPR must be raised.
	 */
	vlapic_raise_ppr(vlapic, vector);
}

void
vlapic_svr_write_handler(struct vlapic *vlapic)
{
	struct LAPIC *lapic;
	uint32_t old, new, changed;

	lapic = vlapic->apic_page;

	new = lapic->svr;
	old = vlapic->svr_last;
	vlapic->svr_last = new;

	changed = old ^ new;
	if ((changed & APIC_SVR_ENABLE) != 0) {
		if ((new & APIC_SVR_ENABLE) == 0) {
			/*
			 * The apic is now disabled so stop the apic timer
			 * and mask all the LVT entries.
			 */
			VLAPIC_TIMER_LOCK(vlapic);
			callout_stop(&vlapic->callout);
			VLAPIC_TIMER_UNLOCK(vlapic);
			vlapic_mask_lvts(vlapic);
		} else {
			/*
			 * The apic is now enabled so restart the apic timer
			 * if it is configured in periodic mode.
			 */
			if (vlapic_periodic_timer(vlapic))
				vlapic_icrtmr_write_handler(vlapic);
		}
	}
}

static bool
vlapic_read(struct vlapic *vlapic, uint16_t offset, uint32_t *outp)
{
	struct LAPIC *lapic = vlapic->apic_page;
	uint32_t *reg;
	int i;

	ASSERT3U(offset & 0x3, ==, 0);
	ASSERT3U(offset, <, PAGESIZE);
	ASSERT3P(outp, !=, NULL);

	uint32_t data = 0;
	switch (offset) {
	case APIC_OFFSET_ID:
		data = lapic->id;
		break;
	case APIC_OFFSET_VER:
		data = lapic->version;
		break;
	case APIC_OFFSET_TPR:
		data = lapic->tpr;
		break;
	case APIC_OFFSET_APR:
		data = lapic->apr;
		break;
	case APIC_OFFSET_PPR:
		data = lapic->ppr;
		break;
	case APIC_OFFSET_LDR:
		data = lapic->ldr;
		break;
	case APIC_OFFSET_DFR:
		data = lapic->dfr;
		break;
	case APIC_OFFSET_SVR:
		data = lapic->svr;
		break;
	case APIC_OFFSET_ISR0 ... APIC_OFFSET_ISR7:
		i = (offset - APIC_OFFSET_ISR0) >> 2;
		reg = &lapic->isr0;
		data = *(reg + i);
		break;
	case APIC_OFFSET_TMR0 ... APIC_OFFSET_TMR7:
		i = (offset - APIC_OFFSET_TMR0) >> 2;
		reg = &lapic->tmr0;
		data = *(reg + i);
		break;
	case APIC_OFFSET_IRR0 ... APIC_OFFSET_IRR7:
		i = (offset - APIC_OFFSET_IRR0) >> 2;
		reg = &lapic->irr0;
		data = atomic_load_acq_int(reg + i);
		break;
	case APIC_OFFSET_ESR:
		data = lapic->esr;
		break;
	case APIC_OFFSET_ICR_LOW:
		data = lapic->icr_lo;
		break;
	case APIC_OFFSET_ICR_HI:
		data = lapic->icr_hi;
		break;
	case APIC_OFFSET_CMCI_LVT:
	case APIC_OFFSET_TIMER_LVT ... APIC_OFFSET_ERROR_LVT:
		data = vlapic_get_lvt(vlapic, offset);
#ifdef INVARIANTS
		reg = vlapic_get_lvtptr(vlapic, offset);
		ASSERT3U(data, ==, *reg);
#endif
		break;
	case APIC_OFFSET_TIMER_ICR:
		data = lapic->icr_timer;
		break;
	case APIC_OFFSET_TIMER_CCR:
		data = vlapic_get_ccr(vlapic);
		break;
	case APIC_OFFSET_TIMER_DCR:
		data = lapic->dcr_timer;
		break;
	case APIC_OFFSET_RRR:
		data = 0;
		break;

	case APIC_OFFSET_SELF_IPI:
	case APIC_OFFSET_EOI:
		/* Write-only register */
		*outp = 0;
		return (false);

	default:
		/* Invalid register */
		*outp = 0;
		return (false);
	}

	*outp = data;
	return (true);
}

static bool
vlapic_write(struct vlapic *vlapic, uint16_t offset, uint32_t data)
{
	struct LAPIC	*lapic = vlapic->apic_page;
	uint32_t	*regptr;

	ASSERT3U(offset & 0xf, ==, 0);
	ASSERT3U(offset, <, PAGESIZE);

	switch (offset) {
	case APIC_OFFSET_ID:
		lapic->id = data;
		vlapic_id_write_handler(vlapic);
		break;
	case APIC_OFFSET_TPR:
		vlapic_set_tpr(vlapic, data & 0xff);
		break;
	case APIC_OFFSET_EOI:
		vlapic_process_eoi(vlapic);
		break;
	case APIC_OFFSET_LDR:
		lapic->ldr = data;
		vlapic_ldr_write_handler(vlapic);
		break;
	case APIC_OFFSET_DFR:
		lapic->dfr = data;
		vlapic_dfr_write_handler(vlapic);
		break;
	case APIC_OFFSET_SVR:
		lapic->svr = data;
		vlapic_svr_write_handler(vlapic);
		break;
	case APIC_OFFSET_ICR_LOW:
		lapic->icr_lo = data;
		vlapic_icrlo_write_handler(vlapic);
		break;
	case APIC_OFFSET_ICR_HI:
		lapic->icr_hi = data;
		break;
	case APIC_OFFSET_CMCI_LVT:
	case APIC_OFFSET_TIMER_LVT ... APIC_OFFSET_ERROR_LVT:
		regptr = vlapic_get_lvtptr(vlapic, offset);
		*regptr = data;
		vlapic_lvt_write_handler(vlapic, offset);
		break;
	case APIC_OFFSET_TIMER_ICR:
		lapic->icr_timer = data;
		vlapic_icrtmr_write_handler(vlapic);
		break;

	case APIC_OFFSET_TIMER_DCR:
		lapic->dcr_timer = data;
		vlapic_dcr_write_handler(vlapic);
		break;

	case APIC_OFFSET_ESR:
		vlapic_esr_write_handler(vlapic);
		break;

	case APIC_OFFSET_SELF_IPI:
		if (vlapic_x2mode(vlapic))
			vlapic_self_ipi_handler(vlapic, data);
		break;

	case APIC_OFFSET_VER:
	case APIC_OFFSET_APR:
	case APIC_OFFSET_PPR:
	case APIC_OFFSET_RRR:
	case APIC_OFFSET_ISR0 ... APIC_OFFSET_ISR7:
	case APIC_OFFSET_TMR0 ... APIC_OFFSET_TMR7:
	case APIC_OFFSET_IRR0 ... APIC_OFFSET_IRR7:
	case APIC_OFFSET_TIMER_CCR:
		/* Read-only register */
		return (false);

	default:
		/* Invalid register */
		return (false);
	}

	return (true);
}

void
vlapic_reset(struct vlapic *vlapic, bool init_only)
{
	struct LAPIC *lapic = vlapic->apic_page;
	uint32_t *isrptr, *tmrptr, *irrptr;

	/* Reset any timer-related state first */
	VLAPIC_TIMER_LOCK(vlapic);
	callout_stop(&vlapic->callout);
	vlapic->timer_fire_when = 0;
	lapic->icr_timer = 0;
	lapic->ccr_timer = 0;
	lapic->dcr_timer = 0;
	vlapic_update_divider(vlapic);
	VLAPIC_TIMER_UNLOCK(vlapic);

	/*
	 * Sync any APIC acceleration (APICv/AVIC) state into the APIC page so
	 * it is not leftover after the reset.  This is performed after the APIC
	 * timer has been stopped, in case it happened to fire just prior to
	 * being deactivated.
	 */
	if (vlapic->ops.sync_state) {
		(*vlapic->ops.sync_state)(vlapic);
	}

	if (!init_only) {
		/* During a vCPU reset, the APIC is returned to xAPIC mode. */
		vlapic_apicbase_set_state(vlapic, ABS_XAPIC);
	}

	lapic->id = vlapic_get_id(vlapic);
	lapic->version = VLAPIC_VERSION;
	lapic->version |= (VLAPIC_MAXLVT_INDEX << MAXLVTSHIFT);

	lapic->tpr = 0;
	lapic->apr = 0;
	lapic->ppr = 0;

	/*
	 * x2APIC mode is preserved across INIT and so LDR must remain valid.
	 */
	lapic->ldr = vlapic_x2mode(vlapic) ? x2apic_ldr(vlapic) : 0;

	lapic->eoi = 0;
	lapic->dfr = 0xffffffff;
	lapic->svr = APIC_SVR_VECTOR;
	vlapic->svr_last = lapic->svr;

	isrptr = &lapic->isr0;
	tmrptr = &lapic->tmr0;
	irrptr = &lapic->irr0;
	for (uint_t i = 0; i < 8; i++) {
		atomic_store_rel_int(&isrptr[i * 4], 0);
		atomic_store_rel_int(&tmrptr[i * 4], 0);
		atomic_store_rel_int(&irrptr[i * 4], 0);
	}

	lapic->esr = 0;
	vlapic->esr_pending = 0;
	lapic->icr_lo = 0;
	lapic->icr_hi = 0;

	lapic->lvt_cmci = 0;
	lapic->lvt_timer = 0;
	lapic->lvt_thermal = 0;
	lapic->lvt_pcint = 0;
	lapic->lvt_lint0 = 0;
	lapic->lvt_lint1 = 0;
	lapic->lvt_error = 0;
	vlapic_mask_lvts(vlapic);
}

void
vlapic_init(struct vlapic *vlapic)
{
	KASSERT(vlapic->vm != NULL, ("vlapic_init: vm is not initialized"));
	KASSERT(vlapic->vcpuid >= 0 &&
	    vlapic->vcpuid < vm_get_maxcpus(vlapic->vm),
	    ("vlapic_init: vcpuid is not initialized"));
	KASSERT(vlapic->apic_page != NULL, ("vlapic_init: apic_page is not "
	    "initialized"));

	mutex_init(&vlapic->timer_lock, NULL, MUTEX_ADAPTIVE, NULL);
	callout_init(&vlapic->callout, 1);

	vlapic_reset(vlapic, false);
}

void
vlapic_cleanup(struct vlapic *vlapic)
{
	callout_drain(&vlapic->callout);
	mutex_destroy(&vlapic->timer_lock);
}

int
vlapic_mmio_read(struct vlapic *vlapic, uint64_t gpa, uint64_t *valp,
    uint_t size)
{
	ASSERT3U(gpa, >=, DEFAULT_APIC_BASE);
	ASSERT3U(gpa, <, DEFAULT_APIC_BASE + PAGE_SIZE);

	/* Ignore MMIO accesses when in x2APIC mode or hardware disabled */
	if (vlapic_x2mode(vlapic) || vlapic_hw_disabled(vlapic)) {
		*valp = UINT64_MAX;
		return (0);
	}

	const uint16_t off = gpa - DEFAULT_APIC_BASE;
	uint32_t raw = 0;
	(void) vlapic_read(vlapic, off & ~0xf, &raw);

	/* Shift and mask reads which are small and/or unaligned */
	const uint8_t align = off & 0xf;
	if (align < 4) {
		*valp = (uint64_t)raw << (align * 8);
	} else {
		*valp = 0;
	}

	return (0);
}

int
vlapic_mmio_write(struct vlapic *vlapic, uint64_t gpa, uint64_t val,
    uint_t size)
{
	ASSERT3U(gpa, >=, DEFAULT_APIC_BASE);
	ASSERT3U(gpa, <, DEFAULT_APIC_BASE + PAGE_SIZE);

	/* Ignore MMIO accesses when in x2APIC mode or hardware disabled */
	if (vlapic_x2mode(vlapic) || vlapic_hw_disabled(vlapic)) {
		return (0);
	}

	const uint16_t off = gpa - DEFAULT_APIC_BASE;
	/* Ignore writes which are not 32-bits wide and 16-byte aligned */
	if ((off & 0xf) != 0 || size != 4) {
		return (0);
	}

	(void) vlapic_write(vlapic, off, (uint32_t)val);
	return (0);
}

static __inline uint16_t
vlapic_msr_to_regoff(uint32_t msr)
{
	ASSERT3U(msr, >=, MSR_APIC_000);
	ASSERT3U(msr, <, (MSR_APIC_000 + 0x100));

	return ((msr - MSR_APIC_000) << 4);
}

bool
vlapic_owned_msr(uint32_t msr)
{
	if (msr == MSR_APICBASE) {
		return (true);
	}
	if (msr >= MSR_APIC_000 &&
	    msr < (MSR_APIC_000 + 0x100)) {
		return (true);
	}
	return (false);
}

vm_msr_result_t
vlapic_rdmsr(struct vlapic *vlapic, uint32_t msr, uint64_t *valp)
{
	ASSERT(vlapic_owned_msr(msr));
	ASSERT3P(valp, !=, NULL);

	if (msr == MSR_APICBASE) {
		*valp = vlapic->msr_apicbase;
		return (VMR_OK);
	}

	/* #GP for x2APIC MSR accesses in xAPIC mode */
	if (!vlapic_x2mode(vlapic)) {
		return (VMR_GP);
	}

	uint64_t out = 0;
	const uint16_t reg = vlapic_msr_to_regoff(msr);
	switch (reg) {
	case APIC_OFFSET_APR:
	case APIC_OFFSET_RRR:
	case APIC_OFFSET_DFR:
		/* Not valid under x2APIC mode */
		return (VMR_GP);
	case APIC_OFFSET_ICR_LOW: {
		/* Read from ICR register gets entire (64-bit) value */
		uint32_t low = 0, high = 0;
		bool valid;

		valid = vlapic_read(vlapic, APIC_OFFSET_ICR_HI, &high);
		VERIFY(valid);
		valid = vlapic_read(vlapic, APIC_OFFSET_ICR_LOW, &low);
		VERIFY(valid);

		*valp = ((uint64_t)high << 32) | low;
		return (VMR_OK);
		}
	case APIC_OFFSET_ICR_HI:
		/* Already covered by ICR_LOW */
		return (VMR_GP);
	default:
		break;
	}
	if (!vlapic_read(vlapic, reg, (uint32_t *)&out)) {
		return (VMR_GP);
	}
	*valp = out;
	return (VMR_OK);
}

vm_msr_result_t
vlapic_wrmsr(struct vlapic *vlapic, uint32_t msr, uint64_t val)
{
	ASSERT(vlapic_owned_msr(msr));

	if (msr == MSR_APICBASE) {
		/*
		 * Attempting to enable x2APIC with the x2APIC CPUID feature
		 * not present is failed with a #GP.
		 */
		if (!vlapic_x2mode(vlapic) &&
		    apicbase_get_state(val) == ABS_X2APIC &&
		    !vcpu_cpuid_x2apic_enabled(vlapic->vcpu)) {
			return (VMR_GP);
		}

		if (!vlapic_apicbase_write_handler(vlapic, val)) {
			return (VMR_GP);
		} else {
			return (VMR_OK);
		}
	}

	/* #GP for x2APIC MSR accesses in xAPIC mode */
	if (!vlapic_x2mode(vlapic)) {
		return (VMR_GP);
	}

	const uint16_t reg = vlapic_msr_to_regoff(msr);
	switch (reg) {
	case APIC_OFFSET_ID:
	case APIC_OFFSET_LDR:
		/*
		 * ID and LDR are read-only under x2APIC (unlike xAPIC), so
		 * writes are disallowed.
		 */
		return (VMR_GP);
	case APIC_OFFSET_DFR:
		/* Not valid under x2APIC mode */
		return (VMR_GP);
	case APIC_OFFSET_ICR_LOW: {
		/* Write to ICR register sets entire (64-bit) value */
		bool valid;

		valid = vlapic_write(vlapic, APIC_OFFSET_ICR_HI, val >> 32);
		VERIFY(valid);
		valid = vlapic_write(vlapic, APIC_OFFSET_ICR_LOW, val);
		VERIFY(valid);
		return (VMR_OK);
		}
	case APIC_OFFSET_ICR_HI:
		/* Already covered by ICR_LOW */
		return (VMR_GP);
	case APIC_OFFSET_EOI:
	case APIC_OFFSET_ESR:
		/* Only 0 may be written while in x2APIC mode */
		if (val != 0) {
			return (VMR_GP);
		}
		break;
	case APIC_OFFSET_TPR:
	case APIC_OFFSET_SELF_IPI:
		/*
		 * Only bits 7:0 (the priority or vector) are defined, and in
		 * x2APIC mode a write setting any reserved bit raises #GP.
		 */
		if ((val & ~(uint64_t)APIC_VECTOR_MASK) != 0) {
			return (VMR_GP);
		}
		break;
	default:
		break;
	}

	if ((val >> 32) != 0) {
		/*
		 * With the exception of ICR, which has been expanded to 64 bits
		 * in width (and is handled above), all other registers consider
		 * the upper 32 bits as reserved.
		 */
		return (VMR_GP);
	}

	if (!vlapic_write(vlapic, reg, val)) {
		return (VMR_GP);
	}
	return (VMR_OK);
}

void
vlapic_deliver_intr(struct vm *vm, bool level, uint32_t dest, bool phys,
    int delmode, int vec)
{
	bool lowprio;
	int vcpuid;
	vcpuset_t dmask;

	if (delmode != IOART_DELFIXED &&
	    delmode != IOART_DELLOPRI &&
	    delmode != IOART_DELEXINT) {
		/* Invalid delivery mode */
		return;
	}
	lowprio = (delmode == IOART_DELLOPRI);

	/*
	 * Lowest priority delivery to the physical broadcast destination has
	 * no well-defined target (an MSI may not even use that combination
	 * with the redirection hint set).  Instead, we'll treat it as Fixed
	 * delivering it to every vcpu the broadcast reaches rather than just
	 * one of them.
	 */
	if (lowprio && phys && dest == 0xff) {
		lowprio = false;
	}

	/*
	 * We don't provide any virtual interrupt redirection hardware so
	 * all interrupts originating from the ioapic or MSI will typically
	 * specify the 'dest' in the legacy xAPIC format.  But a guest may
	 * specify a destination with more than 8 bits (see lapic_intr_msi())
	 * to address APIC IDs above 255 without interrupt remapping.
	 *
	 * This does mean that even without any vCPUs in x2APIC mode (or even
	 * any with an APIC ID above 254), a guest may provide a physical
	 * destination with more than 8 bits.  Unlike real hardware that would
	 * ignore those extra bits (they are reserved after all!) and deliver
	 * the interrupt to all LAPICs with APIC IDs matching "dest & 0xff",
	 * we'll take the destination as-is (potentially matching nothing).
	 * While this does differ from real hardware, such a guest is arguably
	 * misbehaving and KVM would treat it similarly.
	 *
	 * For logical destinations, `dest` is always interpreted according to
	 * each vLAPIC's current mode, i.e. only the lower 8 bits are considered
	 * for those in xAPIC mode.
	 */
	vlapic_calcdest(vm, &dmask, dest, phys, lowprio, false);

	for (vcpuid = vcpuset_find(&dmask, 0); vcpuid != -1;
	    vcpuid = vcpuset_find(&dmask, vcpuid + 1)) {
		struct vcpu *vcpu = vm_vcpu(vm, vcpuid);

		if (delmode == IOART_DELEXINT) {
			(void) vm_inject_extint(vcpu);
		} else {
			(void) lapic_set_intr(vcpu, vec, level);
		}
	}
}

void
vlapic_post_intr(struct vlapic *vlapic, int hostcpu)
{
	/*
	 * Post an interrupt to the vcpu currently running on 'hostcpu'.
	 *
	 * This is done by leveraging features like Posted Interrupts (Intel)
	 * Doorbell MSR (AMD AVIC) that avoid a VM exit.
	 *
	 * If neither of these features are available then fallback to
	 * sending an IPI to 'hostcpu'.
	 */
	if (vlapic->ops.post_intr)
		(*vlapic->ops.post_intr)(vlapic, hostcpu);
	else
		poke_cpu(hostcpu);
}

void
vlapic_localize_resources(struct vlapic *vlapic)
{
	vmm_glue_callout_localize(&vlapic->callout);
}

void
vlapic_pause(struct vlapic *vlapic)
{
	VLAPIC_TIMER_LOCK(vlapic);
	callout_stop(&vlapic->callout);
	VLAPIC_TIMER_UNLOCK(vlapic);

}

void
vlapic_resume(struct vlapic *vlapic)
{
	VLAPIC_TIMER_LOCK(vlapic);
	if (vlapic->timer_fire_when != 0) {
		vlapic_callout_reset(vlapic);
	}
	VLAPIC_TIMER_UNLOCK(vlapic);
}

static int
vlapic_data_read(struct vm *vm, int vcpuid, const vmm_data_req_t *req)
{
	VERIFY3U(req->vdr_class, ==, VDC_LAPIC);
	VERIFY3U(req->vdr_version, ==, 1);
	VERIFY3U(req->vdr_len, >=, sizeof (struct vdi_lapic_v1));

	struct vlapic *vlapic = vm_lapic(vm_vcpu(vm, vcpuid));
	struct vdi_lapic_v1 *out = req->vdr_data;

	VLAPIC_TIMER_LOCK(vlapic);

	if (vlapic->ops.sync_state) {
		(*vlapic->ops.sync_state)(vlapic);
	}

	out->vl_msr_apicbase = vlapic->msr_apicbase;
	out->vl_esr_pending = vlapic->esr_pending;
	if (vlapic->timer_fire_when != 0) {
		out->vl_timer_target =
		    vm_normalize_hrtime(vlapic->vm, vlapic->timer_fire_when);
	} else {
		out->vl_timer_target = 0;
	}

	const struct LAPIC *lapic = vlapic->apic_page;
	struct vdi_lapic_page_v1 *out_page = &out->vl_lapic;

	/*
	 * While this might appear, at first glance, to be missing some fields,
	 * they are intentionally omitted:
	 * - PPR: its contents are always generated at runtime
	 * - EOI: write-only, and contents are ignored after handling
	 * - RRD: (aka RRR) read-only and always 0
	 * - CCR: calculated from underlying timer data
	 */
	out_page->vlp_id = lapic->id;
	out_page->vlp_version = lapic->version;
	out_page->vlp_tpr = lapic->tpr;
	out_page->vlp_apr = lapic->apr;
	out_page->vlp_ldr = lapic->ldr;
	out_page->vlp_dfr = lapic->dfr;
	out_page->vlp_svr = lapic->svr;
	out_page->vlp_esr = lapic->esr;
	out_page->vlp_icr = ((uint64_t)lapic->icr_hi << 32) | lapic->icr_lo;
	out_page->vlp_icr_timer = lapic->icr_timer;
	out_page->vlp_dcr_timer = lapic->dcr_timer;

	out_page->vlp_lvt_cmci = lapic->lvt_cmci;
	out_page->vlp_lvt_timer = lapic->lvt_timer;
	out_page->vlp_lvt_thermal = lapic->lvt_thermal;
	out_page->vlp_lvt_pcint = lapic->lvt_pcint;
	out_page->vlp_lvt_lint0 = lapic->lvt_lint0;
	out_page->vlp_lvt_lint1 = lapic->lvt_lint1;
	out_page->vlp_lvt_error = lapic->lvt_error;

	const uint32_t *isrptr = &lapic->isr0;
	const uint32_t *tmrptr = &lapic->tmr0;
	const uint32_t *irrptr = &lapic->irr0;
	for (uint_t i = 0; i < 8; i++) {
		out_page->vlp_isr[i] = isrptr[i * 4];
		out_page->vlp_tmr[i] = tmrptr[i * 4];
		out_page->vlp_irr[i] = irrptr[i * 4];
	}
	VLAPIC_TIMER_UNLOCK(vlapic);

	return (0);
}

static uint8_t
popc8(uint8_t val)
{
	uint8_t cnt;

	for (cnt = 0; val != 0; val &= (val - 1)) {
		cnt++;
	}
	return (cnt);
}

/*
 * Descriptions for the various failures which can occur when validating
 * to-be-written vlapic state.
 */
enum vlapic_validation_error {
	VVE_OK,
	VVE_BAD_ID,
	VVE_BAD_VERSION,
	VVE_BAD_MSR_BASE,
	VVE_BAD_ESR,
	VVE_BAD_TPR,
	VVE_LOW_VECTOR,
	VVE_ISR_PRIORITY,
	VVE_TIMER_MISMATCH,
};

static enum vlapic_validation_error
vlapic_data_validate(const struct vlapic *vlapic, const vmm_data_req_t *req)
{
	ASSERT(req->vdr_version == 1 &&
	    req->vdr_len >= sizeof (struct vdi_lapic_v1));
	const struct vdi_lapic_v1 *src = req->vdr_data;
	bool req_x2mode = apicbase_x2mode(src->vl_msr_apicbase);

	if ((src->vl_esr_pending & ~APIC_VALID_MASK_ESR) != 0 ||
	    (src->vl_lapic.vlp_esr & ~APIC_VALID_MASK_ESR) != 0) {
		return (VVE_BAD_ESR);
	}

	/* Use the same restrictions as the wrmsr accessor */
	if ((src->vl_msr_apicbase & APICBASE_RESERVED) != 0 ||
	    (src->vl_msr_apicbase & APICBASE_ADDR_MASK) != DEFAULT_APIC_BASE ||
	    apicbase_get_state(src->vl_msr_apicbase) == ABS_INVALID) {
		return (VVE_BAD_MSR_BASE);
	}

	const struct vdi_lapic_page_v1 *page = &src->vl_lapic;
	/*
	 * Make sure the ID matches with the caveat that the current x2APIC mode
	 * may be different than the incoming vLAPIC state, so we can't simply
	 * use vlapic_get_id() directly.
	 */
	if (page->vlp_id != vlapic_get_id_for_mode(vlapic, req_x2mode)) {
		return (VVE_BAD_ID);
	}

	if (page->vlp_version != vlapic->apic_page->version) {
		return (VVE_BAD_VERSION);
	}

	if (page->vlp_tpr > 0xff) {
		return (VVE_BAD_TPR);
	}

	/* Vectors 0-15 are not expected to be handled by the lapic */
	if ((page->vlp_isr[0] & 0xffff) != 0 ||
	    (page->vlp_irr[0] & 0xffff) != 0 ||
	    (page->vlp_tmr[0] & 0xffff) != 0) {
		return (VVE_LOW_VECTOR);
	}

	/* Only one interrupt should be in-service for each priority level */
	for (uint_t i = 0; i < 8; i++) {
		if (popc8((uint8_t)page->vlp_isr[i]) > 1 ||
		    popc8((uint8_t)(page->vlp_isr[i] >> 8)) > 1 ||
		    popc8((uint8_t)(page->vlp_isr[i] >> 16)) > 1 ||
		    popc8((uint8_t)(page->vlp_isr[i] >> 24)) > 1) {
			return (VVE_ISR_PRIORITY);
		}
	}

	/* If icr_timer is zero, then a scheduled timer does not make sense */
	if (page->vlp_icr_timer == 0 && src->vl_timer_target != 0) {
		return (VVE_TIMER_MISMATCH);
	}

	return (VVE_OK);
}

static int
vlapic_data_write(struct vm *vm, int vcpuid, const vmm_data_req_t *req)
{
	VERIFY3U(req->vdr_class, ==, VDC_LAPIC);
	VERIFY3U(req->vdr_version, ==, 1);
	VERIFY3U(req->vdr_len, >=, sizeof (struct vdi_lapic_v1));

	struct vlapic *vlapic = vm_lapic(vm_vcpu(vm, vcpuid));
	if (vlapic_data_validate(vlapic, req) != VVE_OK) {
		return (EINVAL);
	}
	const struct vdi_lapic_v1 *src = req->vdr_data;
	const struct vdi_lapic_page_v1 *page = &src->vl_lapic;
	struct LAPIC *lapic = vlapic->apic_page;

	VLAPIC_TIMER_LOCK(vlapic);

	/* Already ensured by vlapic_data_validate() */
	VERIFY3U(page->vlp_version, ==, lapic->version);

	/*
	 * The APICBASE contents have already been validated by
	 * vlapic_data_validate(), so we can set the APIC state accordingly.
	 */
	vlapic_apicbase_set_state(vlapic,
	    apicbase_get_state(src->vl_msr_apicbase));

	vlapic->esr_pending = src->vl_esr_pending;

	lapic->tpr = page->vlp_tpr;
	lapic->apr = page->vlp_apr;
	lapic->ldr = page->vlp_ldr;
	lapic->dfr = page->vlp_dfr;
	lapic->svr = page->vlp_svr;
	lapic->esr = page->vlp_esr;
	lapic->icr_lo = (uint32_t)page->vlp_icr;
	lapic->icr_hi = (uint32_t)(page->vlp_icr >> 32);

	lapic->icr_timer = page->vlp_icr_timer;
	lapic->dcr_timer = page->vlp_dcr_timer;
	vlapic_update_divider(vlapic);

	/* cleanse LDR/DFR */
	vlapic_ldr_write_handler(vlapic);
	vlapic_dfr_write_handler(vlapic);

	lapic->lvt_cmci = page->vlp_lvt_cmci;
	lapic->lvt_timer = page->vlp_lvt_timer;
	lapic->lvt_thermal = page->vlp_lvt_thermal;
	lapic->lvt_pcint = page->vlp_lvt_pcint;
	lapic->lvt_lint0 = page->vlp_lvt_lint0;
	lapic->lvt_lint1 = page->vlp_lvt_lint1;
	lapic->lvt_error = page->vlp_lvt_error;
	/* cleanse LVTs */
	vlapic_refresh_lvts(vlapic);

	uint32_t *isrptr = &lapic->isr0;
	uint32_t *tmrptr = &lapic->tmr0;
	uint32_t *irrptr = &lapic->irr0;
	for (uint_t i = 0; i < 8; i++) {
		isrptr[i * 4] = page->vlp_isr[i];
		tmrptr[i * 4] = page->vlp_tmr[i];
		irrptr[i * 4] = page->vlp_irr[i];
	}

	if (src->vl_timer_target != 0) {
		vlapic->timer_fire_when =
		    vm_denormalize_hrtime(vlapic->vm, src->vl_timer_target);

		/*
		 * Check to see if timer expiration would result computed CCR
		 * values in excess of what is configured in ICR/DCR.
		 */
		const hrtime_t now = gethrtime();
		if (vlapic->timer_fire_when > now) {
			const uint32_t ccr = hrt_freq_count(
			    vlapic->timer_fire_when - now,
			    vlapic->timer_cur_freq);

			/*
			 * Until we have a richer event/logging system
			 * available, just note such an overage as a stat.
			 */
			if (ccr > lapic->icr_timer) {
				vlapic->stats.vs_import_timer_overage++;
			}
		}

		if (!vm_is_paused(vlapic->vm)) {
			vlapic_callout_reset(vlapic);
		}
	} else {
		vlapic->timer_fire_when = 0;
	}

	if (vlapic->ops.sync_state) {
		(*vlapic->ops.sync_state)(vlapic);
	}
	VLAPIC_TIMER_UNLOCK(vlapic);

	return (0);
}

static const vmm_data_version_entry_t lapic_v1 = {
	.vdve_class = VDC_LAPIC,
	.vdve_version = 1,
	.vdve_len_expect = sizeof (struct vdi_lapic_v1),
	.vdve_vcpu_readf = vlapic_data_read,
	.vdve_vcpu_writef = vlapic_data_write,
};
VMM_DATA_VERSION(lapic_v1);
