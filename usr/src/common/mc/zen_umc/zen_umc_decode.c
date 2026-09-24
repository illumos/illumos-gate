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

/*
 * Copyright 2026 Oxide Computer Company
 */

/*
 * Zen UMC Decoding logic. See zen_umc.c for an overview of everything. This
 * implements shared userland/kernel decoding.
 */

#include "zen_umc.h"

#ifndef _KERNEL
#include <strings.h>
#endif

/*
 * Address constants.
 */
#define	ZEN_UMC_TOM2_START	0x100000000ULL
#define	ZEN_UMC_TOM2_RSVD_BEGIN	0xfd00000000ULL
#define	ZEN_UMC_TOM2_RSVD_END	0x10000000000ULL

/*
 * COD/NPS based hashing constants.
 */
#define	ZEN_UMC_COD_NBITS	3
#define	ZEN_UMC_NPS_MOD_NBITS	3
#define	ZEN_UMC_NPS_MOD_MAX	5
#define	ZEN_UMC_HASH_NBITS	5


const char *
zen_umc_decode_strerror(zen_umc_decode_failure_t fail)
{
	switch (fail) {
	case ZEN_UMC_DECODE_F_NONE:
		return ("Actually succeeded");
	case ZEN_UMC_DECODE_F_OUTSIDE_DRAM:
		return ("Address outside of DRAM");
	case ZEN_UMC_DECODE_F_NO_DF_RULE:
		return ("Address didn't find a DF rule that matched");
	case ZEN_UMC_DECODE_F_ILEAVE_UNDERFLOW:
		return ("Interleave adjustments caused PA to underflow");
	case ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP:
		return ("Unsupported channel interleave");
	case ZEN_UMC_DECODE_F_COD_BAD_ILEAVE:
		return ("Unsupported interleave settings for COD hash");
	case ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE:
		return ("Unsupported interleave settings for NPS hash");
	case ZEN_UMC_DECODE_F_BAD_REMAP_SET:
		return ("Remap ruleset was invalid");
	case ZEN_UMC_DECODE_F_BAD_REMAP_ENTRY:
		return ("Remap entry was invalid");
	case ZEN_UMC_DECODE_F_REMAP_HAS_BAD_COMP:
		return ("Remap entry is not a valid component ID");
	case ZEN_UMC_DECODE_F_CANNOT_MAP_FABID:
		return ("Failed to find target fabric ID");
	case ZEN_UMC_DECODE_F_UMC_DOESNT_HAVE_PA:
		return ("Target UMC does not have a DRAM rule for PA");
	case ZEN_UMC_DECODE_F_CALC_NORM_UNDERFLOW:
		return ("Address normalization underflowed");
	case ZEN_UMC_DECODE_F_NO_CS_BASE_MATCH:
		return ("No chip-select matched normal address");
	case ZEN_UMC_DECODE_F_NORM_NO_UMC_RULE:
		return ("No UMC DRAM rule contains normal address");
	case ZEN_UMC_DECODE_F_NORM_NO_DF_RULE:
		return ("UMC DRAM rule has no matching DF rule");
	case ZEN_UMC_DECODE_F_NORM_NO_REMAP_ENTRY:
		return ("No matching remap entry found");
	case ZEN_UMC_DECODE_F_NORM_FABID_RULE_MISMATCH:
		return ("Channel is not a target of the DF rule");
	case ZEN_UMC_DECODE_F_NORM_ILEAVE_RULE_MISMATCH:
		return ("Derived interleave settings not valid for DF rule");
	case ZEN_UMC_DECODE_F_NORM_ROUNDTRIP:
		return ("System address did not decode back to normal address");
	default:
		return ("<unknown>");
	}
}

const char *
zen_umc_decode_strenum(zen_umc_decode_failure_t fail)
{
	switch (fail) {
	case ZEN_UMC_DECODE_F_NONE:
		return ("ZEN_UMC_DECODE_F_NONE");
	case ZEN_UMC_DECODE_F_OUTSIDE_DRAM:
		return ("ZEN_UMC_DECODE_F_OUTSIDE_DRAM");
	case ZEN_UMC_DECODE_F_NO_DF_RULE:
		return ("ZEN_UMC_DECODE_F_NO_DF_RULE");
	case ZEN_UMC_DECODE_F_ILEAVE_UNDERFLOW:
		return ("ZEN_UMC_DECODE_F_ILEAVE_UNDERFLOW");
	case ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP:
		return ("ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP");
	case ZEN_UMC_DECODE_F_COD_BAD_ILEAVE:
		return ("ZEN_UMC_DECODE_F_COD_BAD_ILEAVE");
	case ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE:
		return ("ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE");
	case ZEN_UMC_DECODE_F_BAD_REMAP_SET:
		return ("ZEN_UMC_DECODE_F_BAD_REMAP_SET");
	case ZEN_UMC_DECODE_F_BAD_REMAP_ENTRY:
		return ("ZEN_UMC_DECODE_F_BAD_REMAP_ENTRY");
	case ZEN_UMC_DECODE_F_REMAP_HAS_BAD_COMP:
		return ("ZEN_UMC_DECODE_F_REMAP_HAS_BAD_COMP");
	case ZEN_UMC_DECODE_F_CANNOT_MAP_FABID:
		return ("ZEN_UMC_DECODE_F_CANNOT_MAP_FABID");
	case ZEN_UMC_DECODE_F_UMC_DOESNT_HAVE_PA:
		return ("ZEN_UMC_DECODE_F_UMC_DOESNT_HAVE_PA");
	case ZEN_UMC_DECODE_F_CALC_NORM_UNDERFLOW:
		return ("ZEN_UMC_DECODE_F_CALC_NORM_UNDERFLOW");
	case ZEN_UMC_DECODE_F_NO_CS_BASE_MATCH:
		return ("ZEN_UMC_DECODE_F_NO_CS_BASE_MATCH");
	case ZEN_UMC_DECODE_F_NORM_NO_UMC_RULE:
		return ("ZEN_UMC_DECODE_F_NORM_NO_UMC_RULE");
	case ZEN_UMC_DECODE_F_NORM_NO_DF_RULE:
		return ("ZEN_UMC_DECODE_F_NORM_NO_DF_RULE");
	case ZEN_UMC_DECODE_F_NORM_NO_REMAP_ENTRY:
		return ("ZEN_UMC_DECODE_F_NORM_NO_REMAP_ENTRY");
	case ZEN_UMC_DECODE_F_NORM_FABID_RULE_MISMATCH:
		return ("ZEN_UMC_DECODE_F_NORM_FABID_RULE_MISMATCH");
	case ZEN_UMC_DECODE_F_NORM_ILEAVE_RULE_MISMATCH:
		return ("ZEN_UMC_DECODE_F_NORM_ILEAVE_RULE_MISMATCH");
	case ZEN_UMC_DECODE_F_NORM_ROUNDTRIP:
		return ("ZEN_UMC_DECODE_F_NORM_ROUNDTRIP");
	default:
		return ("<unknown>");
	}
}

/*
 * Common parameters shared by COD/NPS (1K/2K power of 2) hashes between the
 * denormalization skeleton and fill steps.
 */
typedef struct zen_umc_denorm_hash_params {
	/*
	 * The number of bits removed at the rule's starting address before
	 * jumping to bit 12.
	 */
	uint_t		zhp_nstart;
	/*
	 * The total number of interleave bits (socket + channel).
	 */
	uint_t		zhp_nbits;
	/*
	 * The number of socket interleave bits.
	 */
	uint_t		zhp_nsock;
	/*
	 * These represent the same address/adjustment bit tables used by
	 * the forward hash functions.
	 */
	uint32_t	zhp_addr_bits[ZEN_UMC_HASH_NBITS];
	uint32_t	zhp_adj[ZEN_UMC_HASH_NBITS];
	/*
	 * Whether to use DF v4.0 semantics when adding bit 14.
	 */
	boolean_t	zhp_df4p0;
	/*
	 * NPS vs COD style.
	 */
	boolean_t	zhp_nps_hash;
} zen_umc_denorm_hash_params_t;

/*
 * Working state used as part of going from a channel normalized address back to
 * system physical addresses.
 */
typedef struct zen_umc_denorm {
	/*
	 * The normalized address with the channel offset removed.
	 */
	uint64_t	zd_adj;
	/*
	 * The target values of the interleave hash bits that need to be
	 * re-derived. The meaning of each index depends on the interleave mode.
	 */
	uint8_t		zd_hashes[ZEN_UMC_HASH_NBITS];
	boolean_t	zd_hash_used[ZEN_UMC_HASH_NBITS];
	/*
	 * Candidate physical addresses prior to the base and DRAM hole being
	 * re-applied and prior to hashed bits being filled in.  The maximum
	 * number of candidates is the largest possible modulus.
	 */
	uint_t		zd_ncands;
	uint64_t	zd_cands[ZEN_UMC_NPS_MOD_MAX];
} zen_umc_denorm_t;

/*
 * Bit positions used by the NPS 1K/2K non-power of 2 hash, indexed by
 * zen_umc_np2_k_hash_t.
 */
static const uint32_t zen_umc_np2_k_hash_bits[4] = { 8, 9, 12, 13 };

/*
 * Enumeration that represents which parts of the NPS 1K/2K non-power of 2 hash
 * we should use. These are ordered such their indexes correspond with the
 * 'hashes' array indexes used in zen_umc_decode_ileave_nps_k_mod().
 */
typedef enum {
	ZEN_UMC_NP2_K_HASH_8 = 0,
	ZEN_UMC_NP2_K_HASH_9,
	ZEN_UMC_NP2_K_HASH_12,
	ZEN_UMC_NP2_K_HASH_13
} zen_umc_np2_k_hash_t;

typedef struct {
	/*
	 * Indicates what the type of this rule is.
	 */
	df_chan_ileave_t zukr_type;
	/*
	 * This is the modulus that this rule uses.
	 */
	uint32_t zukr_mod;
	/*
	 * Indicates that this rule requires socket interleaving. Otherwise we
	 * expect no socket interleaving to be enabled.
	 */
	boolean_t zukr_sock;
	/*
	 * This is the 'high' portion of the original address that is used as
	 * part of the division and modulus logic when we take it. This bit is
	 * inclusive, e.g. a value of 12 indicates we want addr[64:12].
	 */
	uint32_t zukr_high;
	/*
	 * This indicates at what point in the modulus address the high bits
	 * should arrive at.
	 */
	uint32_t zukr_mod_shift;
	/*
	 * This indicates how we should fill the remaining bits in the modulus
	 * address. This is either zero filled or an original address bit. Only
	 * address bits 8 or 9 are ever used so we cheat and treat a zero here
	 * as zero filled. Only the first zukr_mod_shift bits will be
	 * considered. This and zukr_mod_shit are used prior to the modulus
	 * calculation.
	 */
	uint32_t zukr_mod_fill[5];
	/*
	 * The next series of values defines how to construct the channel. The
	 * channel is always made up of some number of bits from the modulus
	 * value and then optionally some of the hash bits. The first value
	 * indicates how many bits to shift the resulting modulus value by. Any
	 * bit that it is shifted over by must be filled by a hashed value. The
	 * indication of which hash bit is indicated by its starting address
	 * number.
	 */
	uint32_t zukr_chan_mod_shift;
	zen_umc_np2_k_hash_t zukr_chan_fill[2];
	/*
	 * Next, it's time to describe how to construct the normalized address.
	 * There is a portion of it which is divided by the modulus. This is
	 * always going to be the high bits, but sometimes includes additional
	 * lower parts of the physical address ORed in. The first value
	 * indicates how many consecutive address bits should be included. The
	 * second indicates the starting address.
	 */
	uint32_t zukr_div_addr;
	uint32_t zukr_div_naddr;
	/*
	 * Finally the middle portion of the normalized address.
	 */
	uint32_t zukr_norm_addr;
	uint32_t zukr_norm_naddr;
} zen_umc_np2_k_rule_t;

const zen_umc_np2_k_rule_t zen_umc_np2_k_rules[] = { {
	.zukr_type = DF_CHAN_ILEAVE_NPS4_3CH_1K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 8, 9 },
	.zukr_chan_mod_shift = 0,
	.zukr_div_addr = 8,
	.zukr_div_naddr = 2,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS4_3CH_2K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 8 },
	.zukr_chan_mod_shift = 0,
	.zukr_div_addr = 8,
	.zukr_div_naddr = 1,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS2_6CH_1K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 9 },
	.zukr_chan_mod_shift = 1,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8 },
	.zukr_div_addr = 9,
	.zukr_div_naddr = 1,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS2_6CH_2K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 0 },
	.zukr_chan_mod_shift = 1,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS1_12CH_1K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 0 },
	.zukr_chan_mod_shift = 2,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8, ZEN_UMC_NP2_K_HASH_9 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS1_12CH_1K,
	.zukr_mod = 3,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 0 },
	.zukr_chan_mod_shift = 2,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8, ZEN_UMC_NP2_K_HASH_9 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS1_12CH_2K,
	.zukr_mod = 3,
	.zukr_high = 13,
	.zukr_mod_shift = 3,
	.zukr_mod_fill = { 0, 0, 0 },
	.zukr_chan_mod_shift = 2,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8, ZEN_UMC_NP2_K_HASH_12 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS0_24CH_1K,
	.zukr_mod = 3,
	.zukr_sock = B_TRUE,
	.zukr_high = 13,
	.zukr_mod_shift = 3,
	.zukr_mod_fill = { 0, 0, 0 },
	.zukr_chan_mod_shift = 2,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_9, ZEN_UMC_NP2_K_HASH_12 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS0_24CH_2K,
	.zukr_mod = 3,
	.zukr_sock = B_TRUE,
	.zukr_high = 14,
	.zukr_mod_shift = 4,
	.zukr_mod_fill = { 0, 0, 0, 0 },
	.zukr_chan_mod_shift = 2,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_12, ZEN_UMC_NP2_K_HASH_13 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS2_5CH_1K,
	.zukr_mod = 5,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 8, 9 },
	.zukr_chan_mod_shift = 0,
	.zukr_div_addr = 8,
	.zukr_div_naddr = 2,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS2_5CH_2K,
	.zukr_mod = 5,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 8 },
	.zukr_chan_mod_shift = 0,
	.zukr_div_addr = 8,
	.zukr_div_naddr = 1,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS1_10CH_1K,
	.zukr_mod = 5,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 9 },
	.zukr_chan_mod_shift = 1,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8 },
	.zukr_div_addr = 9,
	.zukr_div_naddr = 1,
	.zukr_norm_addr = 10,
	.zukr_norm_naddr = 2
}, {
	.zukr_type = DF_CHAN_ILEAVE_NPS1_10CH_2K,
	.zukr_mod = 5,
	.zukr_high = 12,
	.zukr_mod_shift = 2,
	.zukr_mod_fill = { 0, 0 },
	.zukr_chan_mod_shift = 1,
	.zukr_chan_fill = { ZEN_UMC_NP2_K_HASH_8 },
	.zukr_div_naddr = 0,
	.zukr_norm_addr = 9,
	.zukr_norm_naddr = 3
} };

/*
 * Find the corresponding NPS 1K/2K non-power of 2 rule entry.
 */
static const zen_umc_np2_k_rule_t *
zen_umc_decode_np2_k_rule(zen_umc_decoder_t *dec)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;

	for (size_t i = 0; i < ARRAY_SIZE(zen_umc_np2_k_rules); i++) {
		if (rule->ddr_chan_ileave == zen_umc_np2_k_rules[i].zukr_type) {
			return (&zen_umc_np2_k_rules[i]);
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
	dec->dec_fail_data = rule->ddr_chan_ileave;
	return (NULL);
}

/*
 * We want to apply some initial heuristics to determine if a physical address
 * is DRAM before we proceed because of the MMIO hole and related. The DRAM
 * ranges can overlap with these system reserved ranges so we have to manually
 * check these.  Effectively this means that we have a few valid ranges:
 *
 *  o [ 0, TOM )
 *  o [ 4 GiB, TOM2 )
 *
 * However, the above 4 GiB runs into trouble depending on size. There is a 12
 * GiB system reserved address region right below 1 TiB. So it really turns
 * into the following when we have more than 1 TiB of DRAM:
 *
 *  o [ 0, TOM )
 *  o [ 4 GiB, 1 TiB - 12 GiB )
 *  o [ 1 TiB, TOM2 )
 *
 * Note, this does not currently scan MTRRs or MMIO rules for what might be
 * redirected to MMIO.
 */
static boolean_t
zen_umc_decode_is_dram(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	if (dec->dec_pa < umc->umc_tom) {
		return (B_TRUE);
	}

	if (dec->dec_pa >= umc->umc_tom2) {
		dec->dec_fail = ZEN_UMC_DECODE_F_OUTSIDE_DRAM;
		return (B_FALSE);
	}

	/*
	 * If the address is in the reserved hole around 1 TiB, do not proceed.
	 */
	if (dec->dec_pa >= ZEN_UMC_TOM2_RSVD_BEGIN &&
	    dec->dec_pa < ZEN_UMC_TOM2_RSVD_END) {
		dec->dec_fail = ZEN_UMC_DECODE_F_OUTSIDE_DRAM;
		return (B_FALSE);
	}

	/*
	 * Now that we've validated we're not in the hole, check to see if we're
	 * actually in a valid region for TOM2.
	 */
	if (dec->dec_pa >= ZEN_UMC_TOM2_START &&
	    dec->dec_pa < umc->umc_tom2) {
		return (B_TRUE);
	}

	/*
	 * At this point we have eliminated all known DRAM regions described by
	 * TOM and TOM2, so we have to conclude that whatever we're looking at
	 * is now not part of DRAM.
	 */
	dec->dec_fail = ZEN_UMC_DECODE_F_OUTSIDE_DRAM;
	return (B_FALSE);
}

/*
 * In our first stop on decoding, we need to go through and take a physical
 * address and figure out what the corresponding initial DF rule that applies
 * is. This rule will then be used to figure out which target on the data fabric
 * we should be going to and what interleaving rules apply.
 *
 * Our DRAM rule may reflect that the DRAM hole is active. In this case the
 * specified range in the rule will be larger than the actual amount of DRAM
 * present. MMIO accesses take priority over DRAM accesses in the core and
 * therefore the MMIO portion of the rule is not actually decoded. When trying
 * to match a rule we do not need to worry about that and can just look whether
 * our physical address matches a rule. We will take into account whether
 * hoisting should adjust the address when we translate from a system address to
 * a normal address (e.g. an address in the channel) which will be done in a
 * subsequent step. If an address is in the hole, that has already been
 * accounted for.
 *
 * While gathering information, we have all the DRAM rules for a given CCM that
 * corresponds to a CPU core. This allows us to review all DRAM rules in one
 * place rather than walking through what's been assigned to each UMC instance,
 * which only has the rules that are directed towards that particular channel
 * and matter for determining channel offsets.
 */
static boolean_t
zen_umc_decode_find_df_rule(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	const zen_umc_df_t *df = &umc->umc_dfs[0];

	for (uint_t i = 0; i < df->zud_dram_nrules; i++) {
		const df_dram_rule_t *rule = &df->zud_rules[i];

		/*
		 * If this rule is not enabled, skip it.
		 */
		if ((rule->ddr_flags & DF_DRAM_F_VALID) == 0)
			continue;

		if (dec->dec_pa >= rule->ddr_base &&
		    dec->dec_pa < rule->ddr_limit) {
			dec->dec_df_ruleno = i;
			dec->dec_df_rule = rule;
			dec->dec_df_rulesrc = df;
			return (B_TRUE);
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_NO_DF_RULE;
	return (B_FALSE);
}

/*
 * This function takes care of the common logic of adjusting an address by the
 * base value in the rule and determining if we need to apply the DRAM hole or
 * not. This function is used in two different places:
 *
 *   o As part of adjusting the system address to construct the interleave
 *     address for DFv4 and Zen 3 based 6-channel hashing (see
 *     zen_umc_determine_ileave_addr() below).
 *   o As part of adjusting the system address at the beginning of normalization
 *     to a channel address.
 *
 * One thing to highlight is that the same adjustment we make in the first case
 * applies to a subset of things for interleaving; however, it applies to
 * everything when normalizing.
 */
static boolean_t
zen_umc_adjust_dram_addr(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    uint64_t *addrp, zen_umc_decode_failure_t errno)
{
	const uint64_t init_addr = *addrp;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_df_t *df = dec->dec_df_rulesrc;
	uint64_t mod_addr = init_addr;

	ASSERT3U(init_addr, >=, rule->ddr_base);
	ASSERT3U(init_addr, <, rule->ddr_limit);
	mod_addr -= rule->ddr_base;

	/*
	 * Determine if the hole applies to this rule.
	 */
	if ((rule->ddr_flags & DF_DRAM_F_HOLE) != 0 &&
	    (df->zud_flags & ZEN_UMC_DF_F_HOLE_VALID) != 0 &&
	    init_addr >= ZEN_UMC_TOM2_START) {
		uint64_t hole_size;
		hole_size = ZEN_UMC_TOM2_START -
		    umc->umc_dfs[0].zud_hole_base;
		if (mod_addr < hole_size) {
			dec->dec_fail = errno;
			dec->dec_fail_data = dec->dec_df_ruleno;
			return (B_FALSE);
		}

		mod_addr -= hole_size;
	}

	*addrp = mod_addr;
	return (B_TRUE);
}

/*
 * The inverse of zen_umc_adjust_dram_addr(); this returns the corresponding
 * system address for the given rule-relative address. This also takes care of
 * adjusting for the DRAM hole if the resulting address would otherwise land at
 * or above the start of the hole.
 */
static uint64_t
zen_umc_unadjust_dram_addr(const zen_umc_t *umc, const zen_umc_decoder_t *dec,
    uint64_t addr)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_df_t *df = dec->dec_df_rulesrc;
	uint64_t pa = addr + rule->ddr_base;

	if ((rule->ddr_flags & DF_DRAM_F_HOLE) != 0 &&
	    (df->zud_flags & ZEN_UMC_DF_F_HOLE_VALID) != 0) {
		const uint64_t hole_base = umc->umc_dfs[0].zud_hole_base;

		if (pa >= hole_base) {
			pa += ZEN_UMC_TOM2_START - hole_base;
		}
	}

	return (pa);
}

/*
 * Determine whether the address that hardware feeds into the interleave logic
 * is the raw system address or one that has had the rule's base and the DRAM
 * hole subtracted from it.
 *
 * See the final section under "Data Fabric Interleaving" in the big theory
 * statement in zen_umc.c but this boils down to:
 *
 *   o DF 2 (Zen 1): Use the raw address
 *   o DF 3 (Zen 2-3): Use the raw address unless it's not a power of 2
 *   o DF 3.5: Use the adjusted address
 *   o DF 4 (Zen 4): Use the adjusted address
 *   o DF 4D2 (Zen 4/5): Use the raw address
 */
static boolean_t
zen_umc_ileave_uses_raw_addr(const zen_umc_t *umc, const df_dram_rule_t *rule)
{
	if (umc->umc_df_rev <= DF_REV_3 &&
	    rule->ddr_chan_ileave != DF_CHAN_ILEAVE_6CH) {
		return (B_TRUE);
	}

	if (umc->umc_df_rev >= DF_REV_4D2) {
		return (B_TRUE);
	}

	return (B_FALSE);
}

/*
 * Take care of constructing the address we need to use for determining the
 * interleaving target fabric id. See the big theory statement in zen_umc.c for
 * more on this.
 */
static boolean_t
zen_umc_determine_ileave_addr(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;

	if (zen_umc_ileave_uses_raw_addr(umc, rule)) {
		dec->dec_ilv_pa = dec->dec_pa;
		return (B_TRUE);
	}

	dec->dec_ilv_pa = dec->dec_pa;
	if (!zen_umc_adjust_dram_addr(umc, dec, &dec->dec_ilv_pa,
	    ZEN_UMC_DECODE_F_ILEAVE_UNDERFLOW)) {
		return (B_FALSE);
	}

	return (B_TRUE);
}

/*
 * This is a simple interleaving case where we simply extract bits. No hashing
 * required! Per zen_umc.c, from lowest to highest, we have channel, die, and
 * then socket bits.
 */
static boolean_t
zen_umc_decode_ileave_nohash(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t nchan_bit, ndie_bit, nsock_bit, addr_bit;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	nsock_bit = rule->ddr_sock_ileave_bits;
	ndie_bit = rule->ddr_die_ileave_bits;
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
		nchan_bit = 0;
		break;
	case DF_CHAN_ILEAVE_2CH:
		nchan_bit = 1;
		break;
	case DF_CHAN_ILEAVE_4CH:
		nchan_bit = 2;
		break;
	case DF_CHAN_ILEAVE_8CH:
		nchan_bit = 3;
		break;
	case DF_CHAN_ILEAVE_16CH:
		nchan_bit = 4;
		break;
	case DF_CHAN_ILEAVE_32CH:
		nchan_bit = 5;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	/*
	 * Zero all of these out in case no bits are dedicated to this purpose.
	 * In those cases, then the value for this is always zero.
	 */
	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;
	addr_bit = rule->ddr_addr_start;
	if (nchan_bit > 0) {
		dec->dec_ilv_chan = bitx64(dec->dec_ilv_pa,
		    addr_bit + nchan_bit - 1, addr_bit);
		addr_bit += nchan_bit;
	}

	if (ndie_bit > 0) {
		dec->dec_ilv_die = bitx64(dec->dec_ilv_pa,
		    addr_bit + ndie_bit - 1, addr_bit);
		addr_bit += ndie_bit;
	}

	if (nsock_bit > 0) {
		dec->dec_ilv_sock = bitx64(dec->dec_ilv_pa,
		    addr_bit + nsock_bit - 1, addr_bit);
		addr_bit += nsock_bit;
	}

	return (B_TRUE);
}

/*
 * Perform the Zen 2/Zen 3 "COD" based hashing. See the zen_umc.c interleaving
 * section of the big theory statement for an overview of how this works.
 */
static boolean_t
zen_umc_decode_ileave_cod(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t nchan_bit;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	/*
	 * The order of bits here is defined by AMD. Yes, we do use the rule's
	 * address bit first and then skip to bit 12 for the second hash bit.
	 * The hash ranges are not paired with the address bits in order but
	 * are rotated.
	 */
	const uint32_t addr_bits[3] = { rule->ddr_addr_start, 12, 13 };
	const uint32_t adj[3] = { 2, 0, 1 };

	if (rule->ddr_sock_ileave_bits != 0 || rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_COD_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_COD4_2CH:
		nchan_bit = 1;
		break;
	case DF_CHAN_ILEAVE_COD2_4CH:
		nchan_bit = 2;
		break;
	case DF_CHAN_ILEAVE_COD1_8CH:
		nchan_bit = 3;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;

	/*
	 * Proceed to calculate the address hash based on the number of bits
	 * that we have been told to use based on the DF rule. Use the flags in
	 * the rule to determine which additional address ranges to hash in.
	 */
	for (uint_t i = 0; i < nchan_bit; i++) {
		uint8_t hash = 0;

		hash = bitx64(dec->dec_ilv_pa, addr_bits[i], addr_bits[i]);

		/*
		 * We always mix in bit 14 to the rule's starting address bit.
		 */
		if (i == 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 14, 14);
			hash ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 16 + adj[i],
			    16 + adj[i]);
			hash ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 21 + adj[i],
			    21 + adj[i]);
			hash ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 30 + adj[i],
			    30 + adj[i]);
			hash ^= val;
		}

		dec->dec_ilv_chan |= hash << i;
	}

	return (B_TRUE);
}

/*
 * Common logic to perform hashing across the NPS, NPS 1K, and NPS 2K variants.
 */
static void
zen_umc_decode_ileave_nps_common(zen_umc_decoder_t *dec,
    const uint32_t *addr_bits, const uint32_t *adj, uint32_t nsock_bits,
    uint32_t nchan_bits, boolean_t df4p0)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;

	for (uint32_t i = 0; i < nchan_bits + nsock_bits; i++) {
		uint8_t hash = 0;

		hash = bitx64(dec->dec_ilv_pa, addr_bits[i], addr_bits[i]);
		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 16 + adj[i],
			    16 + adj[i]);
			hash ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 21 + adj[i],
			    21 + adj[i]);
			hash ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 30 + adj[i], 30 +
			    adj[i]);
			hash ^= val;
		}

		/*
		 * While 1T is only supported in the NPS 1K/2K variant, rule
		 * normalization means this won't be set in the plain NPS case.
		 */
		if ((rule->ddr_flags & DF_DRAM_F_HASH_40_42) != 0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 40 + adj[i],
			    40 + adj[i]);
			hash ^= val;
		}

		/*
		 * If this is the first bit and we're not doing socket
		 * interleaving, then we need to add bit 14 to the running hash.
		 * This is only true for a strict DF v4.0 NPS style hash. We
		 * don't perform this for the 1K/2K variant.
		 */
		if (i == 0 && nsock_bits == 0 && df4p0) {
			uint8_t val = bitx64(dec->dec_ilv_pa, 14, 14);
			hash ^= val;
		}

		/*
		 * If socket interleaving is going on we need to store the first
		 * bit as the socket hash and then redirect the remaining bits
		 * to the channel, taking into account that the shift will be
		 * adjusted as a result.
		 */
		if (nsock_bits > 0) {
			if (i == 0) {
				dec->dec_ilv_sock = hash;
			} else {
				dec->dec_ilv_chan |= hash << (i - 1);
			}
		} else {
			dec->dec_ilv_chan |= hash << i;
		}
	}
}


/*
 * This implements the standard NPS hash for power of 2 based channel
 * configurations that is found in DFv4. For more information, please see the
 * interleaving portion of the zen_umc.c big theory statement.
 */
static boolean_t
zen_umc_decode_ileave_nps(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t nchan_bit, nsock_bit;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	/*
	 * The order of bits here is defined by AMD. Yes, this is start with the
	 * defined address bit and then skip to bit 12.
	 */
	const uint32_t addr_bits[4] = { rule->ddr_addr_start, 12, 13, 14 };
	const uint32_t adj[4] = { 0, 1, 2, 3 };

	if (rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	nsock_bit = rule->ddr_sock_ileave_bits;
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_2CH:
		nchan_bit = 1;
		break;
	case DF_CHAN_ILEAVE_NPS2_4CH:
		nchan_bit = 2;
		break;
	case DF_CHAN_ILEAVE_NPS1_8CH:
		nchan_bit = 3;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	ASSERT3U(nchan_bit + nsock_bit, <=, 4);
	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;

	zen_umc_decode_ileave_nps_common(dec, addr_bits, adj, nsock_bit,
	    nchan_bit, B_TRUE);
	return (B_TRUE);
}

/*
 * This implements the Zen 5 (really DF 4D2) NPS variants that work on both 1K
 * and 2K hashing.
 */
static boolean_t
zen_umc_decode_ileave_nps_k(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t nchan_bit, nsock_bit;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint32_t addr_bits_1k[5] = { rule->ddr_addr_start, 9, 12, 13,
	    14 };
	const uint32_t addr_bits_2k[4] = { rule->ddr_addr_start, 12, 13, 14 };
	const uint32_t adj_1k[5] = { 0, 1, 2, 3, 4 };
	const uint32_t adj_2k[4] = { 0, 2, 3, 4 };
	const uint32_t *addr_bits;
	const uint32_t *adj;

	if (rule->ddr_die_ileave_bits != 0 || rule->ddr_addr_start != 8) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	nsock_bit = rule->ddr_sock_ileave_bits;
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
		nchan_bit = 1;
		break;
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
		nchan_bit = 2;
		break;
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
		nchan_bit = 3;
		break;
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		nchan_bit = 4;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
		ASSERT3U(nchan_bit + nsock_bit, <=, 5);
		addr_bits = addr_bits_1k;
		adj = adj_1k;
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		ASSERT3U(nchan_bit + nsock_bit, <=, 4);
		addr_bits = addr_bits_2k;
		adj = adj_2k;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;
	zen_umc_decode_ileave_nps_common(dec, addr_bits, adj, nsock_bit,
	    nchan_bit, B_FALSE);
	return (B_TRUE);
}

/*
 * This implements the logic to perform the Zen 3 6ch special hash. It's worth
 * calling out that unlike all other hash functions, this does not support the
 * use of the DF_DRAM_F_HASH_16_18 flag.
 */
static void
zen_umc_decode_hash_zen3_6ch(const df_dram_rule_t *rule, uint64_t pa,
    uint8_t hashes[3])
{
	uint32_t addr_bit = rule->ddr_addr_start;
	/*
	 * Yes, we use these in a weird order. No, there is no 64K.
	 */
	const uint32_t bits_2M[3] = { 23, 21, 22 };
	const uint32_t bits_1G[3] = { 32, 30, 31 };

	hashes[0] = hashes[1] = hashes[2] = 0;
	for (uint_t i = 0; i < ZEN_UMC_COD_NBITS; i++) {
		hashes[i] = bitx64(pa, addr_bit + i, addr_bit + i);
		if (i == 0) {
			uint8_t val = bitx64(pa, addr_bit + 3, addr_bit + 3);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			uint8_t val = bitx64(pa, bits_2M[i], bits_2M[i]);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			uint8_t val = bitx64(pa, bits_1G[i], bits_1G[i]);
			hashes[i] ^= val;
		}
	}
}

/*
 * Perform Zen 3 6-channel hashing. This is pretty weird compared to others. See
 * the zen_umc.c big theory statement for the thorny details.
 */
static boolean_t
zen_umc_decode_ileave_zen3_6ch(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t hashes[3] = { 0 };
	const df_dram_rule_t *rule = dec->dec_df_rule;
	uint32_t addr_bit = rule->ddr_addr_start;

	if (rule->ddr_sock_ileave_bits != 0 || rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_COD_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	zen_umc_decode_hash_zen3_6ch(rule, dec->dec_ilv_pa, hashes);
	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;
	dec->dec_ilv_chan = hashes[0];
	if (hashes[1] == 1 && hashes[2] == 1) {
		uint64_t mod_addr = dec->dec_ilv_pa >> (addr_bit + 3);
		dec->dec_ilv_chan |= (mod_addr % 3) << 1;
	} else {
		dec->dec_ilv_chan |= hashes[1] << 1;
		dec->dec_ilv_chan |= hashes[2] << 2;
	}

	return (B_TRUE);
}

/*
 * This is the standard hash function for the non-power of two based NPS hashes.
 * See the big theory statement for more information. Unlike the normal NPS hash
 * which uses bit 14 conditionally based on socket interleaving, here it is
 * always used.
 */
static void
zen_umc_decode_hash_nps_mod(const df_dram_rule_t *rule, uint64_t pa,
    uint8_t hashes[3])
{
	const uint32_t addr_bits[3] = { rule->ddr_addr_start, 12, 13 };

	for (uint_t i = 0; i < ZEN_UMC_NPS_MOD_NBITS; i++) {
		hashes[i] = bitx64(pa, addr_bits[i], addr_bits[i]);
		if (i == 0) {
			uint8_t val = bitx64(pa, 14, 14);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			uint8_t val = bitx64(pa, 16 + i, 16 + i);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			uint8_t val = bitx64(pa, 21 + i, 21 + i);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			uint8_t val = bitx64(pa, 30 + i, 30 + i);
			hashes[i] ^= val;
		}
	}
}

static void
zen_umc_decode_hash_nps_k_mod(const df_dram_rule_t *rule, uint64_t pa,
    uint8_t hashes[4])
{
	const uint32_t addr_bits[4] = { rule->ddr_addr_start, 9, 12, 13 };

	for (size_t i = 0; i < ARRAY_SIZE(addr_bits); i++) {
		hashes[i] = bitx64(pa, addr_bits[i], addr_bits[i]);
		if (i == 0) {
			uint8_t val = bitx64(pa, 14, 14);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			uint8_t val = bitx64(pa, 16 + i, 16 + i);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			uint8_t val = bitx64(pa, 21 + i, 21 + i);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			uint8_t val = bitx64(pa, 30 + i, 30 + i);
			hashes[i] ^= val;
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_40_42) != 0) {
			uint8_t val = bitx64(pa, 40 + i, 40 + i);
			hashes[i] ^= val;
		}
	}
}

/*
 * Common parameters for the Zen 4 non-power of 2 hashes.
 */
static boolean_t
zen_umc_decode_nps_mod_params(zen_umc_decoder_t *dec, uint_t *modp,
    uint_t *nchanp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	uint_t mod, chan_bits;

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_3CH:
		mod = 3;
		chan_bits = 1;
		break;
	case DF_CHAN_ILEAVE_NPS2_5CH:
		mod = 5;
		chan_bits = 1;
		break;
	case DF_CHAN_ILEAVE_NPS2_6CH:
		mod = 3;
		chan_bits = 2;
		break;
	case DF_CHAN_ILEAVE_NPS1_10CH:
		mod = 5;
		chan_bits = 2;
		break;
	case DF_CHAN_ILEAVE_NPS1_12CH:
		mod = 3;
		chan_bits = 3;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	/*
	 * None of these support die interleaving.
	 */
	if (rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	ASSERT3U(mod, <=, ZEN_UMC_NPS_MOD_MAX);

	if (modp != NULL)
		*modp = mod;
	if (nchanp != NULL)
		*nchanp = chan_bits;

	return (B_TRUE);
}

/*
 * See the big theory statement in zen_umc.c which describes the rules for this
 * computation. This is a little less weird than the Zen 3 one, but still,
 * unique.
 */
static boolean_t
zen_umc_decode_ileave_nps_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t hashes[3] = { 0 };
	uint32_t nsock_bit, chan_mod;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	if (rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	nsock_bit = rule->ddr_sock_ileave_bits;

	if (!zen_umc_decode_nps_mod_params(dec, &chan_mod, NULL)) {
		return (B_FALSE);
	}

	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;
	zen_umc_decode_hash_nps_mod(rule, dec->dec_ilv_pa, hashes);

	if (nsock_bit > 0) {
		ASSERT3U(nsock_bit, ==, 1);
		dec->dec_ilv_sock = hashes[0];
	}

	dec->dec_ilv_chan = bitx64(dec->dec_ilv_pa, 63, 14) % chan_mod;
	if (hashes[0] == 1) {
		dec->dec_ilv_chan = (dec->dec_ilv_chan + 1) % chan_mod;
	}

	/*
	 * Use the remaining hash bits based on the number of channels. There is
	 * nothing else to do for 3/5 channel configs.
	 */
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS2_5CH:
		break;
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS1_10CH:
		dec->dec_ilv_chan += hashes[2] * chan_mod;
		break;
	case DF_CHAN_ILEAVE_NPS1_12CH:
		dec->dec_ilv_chan += ((hashes[2] << 1) | hashes[1]) * chan_mod;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	return (B_TRUE);
}

/*
 * Determine the interleave address for the NPS 1K/2K non-power of 2 based
 * values. Each of these uses a similar style of calculation with rather
 * different values and as such we use a data table for each of these that maps
 * to a given rule.
 */
static boolean_t
zen_umc_decode_ileave_nps_k_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t hashes[4] = { 0 };
	uint32_t chan, mod_val;
	uint64_t mod_addr;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_np2_k_rule_t *np2 = NULL;

	if ((np2 = zen_umc_decode_np2_k_rule(dec)) == NULL) {
		return (B_FALSE);
	}

	if (rule->ddr_die_ileave_bits != 0 || rule->ddr_addr_start != 8) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	/*
	 * These rules either require that socket interleaving is enabled or
	 * not. Make sure that this matches before we proceed.
	 */
	if (np2->zukr_sock != (rule->ddr_sock_ileave_bits == 1)) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan = 0;
	zen_umc_decode_hash_nps_k_mod(rule, dec->dec_ilv_pa, hashes);
	if (rule->ddr_sock_ileave_bits > 0) {
		ASSERT3U(rule->ddr_sock_ileave_bits, ==, 1);
		dec->dec_ilv_sock = hashes[0];
	}

	mod_addr = bitx64(dec->dec_ilv_pa, 63, np2->zukr_high);
	mod_addr = mod_addr << np2->zukr_mod_shift;
	for (uint32_t i = 0; i < np2->zukr_mod_shift; i++) {
		uint32_t bit = np2->zukr_mod_fill[i];
		if (bit != 0) {
			uint64_t val = bitx64(dec->dec_ilv_pa, bit, bit);
			mod_addr = bitset64(mod_addr, i, i, val);
		}
	}

	ASSERT3U(np2->zukr_mod, <=, ZEN_UMC_NPS_MOD_MAX);
	mod_val = (uint32_t)(mod_addr % np2->zukr_mod);
	chan = mod_val << np2->zukr_chan_mod_shift;
	for (uint32_t i = 0; i < np2->zukr_chan_mod_shift; i++) {
		VERIFY3U(np2->zukr_chan_fill[i], <, ARRAY_SIZE(hashes));
		uint32_t bit = np2->zukr_chan_fill[i];
		uint32_t val = hashes[np2->zukr_chan_fill[i]];
		chan = bitset32(chan, bit, bit, val);
	}

	dec->dec_ilv_chan = chan;
	return (B_TRUE);
}

/*
 * Our next task is to attempt to translate the PA and the DF rule from a system
 * address into a normalized address and a particular DRAM channel that it's
 * targeting. There are several things that we need to take into account here
 * when performing interleaving and translation:
 *
 *  o The DRAM Hole modifying our base address
 *  o The various interleave bits
 *  o Potentially hashing based on channel and global settings
 *  o Potential CS re-targeting registers (only on some systems)
 *  o Finally, the question of how to adjust for the DRAM hole and the base
 *    address changes based on the DF generation and channel configuration. This
 *    influences what address we start interleaving with.
 *
 * Note, this phase does not actually construct the normalized (e.g. channel)
 * address. That's done in a subsequent step. For more background, please see
 * the 'Data Fabric Interleaving' section of the zen_umc.c big theory statement.
 */
static boolean_t
zen_umc_decode_sysaddr_to_csid(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t sock, die, chan, remap_ruleset;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_cs_remap_t *remap;

	/*
	 * First, we must determine what the actual address used for
	 * interleaving is. This varies based on the interleaving and DF
	 * generation.
	 */
	if (!zen_umc_determine_ileave_addr(umc, dec)) {
		return (B_FALSE);
	}

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
	case DF_CHAN_ILEAVE_2CH:
	case DF_CHAN_ILEAVE_4CH:
	case DF_CHAN_ILEAVE_8CH:
	case DF_CHAN_ILEAVE_16CH:
	case DF_CHAN_ILEAVE_32CH:
		if (!zen_umc_decode_ileave_nohash(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
		if (!zen_umc_decode_ileave_cod(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
		if (!zen_umc_decode_ileave_nps(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_6CH:
		if (!zen_umc_decode_ileave_zen3_6ch(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS1_12CH:
	case DF_CHAN_ILEAVE_NPS2_5CH:
	case DF_CHAN_ILEAVE_NPS1_10CH:
		if (!zen_umc_decode_ileave_nps_mod(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		if (!zen_umc_decode_ileave_nps_k(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_3CH_1K:
	case DF_CHAN_ILEAVE_NPS2_6CH_1K:
	case DF_CHAN_ILEAVE_NPS1_12CH_1K:
	case DF_CHAN_ILEAVE_NPS0_24CH_1K:
	case DF_CHAN_ILEAVE_NPS2_5CH_1K:
	case DF_CHAN_ILEAVE_NPS1_10CH_1K:
	case DF_CHAN_ILEAVE_NPS4_3CH_2K:
	case DF_CHAN_ILEAVE_NPS2_6CH_2K:
	case DF_CHAN_ILEAVE_NPS1_12CH_2K:
	case DF_CHAN_ILEAVE_NPS0_24CH_2K:
	case DF_CHAN_ILEAVE_NPS2_5CH_2K:
	case DF_CHAN_ILEAVE_NPS1_10CH_2K:
		if (!zen_umc_decode_ileave_nps_k_mod(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_MI3H_8CH:
	case DF_CHAN_ILEAVE_MI3H_16CH:
	case DF_CHAN_ILEAVE_MI3H_32CH:
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	/*
	 * At this point we have dealt with decoding the interleave into the
	 * logical elements that it contains. We need to transform that back
	 * into a fabric ID, so we can add it to the base fabric ID in our rule.
	 * After that, we need to see if there is any CS remapping going on. If
	 * there is, we will replace the component part of the decomposed fabric
	 * ID. With that done, we can then transform the components back into
	 * our target fabric ID, which indicates which UMC we're after.
	 */
	zen_fabric_id_compose(&umc->umc_decomp, dec->dec_ilv_sock,
	    dec->dec_ilv_die, dec->dec_ilv_chan, &dec->dec_ilv_fabid);
	dec->dec_log_fabid = dec->dec_ilv_fabid + rule->ddr_dest_fabid;

	/*
	 * If there's no remapping to do, then we're done. Simply assign the
	 * logical ID as our target.
	 */
	zen_fabric_id_decompose(&umc->umc_decomp, dec->dec_log_fabid, &sock,
	    &die, &chan);
	if ((rule->ddr_flags & DF_DRAM_F_REMAP_EN) == 0) {
		dec->dec_targ_fabid = dec->dec_log_fabid;
		return (B_TRUE);
	}

	/*
	 * The DF contains multiple remapping tables. We must figure out which
	 * of these to actually use. There are two different ways that this can
	 * work. The first way is the one added in DFv4 and is used since then.
	 * In that case, the DRAM rule includes both that remapping was enabled
	 * and which of the multiple mapping tables to use.
	 *
	 * This feature also exists prior to DFv4, but only in Milan. In that
	 * world, indicated by the DF_DRAM_F_REMAP_SOCK flag, there is one table
	 * in each DF per-socket. Based on the destination socket from the data
	 * fabric ID, you pick the actual table to use.
	 *
	 * Once the table has been selected, we maintain the socket and die
	 * portions of the fabric ID as constants and replace the component with
	 * the one the remapping table indicates.
	 *
	 * Technically each DF has its own copy of the remapping tables. To make
	 * this work we rely on the following assumption: a given DF node has to
	 * be able to fully route all DRAM rules to a target. That is, a given
	 * DF node doesn't really forward a system address to the remote die for
	 * further interleave processing and therefore we must have enough
	 * information here to map it totally from the same DF that we got the
	 * CCM rules from in the first place, DF 0.
	 */
	if ((rule->ddr_flags & DF_DRAM_F_REMAP_SOCK) != 0) {
		remap_ruleset = sock;
	} else {
		remap_ruleset = rule->ddr_remap_ent;
	}

	if (remap_ruleset >= dec->dec_df_rulesrc->zud_cs_nremap) {
		dec->dec_fail = ZEN_UMC_DECODE_F_BAD_REMAP_SET;
		dec->dec_fail_data = remap_ruleset;
		return (B_FALSE);
	}

	remap = &dec->dec_df_rulesrc->zud_remap[remap_ruleset];
	if (chan >= remap->csr_nremaps) {
		dec->dec_fail = ZEN_UMC_DECODE_F_BAD_REMAP_ENTRY;
		dec->dec_fail_data = chan;
		return (B_FALSE);
	}

	dec->dec_remap_comp = remap->csr_remaps[chan];
	if ((dec->dec_remap_comp & ~umc->umc_decomp.dfd_comp_mask) != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_REMAP_HAS_BAD_COMP;
		dec->dec_fail_data = dec->dec_remap_comp;
		return (B_FALSE);
	}

	zen_fabric_id_compose(&umc->umc_decomp, sock, die, dec->dec_remap_comp,
	    &dec->dec_targ_fabid);

	return (B_TRUE);
}

/*
 * Our next step here is to actually take our target ID and find the
 * corresponding DF, UMC, and actual rule that was used. Note, we don't
 * decompose the ID and look things up that way for a few reasons. While each
 * UMC should map linearly to its instance/component ID, there are suggestions
 * that they can be renumbered. This makes it simplest to just walk over
 * everything (and there aren't that many things to walk over either).
 */
static boolean_t
zen_umc_decode_find_umc_rule(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	for (uint_t dfno = 0; dfno < umc->umc_ndfs; dfno++) {
		const zen_umc_df_t *df = &umc->umc_dfs[dfno];
		for (uint_t umcno = 0; umcno < df->zud_nchan; umcno++) {
			const zen_umc_chan_t *chan = &df->zud_chan[umcno];

			if (chan->chan_fabid != dec->dec_targ_fabid) {
				continue;
			}

			/*
			 * At this point we have found the UMC that we were
			 * looking for. Snapshot that and then figure out which
			 * rule index of it corresponds to our mapping so we can
			 * properly determine an offset. We will still use the
			 * primary CCM rule for all other calculations.
			 */
			dec->dec_umc_chan = chan;
			for (uint32_t ruleno = 0; ruleno < chan->chan_nrules;
			    ruleno++) {
				const df_dram_rule_t *rule =
				    &chan->chan_rules[ruleno];
				if ((rule->ddr_flags & DF_DRAM_F_VALID) == 0) {
					continue;
				}

				if (dec->dec_pa >= rule->ddr_base &&
				    dec->dec_pa < rule->ddr_limit) {
					dec->dec_umc_ruleno = ruleno;
					return (B_TRUE);
				}
			}

			dec->dec_fail = ZEN_UMC_DECODE_F_UMC_DOESNT_HAVE_PA;
			return (B_FALSE);
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_CANNOT_MAP_FABID;
	return (B_FALSE);
}

/*
 * Non-hashing interleave modes system address normalization logic. See the
 * zen_umc.c big theory statement for more information.
 */
static boolean_t
zen_umc_decode_normalize_nohash(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint_t nbits = 0;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	nbits += rule->ddr_sock_ileave_bits;
	nbits += rule->ddr_die_ileave_bits;
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
		break;
	case DF_CHAN_ILEAVE_2CH:
		nbits += 1;
		break;
	case DF_CHAN_ILEAVE_4CH:
		nbits += 2;
		break;
	case DF_CHAN_ILEAVE_8CH:
		nbits += 3;
		break;
	case DF_CHAN_ILEAVE_16CH:
		nbits += 4;
		break;
	case DF_CHAN_ILEAVE_32CH:
		nbits += 5;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	/*
	 * If we have a really simple configuration (e.g. no interleaving at
	 * all), then make sure that we do not actually do anything here.
	 */
	if (nbits > 0) {
		dec->dec_norm_addr = bitdel64(dec->dec_norm_addr,
		    rule->ddr_addr_start + nbits - 1, rule->ddr_addr_start);
	}

	return (B_TRUE);
}

/*
 * COD/NPS system address normalization logic. See the zen_umc.c big theory
 * statement for more information.
 */
static boolean_t
zen_umc_decode_normalize_hash(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint_t nbits = 0, nstart = 0;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	/*
	 * NPS 1K hashes remove bits 8 and 9 first. Determine how many bits to
	 * remove from the starting location. This will later be reduced based
	 * upon how many address bits there actually are.
	 */
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
		nstart = 2;
		break;
	default:
		nstart = 1;
		break;
	}

	/*
	 * NPS hashes allow for socket interleaving, COD hashes do not. Add
	 * socket interleaving, skip die.
	 */
	nbits += rule->ddr_sock_ileave_bits;
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
		nbits += 1;
		break;
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
		nbits += 2;
		break;
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
		nbits += 3;
		break;
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		nbits += 4;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
	}

	/*
	 * Don't remove more bits from the start than exist.
	 */
	if (nstart > nbits) {
		nstart = nbits;
	}

	/*
	 * Always remove high order bits before low order bits so we don't have
	 * to adjust the bits we need to remove.
	 */
	if (nbits > nstart) {
		uint_t start = 12;
		uint_t end = start + (nbits - nstart - 1);
		dec->dec_norm_addr = bitdel64(dec->dec_norm_addr, end, start);
	}

	dec->dec_norm_addr = bitdel64(dec->dec_norm_addr,
	    rule->ddr_addr_start + nstart - 1, rule->ddr_addr_start);
	return (B_TRUE);
}

/*
 * Now it's time to perform normalization of our favorite interleaving type.
 * Please see the comments in zen_umc.c on this to understand what we're doing
 * here and why.
 */
static boolean_t
zen_umc_decode_normalize_zen3_6ch(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t hashes[3] = { 0 };
	uint_t start, end;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	/*
	 * As per the theory statement, we always remove the hash bits here from
	 * the starting address. Because this is a 6-channel config, that turns
	 * into 3. Perform the hash again first.
	 */
	zen_umc_decode_hash_zen3_6ch(rule, dec->dec_norm_addr, hashes);
	start = rule->ddr_addr_start;
	end = rule->ddr_addr_start + ZEN_UMC_COD_NBITS - 1;
	dec->dec_norm_addr = bitdel64(dec->dec_norm_addr, end, start);

	/*
	 * This is the case the theory statement warned about. This gets
	 * normalized to the top of the DIMM's range (its two upper most bits
	 * are set).
	 */
	if (hashes[1] == 1 && hashes[2] == 1) {
		uint_t start = 14 - ZEN_UMC_COD_NBITS +
		    dec->dec_umc_chan->chan_np2_space0;
		dec->dec_norm_addr = bitset64(dec->dec_norm_addr, start + 1,
		    start, 0x3);
	}

	return (B_TRUE);
}

/*
 * Based on the algorithm of sorts described in zen_umc.c, we have a few
 * different phases of extraction and combination. This isn't quite like the
 * others where we simply delete bits.
 */
static boolean_t
zen_umc_decode_normalize_nps_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint64_t low, high, mid;
	uint_t nbits, chan_mod, sock_bits, nmid_bits;
	uint_t mid_start, mid_end;
	uint8_t hashes[3] = { 0 };
	const df_dram_rule_t *rule = dec->dec_df_rule;

	sock_bits = rule->ddr_sock_ileave_bits;

	if (!zen_umc_decode_nps_mod_params(dec, &chan_mod, &nbits)) {
		return (B_FALSE);
	}

	/*
	 * First extract the low bit range that we're using which is everything
	 * below the starting interleave address. We also always extract the
	 * high bits, which are always [63:14] and divide it by the modulus.
	 * Note, we apply the hash after any such division if needed. It becomes
	 * the new least significant bit.
	 */
	low = bitx64(dec->dec_norm_addr, rule->ddr_addr_start - 1, 0);
	high = bitx64(dec->dec_norm_addr, 63, 14) / chan_mod;
	zen_umc_decode_hash_nps_mod(rule, dec->dec_norm_addr, hashes);
	if (sock_bits == 0) {
		high = (high << 1) | hashes[0];
	}

	/*
	 * Now for the weirdest bit here, extracting the middle bits. Recall
	 * this hash uses bit 8, then 13, then 12 (the hash order is still 8,
	 * 12, 13, but it uses the hashes[2] before hashes[1] in
	 * zen_umc_decode_ileave_nps_mod()). So if we're only using 1 interleave
	 * bit, we just remove bit 8 (assuming that is our starting address) and
	 * our range is [13:9]. If we're using two, our range becomes [12:9],
	 * and if three, [11:9]. The 6 - nbits below comes from the fact that in
	 * a 1 bit interleave we have 5 bits. Because our mid_start/mid_end
	 * range is inclusive, we subtract one at the end from mid_end.
	 */
	nmid_bits = 6 - nbits;
	mid_start = rule->ddr_addr_start + 1;
	mid_end = mid_start + nmid_bits - 1;
	mid = bitx64(dec->dec_norm_addr, mid_end, mid_start);

	/*
	 * Because we've been removing bits, we don't use any of the start and
	 * ending ranges we calculated above for shifts, as that was what we
	 * needed from the original address.
	 */
	dec->dec_norm_addr = low | (mid << rule->ddr_addr_start) | (high <<
	    (rule->ddr_addr_start + nmid_bits));

	return (B_TRUE);
}

/*
 * Construct the normalized address for the NPS 1K/2K non-power of 2 instances.
 * See the theory statement for the rough formula used here. While each variant
 * uses slightly different values, that has been abstracted based on our data
 * table.
 */
static boolean_t
zen_umc_decode_normalize_nps_k_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint64_t high, mid, low;
	uint_t mid_end;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_np2_k_rule_t *np2 = NULL;

	if ((np2 = zen_umc_decode_np2_k_rule(dec)) == NULL) {
		return (B_FALSE);
	}

	low = bitx64(dec->dec_norm_addr, rule->ddr_addr_start - 1, 0);
	mid_end = np2->zukr_norm_addr + np2->zukr_norm_naddr - 1;
	VERIFY3U(mid_end, >=, rule->ddr_addr_start);
	mid = bitx64(dec->dec_norm_addr, mid_end, np2->zukr_norm_addr);

	high = bitx64(dec->dec_norm_addr, 63, np2->zukr_high);
	if (np2->zukr_div_naddr > 0) {
		uint_t ins_end = np2->zukr_div_addr + np2->zukr_div_naddr - 1;
		uint64_t insert = bitx64(dec->dec_norm_addr, ins_end,
		    np2->zukr_div_addr);

		high = high << np2->zukr_div_naddr;
		high = bitset64(high, np2->zukr_div_naddr - 1, 0, insert);
	}
	high = high / np2->zukr_mod;

	dec->dec_norm_addr = low | (mid << rule->ddr_addr_start) | (high <<
	    (rule->ddr_addr_start + np2->zukr_norm_naddr));
	return (B_TRUE);
}

/*
 * Now we need to go through and try to construct a normalized address using all
 * the information that we've gathered to date. To do this we need to take into
 * account all of the following transformations on the address that need to
 * occur. We apply modifications to the address in the following order:
 *
 *   o The base address of the rule
 *   o DRAM hole changes
 *   o Normalization of the address due to interleaving (more fun)
 *   o The DRAM offset register of the rule
 */
static boolean_t
zen_umc_decode_sysaddr_to_norm(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	const zen_umc_chan_t *chan = dec->dec_umc_chan;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	dec->dec_norm_addr = dec->dec_pa;
	if (!zen_umc_adjust_dram_addr(umc, dec, &dec->dec_norm_addr,
	    ZEN_UMC_DECODE_F_CALC_NORM_UNDERFLOW)) {
		return (B_FALSE);
	}

	/*
	 * Now for the most annoying part of this whole thing, normalizing based
	 * on our actual interleave format. The reason for this is that when
	 * interleaving is going on, it actually is removing bits that are just
	 * being used to direct it somewhere; however, it's actually generally
	 * speaking the same value in each location. See the big theory
	 * statement in zen_umc.c for more information.
	 */
	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
	case DF_CHAN_ILEAVE_2CH:
	case DF_CHAN_ILEAVE_4CH:
	case DF_CHAN_ILEAVE_8CH:
	case DF_CHAN_ILEAVE_16CH:
	case DF_CHAN_ILEAVE_32CH:
		if (!zen_umc_decode_normalize_nohash(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		if (!zen_umc_decode_normalize_hash(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_6CH:
		if (!zen_umc_decode_normalize_zen3_6ch(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS1_12CH:
	case DF_CHAN_ILEAVE_NPS2_5CH:
	case DF_CHAN_ILEAVE_NPS1_10CH:
		if (!zen_umc_decode_normalize_nps_mod(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_NPS4_3CH_1K:
	case DF_CHAN_ILEAVE_NPS2_6CH_1K:
	case DF_CHAN_ILEAVE_NPS1_12CH_1K:
	case DF_CHAN_ILEAVE_NPS0_24CH_1K:
	case DF_CHAN_ILEAVE_NPS2_5CH_1K:
	case DF_CHAN_ILEAVE_NPS1_10CH_1K:
	case DF_CHAN_ILEAVE_NPS4_3CH_2K:
	case DF_CHAN_ILEAVE_NPS2_6CH_2K:
	case DF_CHAN_ILEAVE_NPS1_12CH_2K:
	case DF_CHAN_ILEAVE_NPS0_24CH_2K:
	case DF_CHAN_ILEAVE_NPS2_5CH_2K:
	case DF_CHAN_ILEAVE_NPS1_10CH_2K:
		if (!zen_umc_decode_normalize_nps_k_mod(umc, dec)) {
			return (B_FALSE);
		}
		break;
	case DF_CHAN_ILEAVE_MI3H_8CH:
	case DF_CHAN_ILEAVE_MI3H_16CH:
	case DF_CHAN_ILEAVE_MI3H_32CH:
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	/*
	 * Determine if this rule has an offset to apply. Note, there is never
	 * an offset for rule 0, hence the index into this is one less than the
	 * actual rule number. Unlike other transformations these offsets
	 * describe the start of a normalized range. Therefore we need to
	 * actually add this value instead of subtract.
	 */
	if (dec->dec_umc_ruleno > 0) {
		uint32_t offno = dec->dec_umc_ruleno - 1;
		const chan_offset_t *offset = &chan->chan_offsets[offno];

		if (offset->cho_valid) {
			dec->dec_norm_addr += offset->cho_offset;
		}
	}

	return (B_TRUE);
}

/*
 * This applies the formula that determines a chip-select actually matches which
 * is defined as (address & ~mask) == (base & ~mask) in the PPR. There is both a
 * primary and secondary mask here. We need to pay attention to which is used
 * (if any) for later on.
 */
static boolean_t
zen_umc_decoder_cs_matches(const umc_cs_t *cs, const uint64_t norm,
    boolean_t *matched_sec)
{
	if ((cs->ucs_flags & UMC_CS_F_DECODE_EN) == 0) {
		return (B_FALSE);
	}

	if (cs->ucs_base.udb_valid != 0) {
		uint64_t imask = ~cs->ucs_base_mask;
		if ((norm & imask) == (cs->ucs_base.udb_base & imask)) {
			*matched_sec = B_FALSE;
			return (B_TRUE);
		}
	}

	if (cs->ucs_sec.udb_valid != 0) {
		uint64_t imask = ~cs->ucs_sec_mask;
		if ((norm & imask) == (cs->ucs_sec.udb_base & imask)) {
			*matched_sec = B_TRUE;
			return (B_TRUE);
		}
	}

	return (B_FALSE);
}

/*
 * Go through with our normalized address and map it to a given chip-select.
 * This as a side effect indicates which DIMM we're going out on as well. Note,
 * the final DIMM can change due to chip-select hashing; however, we use this
 * DIMM for determining all of the actual address translations.
 */
static boolean_t
zen_umc_decode_find_cs(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	const zen_umc_chan_t *chan = dec->dec_umc_chan;

	for (uint_t dimmno = 0; dimmno < ZEN_UMC_MAX_DIMMS; dimmno++) {
		const umc_dimm_t *dimm = &chan->chan_dimms[dimmno];

		if ((dimm->ud_flags & UMC_DIMM_F_VALID) == 0)
			continue;

		for (uint_t csno = 0; csno < ZEN_UMC_MAX_CS_PER_DIMM; csno++) {
			const umc_cs_t *cs = &dimm->ud_cs[csno];
			boolean_t is_sec = B_FALSE;

			if (zen_umc_decoder_cs_matches(cs, dec->dec_norm_addr,
			    &is_sec)) {
				dec->dec_dimm = dimm;
				dec->dec_cs = cs;
				dec->dec_log_csno = dimmno * ZEN_UMC_MAX_DIMMS +
				    csno;
				dec->dec_cs_sec = is_sec;
				return (B_TRUE);
			}
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_NO_CS_BASE_MATCH;
	return (B_FALSE);
}

/*
 * Extract the column from the address. For once, something that is almost
 * straightforward.
 */
static boolean_t
zen_umc_decode_cols(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t cols = 0;
	const umc_cs_t *cs = dec->dec_cs;

	for (uint_t i = 0; i < cs->ucs_ncol; i++) {
		uint32_t index;

		index = cs->ucs_col_bits[i];
		cols |= bitx64(dec->dec_norm_addr, index, index) << i;
	}

	dec->dec_dimm_col = cols;
	return (B_TRUE);
}

/*
 * The row is split into two different regions. There's a low and high value,
 * though the high value is only present in DDR4. Unlike the column, where each
 * bit is spelled out, each set of row bits are contiguous (low and high are
 * independent).
 */
static boolean_t
zen_umc_decode_rows(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t row = 0;
	uint8_t inv;
	const umc_cs_t *cs = dec->dec_cs;
	const uint_t total_bits = cs->ucs_nrow_lo + cs->ucs_nrow_hi;
	const uint_t lo_end = cs->ucs_nrow_lo + cs->ucs_row_low_bit - 1;

	row = bitx64(dec->dec_norm_addr, lo_end, cs->ucs_row_low_bit);
	if (cs->ucs_nrow_hi > 0) {
		const uint_t hi_end = cs->ucs_nrow_hi + cs->ucs_row_hi_bit - 1;
		const uint32_t hi = bitx64(dec->dec_norm_addr, hi_end,
		    cs->ucs_row_hi_bit);

		row |= hi << cs->ucs_nrow_lo;
	}

	if (dec->dec_cs_sec) {
		inv = cs->ucs_inv_msbs_sec;
	} else {
		inv = cs->ucs_inv_msbs;
	}

	/*
	 * We need to potentially invert the top two bits of the row address
	 * based on the low two bits of the inverted register below. Note, inv
	 * only has two valid bits below. So we shift them into place to perform
	 * the XOR. See the big theory statement in zen_umc.c for more on why
	 * this works.
	 */
	inv = inv << (total_bits - 2);
	row = row ^ inv;

	dec->dec_dimm_row = row;
	return (B_TRUE);
}

/*
 * Several of the hash schemes ask us to go through and xor all the bits that
 * are in an address to transform it into a single bit. This implements that for
 * a uint32_t. This is basically a bitwise XOR reduce.
 */
static uint8_t
zen_umc_running_xor32(const uint32_t in)
{
	uint8_t run = 0;

	for (uint_t i = 0; i < sizeof (in) * NBBY; i++) {
		run ^= bitx32(in, i, i);
	}

	return (run);
}

static uint8_t
zen_umc_running_xor64(const uint64_t in)
{
	uint8_t run = 0;

	for (uint_t i = 0; i < sizeof (in) * NBBY; i++) {
		run ^= bitx64(in, i, i);
	}

	return (run);
}

/*
 * Our goal here is to extract the number of banks and bank groups that are
 * used, if any.
 */
static boolean_t
zen_umc_decode_banks(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t bank = 0;
	const umc_cs_t *cs = dec->dec_cs;
	const umc_chan_hash_t *hash = &dec->dec_umc_chan->chan_hash;

	/*
	 * Get an initial bank address bit and then perform any hashing if
	 * bank hashing is enabled. Note, the memory controller's nbanks is the
	 * total number of bank and bank group bits, hence why it's used for
	 * the loop counter.
	 */
	for (uint_t i = 0; i < cs->ucs_nbanks; i++) {
		uint32_t row_hash, col_hash;
		uint8_t row_xor, col_xor;
		uint_t targ = cs->ucs_bank_bits[i];
		uint8_t val = bitx64(dec->dec_norm_addr, targ, targ);
		const umc_bank_hash_t *bank_hash = &hash->uch_bank_hashes[i];

		if ((hash->uch_flags & UMC_CHAN_HASH_F_BANK) == 0 ||
		    !hash->uch_bank_hashes[i].ubh_en) {
			bank |= val << i;
			continue;
		}

		/*
		 * See the big theory statement for more on this. Short form,
		 * bit-wise AND the row and column, then XOR shenanigans.
		 */
		row_hash = dec->dec_dimm_row & bank_hash->ubh_row_xor;
		col_hash = dec->dec_dimm_col & bank_hash->ubh_col_xor;
		row_xor = zen_umc_running_xor32(row_hash);
		col_xor = zen_umc_running_xor32(col_hash);
		bank |= (row_xor ^ col_xor ^ val) << i;
	}

	/*
	 * The bank and bank group are conjoined in the register and bit
	 * definitions. Once we've calculated that, extract it.
	 */
	dec->dec_dimm_bank_group = bitx8(bank, cs->ucs_nbank_groups - 1, 0);
	dec->dec_dimm_bank = bitx8(bank, cs->ucs_nbanks, cs->ucs_nbank_groups);
	return (B_TRUE);
}

/*
 * Extract the sub-channel. If not a DDR5 based device, simply set it to zero
 * and return. We can't forget to hash this if required.
 */
static boolean_t
zen_umc_decode_subchan(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t subchan;
	uint32_t row_hash, col_hash, bank_hash;
	uint8_t row_xor, col_xor, bank_xor;
	const umc_cs_t *cs = dec->dec_cs;
	const umc_chan_hash_t *hash = &dec->dec_umc_chan->chan_hash;

	switch (dec->dec_umc_chan->chan_type) {
	case UMC_DIMM_T_DDR5:
	case UMC_DIMM_T_LPDDR5:
		break;
	default:
		dec->dec_dimm_subchan = 0;
		return (B_TRUE);
	}

	subchan = bitx64(dec->dec_norm_addr, cs->ucs_subchan, cs->ucs_subchan);
	if ((hash->uch_flags & UMC_CHAN_HASH_F_PC) == 0 ||
	    !hash->uch_pc_hash.uph_en) {
		dec->dec_dimm_subchan = subchan;
		return (B_TRUE);
	}

	row_hash = dec->dec_dimm_row & hash->uch_pc_hash.uph_row_xor;
	col_hash = dec->dec_dimm_col & hash->uch_pc_hash.uph_col_xor;
	bank_hash = dec->dec_dimm_bank & hash->uch_pc_hash.uph_bank_xor;
	row_xor = zen_umc_running_xor32(row_hash);
	col_xor = zen_umc_running_xor32(col_hash);
	bank_xor = zen_umc_running_xor32(bank_hash);

	dec->dec_dimm_subchan = subchan ^ row_xor ^ col_xor ^ bank_xor;
	return (B_TRUE);
}

/*
 * Note that we have normalized the RM bits between the primary and secondary
 * base/mask registers so that way even though the DDR5 controller always uses
 * the same RM selection bits, it works in a uniform way for both DDR4 and DDR5.
 */
static boolean_t
zen_umc_decode_rank_mul(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t rm = 0;
	const umc_cs_t *cs = dec->dec_cs;
	const umc_chan_hash_t *hash = &dec->dec_umc_chan->chan_hash;

	for (uint_t i = 0; i < cs->ucs_nrm; i++) {
		uint8_t index = cs->ucs_rm_bits[i];
		uint8_t bit = bitx64(dec->dec_norm_addr, index, index);

		if ((hash->uch_flags & UMC_CHAN_HASH_F_RM) != 0 &&
		    hash->uch_rm_hashes[i].uah_en) {
			uint64_t norm_mask = dec->dec_norm_addr &
			    hash->uch_rm_hashes[i].uah_addr_xor;
			uint8_t norm_hash = zen_umc_running_xor64(norm_mask);
			bit = bit ^ norm_hash;
		}

		rm |= bit << i;
	}

	dec->dec_dimm_rm = rm;
	return (B_TRUE);
}

/*
 * Go through and determine the actual chip-select activated. This is subject to
 * hashing. Note, we first constructed a logical chip-select value based on
 * which of the four base/mask registers in the UMC we activated for the
 * channel. That basically seeded the two bit value we start with.
 */
static boolean_t
zen_umc_decode_chipsel(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint8_t csno = 0;
	const umc_cs_t *cs = dec->dec_cs;
	const umc_chan_hash_t *hash = &dec->dec_umc_chan->chan_hash;

	for (uint_t i = 0; i < ZEN_UMC_MAX_CS_BITS; i++) {
		uint8_t bit = bitx8(dec->dec_log_csno, i, i);
		if ((hash->uch_flags & UMC_CHAN_HASH_F_CS) != 0 &&
		    hash->uch_cs_hashes[i].uah_en) {
			uint64_t mask = dec->dec_norm_addr &
			    hash->uch_cs_hashes[i].uah_addr_xor;
			uint8_t rxor = zen_umc_running_xor64(mask);
			bit = bit ^ rxor;
		}
		csno |= bit << i;
	}

	/*
	 * It is not entirely clear what the circumstances are that we need to
	 * apply the chip-select xor. Right now we always apply it. This only
	 * exists on a few DDR5 SoCs, it seems, and we zero out other cases to
	 * try and have a uniform and reasonable path. This tells us what the
	 * absolute chip-select is in the channel. We record this for debugging
	 * purposes and to derive the DIMM and CS.
	 */
	dec->dec_chan_csno = (csno ^ cs->ucs_cs_xor) & 0x3;

	/*
	 * Now that we actually know which chip-select we're targeting, go back
	 * and actual indicate which DIMM we'll go out to and what chip-select
	 * it is relative to the DIMM. This may have changed out due to CS
	 * hashing. As such we have to now snapshot our final DIMM and
	 * chip-select.
	 */
	dec->dec_dimm_no = dec->dec_chan_csno >> 1;
	dec->dec_dimm_csno = dec->dec_chan_csno % 2;
	return (B_TRUE);
}

/*
 * Initialize the decoder state. We do this by first zeroing it all and then
 * setting various result addresses to the UINTXX_MAX that is appropriate. These
 * work as better sentinel values than zero; however, we always zero the
 * structure to be defensive, cover pointers, etc.
 */
static void
zen_umc_decoder_init(zen_umc_decoder_t *dec)
{
	bzero(dec, sizeof (*dec));

	dec->dec_pa = dec->dec_ilv_pa = UINT64_MAX;
	dec->dec_df_ruleno = UINT32_MAX;
	dec->dec_ilv_sock = dec->dec_ilv_die = dec->dec_ilv_chan =
	    dec->dec_ilv_fabid = dec->dec_log_fabid = dec->dec_remap_comp =
	    dec->dec_targ_fabid = UINT32_MAX;
	dec->dec_umc_ruleno = UINT32_MAX;
	dec->dec_norm_addr = UINT64_MAX;
	dec->dec_dimm_col = dec->dec_dimm_row = UINT32_MAX;
	dec->dec_log_csno = dec->dec_dimm_bank = dec->dec_dimm_bank_group =
	    dec->dec_dimm_subchan = dec->dec_dimm_rm = dec->dec_chan_csno =
	    dec->dec_dimm_no = dec->dec_dimm_csno = UINT8_MAX;
}

boolean_t
zen_umc_decode_pa(const zen_umc_t *umc, const uint64_t pa,
    zen_umc_decoder_t *dec)
{
	zen_umc_decoder_init(dec);
	dec->dec_pa = pa;

	/*
	 * Before we proceed through decoding, the first thing we should try to
	 * do is verify that this is even something that could be DRAM.
	 */
	if (!zen_umc_decode_is_dram(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * The very first thing that we need to do is find a data fabric rule
	 * that corresponds to this memory address. This will be used to
	 * determine which set of rules for interleave and related we actually
	 * should then use.
	 */
	if (!zen_umc_decode_find_df_rule(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Now that we have a DF rule, we must take a more involved step of
	 * mapping to a given CS, e.g. a specific UMC channel. This will tell us
	 * the socket and die as well. This takes care of all the interleaving
	 * and remapping and produces a target fabric ID.
	 */
	if (!zen_umc_decode_sysaddr_to_csid(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * With that target ID known, now actually map this to a corresponding
	 * UMC.
	 */
	if (!zen_umc_decode_find_umc_rule(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * With the target and corresponding rules and offset information,
	 * actually perform normalization.
	 */
	if (!zen_umc_decode_sysaddr_to_norm(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Finally, we somehow managed to actually construct a normalized
	 * address. Now we must begin the act of transforming this channel
	 * address into something that makes sense to address a DIMM. To start
	 * with determine which logical chip-select, which determines where we
	 * source all our data to use.
	 */
	if (!zen_umc_decode_find_cs(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Now that we have the logical chip-select matched that we're sourcing
	 * our data from, the next this is a bit more involved: we need to
	 * extract the row, column, rank/rank multiplication, bank, and bank
	 * group out of all this, while taking into account all of our hashes.
	 *
	 * To do this, we begin by first calculating the row and column as those
	 * will be needed to determine some of our other values here.
	 */
	if (!zen_umc_decode_rows(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	if (!zen_umc_decode_cols(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Now that we have the rows and columns we can go through and determine
	 * the bank and bank group. This depends on the above.
	 */
	if (!zen_umc_decode_banks(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * If we have a DDR5 generation DIMM then we need to consider the
	 * subchannel. This doesn't exist in DDR4 systems (the function handles
	 * this reality). Because of potential hashing, this needs to come after
	 * the row, column, and bank have all been determined.
	 */
	if (!zen_umc_decode_subchan(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Time for the last two pieces here: the actual chip select used and
	 * then figuring out which rank, taking into account rank
	 * multiplication. Don't worry, these both have hashing opportunities.
	 */
	if (!zen_umc_decode_rank_mul(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	if (!zen_umc_decode_chipsel(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * Somehow, that's it.
	 */
	return (B_TRUE);
}

/*
 * Returns the number of channel interleave targets that a rule spreads across
 * within a single socket and die, i.e. the maximum value of the channel
 * interleave ID plus one.
 */
static uint32_t
zen_umc_ileave_nchan(df_chan_ileave_t ileave)
{
	switch (ileave) {
	case DF_CHAN_ILEAVE_1CH:
		return (1);
	case DF_CHAN_ILEAVE_2CH:
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
		return (2);
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS4_3CH_1K:
	case DF_CHAN_ILEAVE_NPS4_3CH_2K:
		return (3);
	case DF_CHAN_ILEAVE_4CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
		return (4);
	case DF_CHAN_ILEAVE_NPS2_5CH:
	case DF_CHAN_ILEAVE_NPS2_5CH_1K:
	case DF_CHAN_ILEAVE_NPS2_5CH_2K:
		return (5);
	case DF_CHAN_ILEAVE_6CH:
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS2_6CH_1K:
	case DF_CHAN_ILEAVE_NPS2_6CH_2K:
		return (6);
	case DF_CHAN_ILEAVE_8CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
		return (8);
	case DF_CHAN_ILEAVE_NPS1_10CH:
	case DF_CHAN_ILEAVE_NPS1_10CH_1K:
	case DF_CHAN_ILEAVE_NPS1_10CH_2K:
		return (10);
	case DF_CHAN_ILEAVE_NPS1_12CH:
	case DF_CHAN_ILEAVE_NPS1_12CH_1K:
	case DF_CHAN_ILEAVE_NPS1_12CH_2K:
	/*
	 * The 24 channel variants always require socket interleaving, so from
	 * the perspective of a single socket there are only 12 targets.
	 */
	case DF_CHAN_ILEAVE_NPS0_24CH_1K:
	case DF_CHAN_ILEAVE_NPS0_24CH_2K:
		return (12);
	case DF_CHAN_ILEAVE_16CH:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		return (16);
	case DF_CHAN_ILEAVE_32CH:
		return (32);
	case DF_CHAN_ILEAVE_MI3H_8CH:
	case DF_CHAN_ILEAVE_MI3H_16CH:
	case DF_CHAN_ILEAVE_MI3H_32CH:
	default:
		return (0);
	}
}

/*
 * Find a channel by its logical channel id for the given socket/die.
 */
const zen_umc_chan_t *
zen_umc_find_chan_by_id(const zen_umc_t *umc, uint32_t sock, uint32_t die,
    uint32_t logid)
{
	for (uint_t dfno = 0; dfno < umc->umc_ndfs; dfno++) {
		const zen_umc_df_t *df = &umc->umc_dfs[dfno];
		for (uint_t umcno = 0; umcno < df->zud_nchan; umcno++) {
			const zen_umc_chan_t *chan = &df->zud_chan[umcno];
			uint32_t csock, cdie, ccomp;

			if (chan->chan_logid != logid)
				continue;

			zen_fabric_id_decompose(&umc->umc_decomp,
			    chan->chan_fabid, &csock, &cdie, &ccomp);
			if (csock == sock && cdie == die)
				return (chan);
		}
	}
	return (NULL);
}

/*
 * Find the DRAM rule in the UMC that covers the normalized address and remove
 * its offset. Recall that rule 0 never has an offset and that each subsequent
 * rule's offset indicates where its normalized addresses begin. The rule with
 * the largest enabled offset at or below the address is the one that was used.
 * A rule beyond the first whose offset is not enabled does not contribute to
 * the channel's normalized address space and is skipped, leaving rule 0 to
 * cover everything below the lowest enabled offset. This is roughly the
 * inverse of the tail of zen_umc_decode_sysaddr_to_norm().
 */
static boolean_t
zen_umc_denorm_find_umc_rule(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	const zen_umc_chan_t *chan = dec->dec_umc_chan;
	uint64_t best_off = 0;
	boolean_t found = B_FALSE;

	for (uint32_t ruleno = 0; ruleno < chan->chan_nrules; ruleno++) {
		const df_dram_rule_t *rule = &chan->chan_rules[ruleno];
		uint64_t offset = 0;

		if ((rule->ddr_flags & DF_DRAM_F_VALID) == 0) {
			continue;
		}

		if (ruleno > 0) {
			const chan_offset_t *off =
			    &chan->chan_offsets[ruleno - 1];

			if (!off->cho_valid) {
				continue;
			}
			offset = off->cho_offset;
		}

		if (dec->dec_norm_addr < offset) {
			continue;
		}

		if (!found || offset >= best_off) {
			found = B_TRUE;
			best_off = offset;
			dec->dec_umc_ruleno = ruleno;
		}
	}

	if (!found) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NORM_NO_UMC_RULE;
		dec->dec_fail_data = dec->dec_norm_addr;
		return (B_FALSE);
	}

	zd->zd_adj = dec->dec_norm_addr - best_off;
	return (B_TRUE);
}

/*
 * This finds the CCM rule with the same range as the UMC rule found by
 * zen_umc_denorm_find_umc_rule(). This matches the behaviour of the forward
 * path which always uses the primary CCM rule for interleave and remap details.
 */
static boolean_t
zen_umc_denorm_find_df_rule(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	const zen_umc_df_t *df = &umc->umc_dfs[0];
	const zen_umc_chan_t *chan = dec->dec_umc_chan;
	const df_dram_rule_t *urule = &chan->chan_rules[dec->dec_umc_ruleno];

	for (uint_t i = 0; i < df->zud_dram_nrules; i++) {
		const df_dram_rule_t *rule = &df->zud_rules[i];

		if ((rule->ddr_flags & DF_DRAM_F_VALID) == 0)
			continue;

		if (rule->ddr_base == urule->ddr_base &&
		    rule->ddr_limit == urule->ddr_limit) {
			dec->dec_df_ruleno = i;
			dec->dec_df_rule = rule;
			dec->dec_df_rulesrc = df;
			return (B_TRUE);
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_NORM_NO_DF_RULE;
	dec->dec_fail_data = dec->dec_umc_ruleno;
	return (B_FALSE);
}

/*
 * Work backwards from the channel's fabric ID to the socket, die, and channel
 * values that the interleave logic must have produced. This is the inverse of
 * the tail of zen_umc_decode_sysaddr_to_csid().
 */
static boolean_t
zen_umc_denorm_ileave_ids(const zen_umc_t *umc, zen_umc_decoder_t *dec)
{
	uint32_t sock, die, comp, logcomp, nchan;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_chan_t *chan = dec->dec_umc_chan;

	dec->dec_targ_fabid = chan->chan_fabid;
	zen_fabric_id_decompose(&umc->umc_decomp, dec->dec_targ_fabid, &sock,
	    &die, &comp);
	logcomp = comp;

	/*
	 * If remapping is enabled, the component ID derived from the (channel)
	 * target fabric ID is that of the physical component rather than the
	 * original logical component. To find it, we search the appropriate
	 * remap table for a matching entry.
	 */
	if ((rule->ddr_flags & DF_DRAM_F_REMAP_EN) != 0) {
		uint32_t remap_ruleset;
		const zen_umc_cs_remap_t *remap;
		boolean_t found = B_FALSE;

		if ((rule->ddr_flags & DF_DRAM_F_REMAP_SOCK) != 0) {
			remap_ruleset = sock;
		} else {
			remap_ruleset = rule->ddr_remap_ent;
		}

		if (remap_ruleset >= dec->dec_df_rulesrc->zud_cs_nremap) {
			dec->dec_fail = ZEN_UMC_DECODE_F_BAD_REMAP_SET;
			dec->dec_fail_data = remap_ruleset;
			return (B_FALSE);
		}

		remap = &dec->dec_df_rulesrc->zud_remap[remap_ruleset];
		for (uint_t i = 0; i < remap->csr_nremaps; i++) {
			if (remap->csr_remaps[i] == comp) {
				logcomp = i;
				found = B_TRUE;
				break;
			}
		}

		if (!found) {
			dec->dec_fail = ZEN_UMC_DECODE_F_NORM_NO_REMAP_ENTRY;
			dec->dec_fail_data = comp;
			return (B_FALSE);
		}

		if ((logcomp & ~umc->umc_decomp.dfd_comp_mask) != 0) {
			dec->dec_fail = ZEN_UMC_DECODE_F_REMAP_HAS_BAD_COMP;
			dec->dec_fail = logcomp;
			return (B_FALSE);
		}

		dec->dec_remap_comp = comp;
		zen_fabric_id_compose(&umc->umc_decomp, sock, die, logcomp,
		    &dec->dec_log_fabid);
	} else {
		dec->dec_log_fabid = dec->dec_targ_fabid;
	}

	if (dec->dec_log_fabid < rule->ddr_dest_fabid) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NORM_FABID_RULE_MISMATCH;
		dec->dec_fail_data = dec->dec_log_fabid;
		return (B_FALSE);
	}

	/*
	 * At this point, with the base fabric ID from the rule and a logical
	 * fabric ID, we can compute the interleave bits.
	 */
	dec->dec_ilv_fabid = dec->dec_log_fabid - rule->ddr_dest_fabid;
	zen_fabric_id_decompose(&umc->umc_decomp, dec->dec_ilv_fabid,
	    &dec->dec_ilv_sock, &dec->dec_ilv_die, &dec->dec_ilv_chan);

	/*
	 * Finally, make sure that the interleave values we derived are ones
	 * that this rule could have produced.
	 */
	nchan = zen_umc_ileave_nchan(rule->ddr_chan_ileave);
	if (nchan == 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	if (dec->dec_ilv_chan >= nchan ||
	    dec->dec_ilv_sock >= (1U << rule->ddr_sock_ileave_bits) ||
	    dec->dec_ilv_die >= (1U << rule->ddr_die_ileave_bits)) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NORM_ILEAVE_RULE_MISMATCH;
		dec->dec_fail_data = dec->dec_ilv_fabid;
		return (B_FALSE);
	}

	return (B_TRUE);
}

/*
 * This implements the inverse for non-hashing interleave modes and thus returns
 * at most 1 candidate. The inverse of zen_umc_decode_normalize_nohash().
 */
static boolean_t
zen_umc_denorm_nohash(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	uint_t nchan_bit, ndie_bit, nsock_bit, nbits;
	uint64_t val, addr;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	nsock_bit = rule->ddr_sock_ileave_bits;
	ndie_bit = rule->ddr_die_ileave_bits;

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
		nchan_bit = 0;
		break;
	case DF_CHAN_ILEAVE_2CH:
		nchan_bit = 1;
		break;
	case DF_CHAN_ILEAVE_4CH:
		nchan_bit = 2;
		break;
	case DF_CHAN_ILEAVE_8CH:
		nchan_bit = 3;
		break;
	case DF_CHAN_ILEAVE_16CH:
		nchan_bit = 4;
		break;
	case DF_CHAN_ILEAVE_32CH:
		nchan_bit = 5;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	addr = zd->zd_adj;

	nbits = nchan_bit + ndie_bit + nsock_bit;
	if (nbits > 0) {
		const uint_t start = rule->ddr_addr_start;

		val = dec->dec_ilv_chan;
		val |= (uint64_t)dec->dec_ilv_die << nchan_bit;
		val |= (uint64_t)dec->dec_ilv_sock << (nchan_bit + ndie_bit);
		addr = bitins64(addr, start + nbits - 1, start, val);
	}

	zd->zd_cands[0] = addr;
	zd->zd_ncands = 1;
	return (B_TRUE);
}

/*
 * This initializes the common parameters shared by COD/NPS (1K/2K power of 2)
 * hashes we'll use during the denormalization steps.
 */
static boolean_t
zen_umc_denorm_hash_params_init(zen_umc_decoder_t *dec,
    zen_umc_denorm_hash_params_t *zhp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint32_t adj_norm[5] = { 0, 1, 2, 3, 4 };
	const uint32_t adj_2k[4] = { 0, 2, 3, 4 };
	const uint32_t adj_cod[3] = { 2, 0, 1 };
	const uint32_t addr_bits_cod[3] = { rule->ddr_addr_start, 12, 13 };
	const uint32_t addr_bits_nps[4] = { rule->ddr_addr_start, 12, 13, 14 };
	const uint32_t addr_bits_1k[5] = { rule->ddr_addr_start, 9, 12, 13,
	    14 };
	const uint32_t addr_bits_2k[4] = { rule->ddr_addr_start, 12, 13, 14 };
	uint_t nbits, nstart;

	bzero(zhp, sizeof (*zhp));
	zhp->zhp_nps_hash = B_TRUE;

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
		if (rule->ddr_sock_ileave_bits != 0 ||
		    rule->ddr_die_ileave_bits != 0) {
			dec->dec_fail = ZEN_UMC_DECODE_F_COD_BAD_ILEAVE;
			dec->dec_fail_data = dec->dec_df_ruleno;
			return (B_FALSE);
		}
		bcopy(addr_bits_cod, zhp->zhp_addr_bits,
		    sizeof (addr_bits_cod));
		bcopy(adj_cod, zhp->zhp_adj, sizeof (adj_cod));
		zhp->zhp_nps_hash = B_FALSE;
		nstart = 1;
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
		if (rule->ddr_die_ileave_bits != 0) {
			dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
			dec->dec_fail_data = dec->dec_df_ruleno;
			return (B_FALSE);
		}
		bcopy(addr_bits_nps, zhp->zhp_addr_bits,
		    sizeof (addr_bits_nps));
		bcopy(adj_norm, zhp->zhp_adj, sizeof (adj_norm));
		zhp->zhp_df4p0 = B_TRUE;
		nstart = 1;
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
		if (rule->ddr_die_ileave_bits != 0 ||
		    rule->ddr_addr_start != 8) {
			dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
			dec->dec_fail_data = dec->dec_df_ruleno;
			return (B_FALSE);
		}
		bcopy(addr_bits_1k, zhp->zhp_addr_bits, sizeof (addr_bits_1k));
		bcopy(adj_norm, zhp->zhp_adj, sizeof (adj_norm));
		nstart = 2;
		break;
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		if (rule->ddr_die_ileave_bits != 0 ||
		    rule->ddr_addr_start != 8) {
			dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
			dec->dec_fail_data = dec->dec_df_ruleno;
			return (B_FALSE);
		}
		bcopy(addr_bits_2k, zhp->zhp_addr_bits, sizeof (addr_bits_2k));
		bcopy(adj_2k, zhp->zhp_adj, sizeof (adj_2k));
		nstart = 1;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
		nbits = 1;
		break;
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
		nbits = 2;
		break;
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
		nbits = 3;
		break;
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		nbits = 4;
		break;
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}
	nbits += rule->ddr_sock_ileave_bits;

	ASSERT3U(nbits, <=, ZEN_UMC_HASH_NBITS);

	/*
	 * Don't remove more bits from the start than exist.
	 */
	if (nstart > nbits) {
		nstart = nbits;
	}

	zhp->zhp_nstart = nstart;
	zhp->zhp_nbits = nbits;
	zhp->zhp_nsock = rule->ddr_sock_ileave_bits;
	return (B_TRUE);
}

/*
 * The inverse of zen_umc_decode_normalize_hash(). Re-insert zeros where the
 * interleave bits used to be, in the reverse order of their removal. The actual
 * values are filled in later by zen_umc_denorm_hash_fill() once we know the
 * address that the hash was computed over.
 */
static boolean_t
zen_umc_denorm_hash(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	uint_t nstart, nbits, nsock;
	uint64_t addr;
	zen_umc_denorm_hash_params_t zhp;
	const df_dram_rule_t *rule = dec->dec_df_rule;

	if (!zen_umc_denorm_hash_params_init(dec, &zhp)) {
		return (B_FALSE);
	}

	nstart = zhp.zhp_nstart;
	nbits = zhp.zhp_nbits;
	nsock = zhp.zhp_nsock;

	addr = zd->zd_adj;

	if (nstart > 0) {
		addr = bitins64(addr, rule->ddr_addr_start + nstart - 1,
		    rule->ddr_addr_start, 0);
	}

	if (nbits > nstart) {
		uint_t start = 12;
		uint_t end = start + (nbits - nstart - 1);
		addr = bitins64(addr, end, start, 0);
	}

	/*
	 * Record the target hash values. When socket interleaving is enabled,
	 * the first hash bit is the socket and the rest are the channel.
	 */
	for (uint_t i = 0; i < nbits; i++) {
		if (nsock > 0) {
			if (i == 0) {
				zd->zd_hashes[i] = dec->dec_ilv_sock & 1;
			} else {
				zd->zd_hashes[i] = bitx32(dec->dec_ilv_chan,
				    i - 1, i - 1);
			}
		} else {
			zd->zd_hashes[i] = bitx32(dec->dec_ilv_chan, i, i);
		}
		zd->zd_hash_used[i] = B_TRUE;
	}

	zd->zd_cands[0] = addr;
	zd->zd_ncands = 1;
	return (B_TRUE);
}

/*
 * This solves for the bits originally removed in a COD/NPS(/1K/2K power of 2)
 * hash, i.e. inverse of zen_umc_decode_ileave_cod() and
 * zen_umc_decode_ileave_nps_common().
 */
static boolean_t
zen_umc_denorm_hash_fill(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    const zen_umc_denorm_t *zd, uint64_t src, uint64_t *addrp)
{
	zen_umc_denorm_hash_params_t zhp;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	uint64_t addr = *addrp;
	const uint32_t *addr_bits, *adj;
	boolean_t df4p0, nps_hash;
	uint_t nsock;

	if (!zen_umc_denorm_hash_params_init(dec, &zhp)) {
		return (B_FALSE);
	}

	addr_bits = zhp.zhp_addr_bits;
	adj = zhp.zhp_adj;
	df4p0 = zhp.zhp_df4p0;
	nps_hash = zhp.zhp_nps_hash;
	nsock = zhp.zhp_nsock;

	for (uint_t i = 0; i < zhp.zhp_nbits; i++) {
		uint8_t hash = zd->zd_hashes[i];

		/*
		 * COD hashes always add in bit 14 to the hash for the first
		 * bit, while strict DF v4.0 NPS style hashes only do so if
		 * socket interleaving is disabled.
		 */
		if (i == 0 && (!nps_hash || (nsock == 0 && df4p0))) {
			hash ^= bitx64(src, 14, 14);
		}

		/*
		 * The 1T portion of the address is only supported in the
		 * NPS 1K/2K variant.
		 */
		if (nps_hash && (rule->ddr_flags & DF_DRAM_F_HASH_40_42) != 0) {
			hash ^= bitx64(src, 40 + adj[i], 40 + adj[i]);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			hash ^= bitx64(src, 30 + adj[i], 30 + adj[i]);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			hash ^= bitx64(src, 21 + adj[i], 21 + adj[i]);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			hash ^= bitx64(src, 16 + adj[i], 16 + adj[i]);
		}

		addr = bitset64(addr, addr_bits[i], addr_bits[i], hash);
	}

	*addrp = addr;
	return (B_TRUE);
}

/*
 * Denormalization for everyone's favourite interleave type! See the big theory
 * statement in zen_umc.c but the crux of it is we have two cases to consider
 * depending on whether the two upper hash bits were set (hash[2:1] == 0b11).
 * The inverse of zen_umc_decode_normalize_zen3_6ch().
 */
static boolean_t
zen_umc_denorm_zen3_6ch(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	uint64_t addr = zd->zd_adj;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint_t start = rule->ddr_addr_start;
	const uint_t end = start + ZEN_UMC_COD_NBITS - 1;
	const uint_t sp_start = 14 - ZEN_UMC_COD_NBITS +
	    dec->dec_umc_chan->chan_np2_space0;
	const uint32_t chan_hi = dec->dec_ilv_chan >> 1;

	if (rule->ddr_sock_ileave_bits != 0 || rule->ddr_die_ileave_bits != 0) {
		dec->dec_fail = ZEN_UMC_DECODE_F_COD_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	zd->zd_hashes[0] = dec->dec_ilv_chan & 1;
	zd->zd_hash_used[0] = zd->zd_hash_used[1] = zd->zd_hash_used[2] =
	    B_TRUE;

	/*
	 * The special case where an address got normalized to the top of the
	 * DIMM's range (its two upper most bits are set).
	 */
	if (bitx64(addr, sp_start + 1, sp_start) == 0x3) {
		boolean_t found = B_FALSE;

		zd->zd_hashes[1] = zd->zd_hashes[2] = 1;

		/*
		 * We recover the original top two bits by simply trying every
		 * possible option. This works as the address above the
		 * removed bits mod 3 must equal chan[2:1] and there's only one
		 * valid option.
		 */
		for (uint64_t i = 0; i < 3; i++) {
			uint64_t v = bitset64(addr, sp_start + 1, sp_start, i);
			if ((v >> start) % 3 == chan_hi) {
				addr = v;
				found = B_TRUE;
				break;
			}
		}

		if (!found) {
			dec->dec_fail = ZEN_UMC_DECODE_F_NORM_ROUNDTRIP;
			dec->dec_fail_data = zd->zd_adj;
			return (B_FALSE);
		}
	} else {
		zd->zd_hashes[1] = chan_hi & 1;
		zd->zd_hashes[2] = (chan_hi >> 1) & 1;
	}

	zd->zd_cands[0] = bitins64(addr, end, start, 0);
	zd->zd_ncands = 1;
	return (B_TRUE);
}

/*
 * This solves for the bits removed for Zen 3 6-channel style hashes (the
 * inverse of zen_umc_decode_hash_zen3_6ch()).
 */
static boolean_t
zen_umc_denorm_zen3_6ch_fill(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    const zen_umc_denorm_t *zd, uint64_t src, uint64_t *addrp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint_t start = rule->ddr_addr_start;
	const uint32_t bits_2M[3] = { 23, 21, 22 };
	const uint32_t bits_1G[3] = { 32, 30, 31 };
	uint64_t addr = *addrp;

	for (uint_t i = 0; i < ZEN_UMC_COD_NBITS; i++) {
		uint8_t hash = zd->zd_hashes[i];

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			hash ^= bitx64(src, bits_1G[i], bits_1G[i]);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			hash ^= bitx64(src, bits_2M[i], bits_2M[i]);
		}

		if (i == 0) {
			hash ^= bitx64(src, start + 3, start + 3);
		}

		addr = bitset64(addr, start + i, start + i, hash);
	}

	*addrp = addr;
	return (B_TRUE);
}

/*
 * The inverse of zen_umc_decode_normalize_nps_mod(). Like the forward decode,
 * the normalized address is divided into 3 pieces we reconstruct here. The
 * hashed bits solved by zen_umc_denorm_nps_mod_fill().
 */
static boolean_t
zen_umc_denorm_nps_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	uint_t chan_mod, nbits, nmid_bits, hi_hash;
	uint64_t low, mid, high, upper, addr;
	uint8_t hash0;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint_t start = rule->ddr_addr_start;

	if (!zen_umc_decode_nps_mod_params(dec, &chan_mod, &nbits)) {
		return (B_FALSE);
	}

	nmid_bits = 6 - nbits;
	low = bitx64(zd->zd_adj, start - 1, 0);
	mid = bitx64(zd->zd_adj, start + nmid_bits - 1, start);
	high = bitx64(zd->zd_adj, 63, start + nmid_bits);

	/*
	 * The first hash bit is either the socket interleave bit, if socket
	 * interleaving is enabled, or the least significant bit of the
	 * high bits of the normalized address.
	 */
	if (rule->ddr_sock_ileave_bits == 0) {
		hash0 = high & 1;
		high >>= 1;
	} else {
		hash0 = dec->dec_ilv_sock & 1;
	}

	/*
	 * The remaining hash bits are derived from the channel id.
	 */
	hi_hash = dec->dec_ilv_chan / chan_mod;

	/*
	 * The high bits of the normalized address are the original upper bits
	 * divided by the channel modulus (M). The remainder is encoded in the
	 * channel id:
	 *
	 * high = PA[63:14] / M
	 * chan % M = ((PA[63:14] % M) + hash[0]) % M
	 * => PA[63:14] = high * M + ((chan % M) - hash[0]) % M
	 *
	 * Note that the `+ chan_mod` term ensures the subsequent `- hash0`
	 * does not result in unsigned underflow.
	 */
	upper = high * chan_mod +
	    ((dec->dec_ilv_chan % chan_mod) + chan_mod - hash0) % chan_mod;

	zd->zd_hashes[0] = hash0;
	zd->zd_hash_used[0] = B_TRUE;
	switch (nbits) {
	case 1:
		break;
	case 2:
		zd->zd_hashes[2] = hi_hash & 1;
		zd->zd_hash_used[2] = B_TRUE;
		break;
	case 3:
		zd->zd_hashes[1] = hi_hash & 1;
		zd->zd_hashes[2] = (hi_hash >> 1) & 1;
		zd->zd_hash_used[1] = zd->zd_hash_used[2] = B_TRUE;
		break;
	}

	/*
	 * The middle bits sit directly above the starting bit, the upper
	 * address at bit 14. Anything in between is a removed hash bit that
	 * will be filled in later.
	 */
	addr = low | (mid << (start + 1)) | (upper << 14);
	zd->zd_cands[0] = addr;
	zd->zd_ncands = 1;
	return (B_TRUE);
}

/*
 * This solves for the hashed bits of a Zen 4 non-power of 2 hash (the
 * inverse of zen_umc_decode_hash_nps_mod()).
 */
static boolean_t
zen_umc_denorm_nps_mod_fill(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    const zen_umc_denorm_t *zd, uint64_t src, uint64_t *addrp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const uint32_t addr_bits[3] = { rule->ddr_addr_start, 12, 13 };
	uint64_t addr = *addrp;

	for (uint_t i = 0; i < ZEN_UMC_NPS_MOD_NBITS; i++) {
		uint8_t hash;

		if (!zd->zd_hash_used[i])
			continue;

		hash = zd->zd_hashes[i];

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			hash ^= bitx64(src, 30 + i, 30 + i);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			hash ^= bitx64(src, 21 + i, 21 + i);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			hash ^= bitx64(src, 16 + i, 16 + i);
		}

		/*
		 * Unlike normal NPS hashes, bit 14 is not conditioned on
		 * socket interleaving.
		 */
		if (i == 0) {
			hash ^= bitx64(src, 14, 14);
		}

		addr = bitset64(addr, addr_bits[i], addr_bits[i], hash);
	}

	*addrp = addr;
	return (B_TRUE);
}

/*
 * The inverse of zen_umc_decode_normalize_nps_k_mod(). Like the forward decode,
 * the normalized address is divided into 3 pieces we reconstruct here. Unlike
 * the other cases which only produce a single candidate physical address,
 * things are more complicated: the channel modulus is computed over the raw
 * physical address while the division is computed over the rule relative
 * address.  Without the remainder, or a way to compute it from just the
 * interleave bits and normalized address, we cannot determine the unique
 * physical address that matches.  To resolve that we instead return candidates
 * for every possible remainder and choose the candidate that successfully
 * forward decodes to our normalized address.
 */
static boolean_t
zen_umc_denorm_nps_k_mod(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	uint64_t low, mid, high;
	const df_dram_rule_t *rule = dec->dec_df_rule;
	const zen_umc_np2_k_rule_t *np2;
	const uint_t start = rule->ddr_addr_start;

	if ((np2 = zen_umc_decode_np2_k_rule(dec)) == NULL) {
		return (B_FALSE);
	}

	if (rule->ddr_die_ileave_bits != 0 || rule->ddr_addr_start != 8) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	if (np2->zukr_sock != (rule->ddr_sock_ileave_bits == 1)) {
		dec->dec_fail = ZEN_UMC_DECODE_F_NPS_BAD_ILEAVE;
		dec->dec_fail_data = dec->dec_df_ruleno;
		return (B_FALSE);
	}

	if (np2->zukr_sock) {
		zd->zd_hashes[ZEN_UMC_NP2_K_HASH_8] = dec->dec_ilv_sock & 1;
		zd->zd_hash_used[ZEN_UMC_NP2_K_HASH_8] = B_TRUE;
	}

	for (uint32_t i = 0; i < np2->zukr_chan_mod_shift; i++) {
		zen_umc_np2_k_hash_t h = np2->zukr_chan_fill[i];

		VERIFY3U(h, <, ARRAY_SIZE(zen_umc_np2_k_hash_bits));
		zd->zd_hashes[h] = bitx32(dec->dec_ilv_chan, i, i);
		zd->zd_hash_used[h] = B_TRUE;
	}

	low = bitx64(zd->zd_adj, start - 1, 0);
	mid = bitx64(zd->zd_adj, start + np2->zukr_norm_naddr - 1, start);
	high = bitx64(zd->zd_adj, 63, start + np2->zukr_norm_naddr);

	ASSERT3U(np2->zukr_mod, <=, ZEN_UMC_NPS_MOD_MAX);
	zd->zd_ncands = 0;
	for (uint64_t r = 0; r < np2->zukr_mod; r++) {
		uint64_t div = high * np2->zukr_mod + r;
		uint64_t addr = low | (mid << np2->zukr_norm_addr);

		if (np2->zukr_div_naddr > 0) {
			uint_t ins_end = np2->zukr_div_addr +
			    np2->zukr_div_naddr - 1;
			addr = bitset64(addr, ins_end, np2->zukr_div_addr,
			    bitx64(div, np2->zukr_div_naddr - 1, 0));
			div >>= np2->zukr_div_naddr;
		}

		addr |= div << np2->zukr_high;
		zd->zd_cands[zd->zd_ncands++] = addr;
	}

	return (B_TRUE);
}

/*
 * This solves for the hashed bits of a NPS 1K/2K non-power of 2 hash (the
 * inverse of zen_umc_decode_hash_nps_k_mod()).
 */
static boolean_t
zen_umc_denorm_nps_k_mod_fill(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    const zen_umc_denorm_t *zd, uint64_t src, uint64_t *addrp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;
	uint64_t addr = *addrp;

	for (uint_t i = 0; i < ARRAY_SIZE(zen_umc_np2_k_hash_bits); i++) {
		uint8_t hash;
		const uint32_t bit = zen_umc_np2_k_hash_bits[i];

		if (!zd->zd_hash_used[i])
			continue;

		hash = zd->zd_hashes[i];

		if ((rule->ddr_flags & DF_DRAM_F_HASH_40_42) != 0) {
			hash ^= bitx64(src, 40 + i, 40 + i);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_30_32) != 0) {
			hash ^= bitx64(src, 30 + i, 30 + i);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_21_23) != 0) {
			hash ^= bitx64(src, 21 + i, 21 + i);
		}

		if ((rule->ddr_flags & DF_DRAM_F_HASH_16_18) != 0) {
			hash ^= bitx64(src, 16 + i, 16 + i);
		}

		if (i == 0) {
			hash ^= bitx64(src, 14, 14);
		}

		addr = bitset64(addr, bit, bit, hash);
	}

	*addrp = addr;
	return (B_TRUE);
}

/*
 * This constructs the list of possible physical addresses based on the
 * interleave type of the DF rule.
 */
static boolean_t
zen_umc_denorm_skeleton(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    zen_umc_denorm_t *zd)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
	case DF_CHAN_ILEAVE_2CH:
	case DF_CHAN_ILEAVE_4CH:
	case DF_CHAN_ILEAVE_8CH:
	case DF_CHAN_ILEAVE_16CH:
	case DF_CHAN_ILEAVE_32CH:
		return (zen_umc_denorm_nohash(umc, dec, zd));
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		return (zen_umc_denorm_hash(umc, dec, zd));
	case DF_CHAN_ILEAVE_6CH:
		return (zen_umc_denorm_zen3_6ch(umc, dec, zd));
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS1_12CH:
	case DF_CHAN_ILEAVE_NPS2_5CH:
	case DF_CHAN_ILEAVE_NPS1_10CH:
		return (zen_umc_denorm_nps_mod(umc, dec, zd));
	case DF_CHAN_ILEAVE_NPS4_3CH_1K:
	case DF_CHAN_ILEAVE_NPS2_6CH_1K:
	case DF_CHAN_ILEAVE_NPS1_12CH_1K:
	case DF_CHAN_ILEAVE_NPS0_24CH_1K:
	case DF_CHAN_ILEAVE_NPS2_5CH_1K:
	case DF_CHAN_ILEAVE_NPS1_10CH_1K:
	case DF_CHAN_ILEAVE_NPS4_3CH_2K:
	case DF_CHAN_ILEAVE_NPS2_6CH_2K:
	case DF_CHAN_ILEAVE_NPS1_12CH_2K:
	case DF_CHAN_ILEAVE_NPS0_24CH_2K:
	case DF_CHAN_ILEAVE_NPS2_5CH_2K:
	case DF_CHAN_ILEAVE_NPS1_10CH_2K:
		return (zen_umc_denorm_nps_k_mod(umc, dec, zd));
	case DF_CHAN_ILEAVE_MI3H_8CH:
	case DF_CHAN_ILEAVE_MI3H_16CH:
	case DF_CHAN_ILEAVE_MI3H_32CH:
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}
}

/*
 * Fill in the hashed bits of a candidate given the address that hardware would
 * have computed the hash over.
 */
static boolean_t
zen_umc_denorm_fill(const zen_umc_t *umc, zen_umc_decoder_t *dec,
    const zen_umc_denorm_t *zd, uint64_t src, uint64_t *addrp)
{
	const df_dram_rule_t *rule = dec->dec_df_rule;

	switch (rule->ddr_chan_ileave) {
	case DF_CHAN_ILEAVE_1CH:
	case DF_CHAN_ILEAVE_2CH:
	case DF_CHAN_ILEAVE_4CH:
	case DF_CHAN_ILEAVE_8CH:
	case DF_CHAN_ILEAVE_16CH:
	case DF_CHAN_ILEAVE_32CH:
		return (B_TRUE);
	case DF_CHAN_ILEAVE_COD4_2CH:
	case DF_CHAN_ILEAVE_COD2_4CH:
	case DF_CHAN_ILEAVE_COD1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH:
	case DF_CHAN_ILEAVE_NPS2_4CH:
	case DF_CHAN_ILEAVE_NPS1_8CH:
	case DF_CHAN_ILEAVE_NPS4_2CH_1K:
	case DF_CHAN_ILEAVE_NPS2_4CH_1K:
	case DF_CHAN_ILEAVE_NPS1_8CH_1K:
	case DF_CHAN_ILEAVE_NPS1_16CH_1K:
	case DF_CHAN_ILEAVE_NPS4_2CH_2K:
	case DF_CHAN_ILEAVE_NPS2_4CH_2K:
	case DF_CHAN_ILEAVE_NPS1_8CH_2K:
	case DF_CHAN_ILEAVE_NPS1_16CH_2K:
		return (zen_umc_denorm_hash_fill(umc, dec, zd, src, addrp));
	case DF_CHAN_ILEAVE_6CH:
		return (zen_umc_denorm_zen3_6ch_fill(umc, dec, zd, src, addrp));
	case DF_CHAN_ILEAVE_NPS4_3CH:
	case DF_CHAN_ILEAVE_NPS2_6CH:
	case DF_CHAN_ILEAVE_NPS1_12CH:
	case DF_CHAN_ILEAVE_NPS2_5CH:
	case DF_CHAN_ILEAVE_NPS1_10CH:
		return (zen_umc_denorm_nps_mod_fill(umc, dec, zd, src, addrp));
	case DF_CHAN_ILEAVE_NPS4_3CH_1K:
	case DF_CHAN_ILEAVE_NPS2_6CH_1K:
	case DF_CHAN_ILEAVE_NPS1_12CH_1K:
	case DF_CHAN_ILEAVE_NPS0_24CH_1K:
	case DF_CHAN_ILEAVE_NPS2_5CH_1K:
	case DF_CHAN_ILEAVE_NPS1_10CH_1K:
	case DF_CHAN_ILEAVE_NPS4_3CH_2K:
	case DF_CHAN_ILEAVE_NPS2_6CH_2K:
	case DF_CHAN_ILEAVE_NPS1_12CH_2K:
	case DF_CHAN_ILEAVE_NPS0_24CH_2K:
	case DF_CHAN_ILEAVE_NPS2_5CH_2K:
	case DF_CHAN_ILEAVE_NPS1_10CH_2K:
		return (zen_umc_denorm_nps_k_mod_fill(umc, dec, zd, src,
		    addrp));
	default:
		dec->dec_fail = ZEN_UMC_DECODE_F_CHAN_ILEAVE_NOTSUP;
		dec->dec_fail_data = rule->ddr_chan_ileave;
		return (B_FALSE);
	}
}

/*
 * Normalized (Channel) Address to System (Physical) Address
 *
 * This implements the inverse of zen_umc_decode_pa(): given a UMC channel and
 * a channel-normalized address, re-construct the system (physical) address that
 * would've been directed there. See the big theory statement in zen_umc.c for
 * the overall approach. But in short:
 *
 *   1. Find the UMC's DRAM rule that contains the normalized address and remove
 *      the channel offset.
 *   2. Match that rule back to the CCM's DRAM rule so that we use the same
 *      interleave information as the forward path.
 *   3. Work backwards from the channel's fabric ID (undoing any remapping) and
 *      the rule's destination fabric ID, to the socket, die, and channel
 *      interleave values.
 *   4. Re-insert the address bits that normalization removed. Bits that were
 *      used directly are known from (3). Bits that were hashed are left zeroed.
 *      Bits that were folded into a modulus are collected into a small number
 *      of possible candidates.
 *   5. Add back the rule's base and the DRAM hole.
 *   6. The hash bits are solved from the hash equations, over whichever of the
 *      raw or rule-relative address as appropriate.
 *   7. Run each candidate through the forward decoder and accept the one that
 *      lands on the same channel and normalized address.
 *
 * On success, the decoder is left in the same state as if zen_umc_decode_pa()
 * had been called on the resulting system address, so all of the DIMM level
 * information is available as well.
 *
 * If we manage to construct a system address that does round trip to the
 * channel and normalized address, but the forward decode subsequently fails
 * (e.g. no chip-select matches the address), we return B_FALSE with that
 * failure, but dec_pa will still be valid.
 */
boolean_t
zen_umc_decode_norm_addr(const zen_umc_t *umc, const zen_umc_chan_t *chan,
    const uint64_t norm, zen_umc_decoder_t *dec)
{
	zen_umc_denorm_t zd;
	boolean_t raw;

	zen_umc_decoder_init(dec);
	dec->dec_umc_chan = chan;
	dec->dec_norm_addr = norm;
	bzero(&zd, sizeof (zd));

	if (!zen_umc_denorm_find_umc_rule(umc, dec, &zd)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	if (!zen_umc_denorm_find_df_rule(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	if (!zen_umc_denorm_ileave_ids(umc, dec)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	if (!zen_umc_denorm_skeleton(umc, dec, &zd)) {
		ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
		return (B_FALSE);
	}

	/*
	 * For each candidate, first apply the base and hole so that we know
	 * what the raw system address looks like. Then solve for the hashed
	 * bits using whichever of the two addresses hardware hashes over. The
	 * hashed bits are all below bit 24 and the base and hole are always
	 * aligned to at least 16 MiB, so filling them in after the fact does
	 * not disturb the base and hole adjustment.
	 */
	raw = zen_umc_ileave_uses_raw_addr(umc, dec->dec_df_rule);
	for (uint_t i = 0; i < zd.zd_ncands; i++) {
		zen_umc_decoder_t fwd;
		uint64_t pa, src;

		pa = zen_umc_unadjust_dram_addr(umc, dec, zd.zd_cands[i]);
		src = raw ? pa : zd.zd_cands[i];
		if (!zen_umc_denorm_fill(umc, dec, &zd, src, &pa)) {
			ASSERT3U(dec->dec_fail, !=, ZEN_UMC_DECODE_F_NONE);
			return (B_FALSE);
		}

		dec->dec_pa = pa;

		(void) zen_umc_decode_pa(umc, dec->dec_pa, &fwd);
		if (fwd.dec_umc_chan != chan || fwd.dec_norm_addr != norm) {
			continue;
		}

		switch (fwd.dec_fail) {
		case ZEN_UMC_DECODE_F_NONE:
			*dec = fwd;
			return (B_TRUE);
		case ZEN_UMC_DECODE_F_NO_CS_BASE_MATCH:
			/*
			 * We got back to the same place, but the channel
			 * address doesn't correspond to a chip-select. Hand
			 * back the forward decoder's state so the caller has
			 * the system address and the failure.
			 */
			*dec = fwd;
			return (B_FALSE);
		default:
			continue;
		}
	}

	dec->dec_fail = ZEN_UMC_DECODE_F_NORM_ROUNDTRIP;
	dec->dec_fail_data = dec->dec_pa;
	return (B_FALSE);
}
