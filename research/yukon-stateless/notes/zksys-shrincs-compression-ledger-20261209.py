#!/usr/bin/env python3
"""Reproduce SHA-256 compression arithmetic for the pinned zkSYS SHRINCS signer.

Standard library only. Does not generate keys, sign, run Rust/WASM, benchmark,
or establish security bounds. Run with --output shrincs_compression_ledger.json.
"""
import argparse
import json
import math
from fractions import Fraction
from pathlib import Path

WALLET = "7729da0e20db1a70fe9a11f2881d6376b4d1e990"
RUST = "0ba917d9f0a9989d033d9fc2a31b97de9e1de35f"
SPEC = "bb0ed46019c936b6e8cecf79eb11321330a3daac"


def blocks(length):
    return (length + 9 + 63) // 64


def val(x):
    x = Fraction(x)
    return {"rational": str(x), "decimal": float(x),
            "rounded_nearest_ties_up": (2*x.numerator+x.denominator)//(2*x.denominator)}


def digit_sum(x):
    total = 0
    while x:
        total += x % 16
        x //= 16
    return total


def distribution():
    """Exact coefficients of (1+x+...+x^15)^32, no message enumeration."""
    counts = [1]
    for _ in range(32):
        following = [0] * (len(counts) + 15)
        for s, count in enumerate(counts):
            for digit in range(16):
                following[s+digit] += count
        counts = following
    assert sum(counts) == 2**128
    return counts


def call(components, reusable=0):
    lengths = [sum(component.values()) for component in components]
    full = sum(blocks(length) for length in lengths)
    return {"successive_SHA_inputs_bytes": components,
            "input_lengths_before_SHA_padding": lengths,
            "blocks_per_input": [blocks(length) for length in lengths],
            "full_prefix": full, "optimized": full-reusable,
            "reusable_prefix_blocks_omitted": reusable}


def ledger():
    # The external prefix is 00 || context_length; both components bind
    # the other component root before the 32-byte zkSYS digest.
    bound = 2 + 0 + 16 + 32
    prefix = {"PK.seed": 16, "zero_seed_padding": 48, "ADRS": 22}
    calls = {
        "PRF": call([{**prefix, "SK.seed": 16}], 1),
        "F": call([{**prefix, "chain_value": 16}], 1),
        "H": call([{**prefix, "left": 16, "right": 16}], 1),
        "T_sf": call([{**prefix, "32_WOTS_C_tips": 32*16}], 1),
        "T_sl": call([{**prefix, "35_WOTS_TW_tips": 35*16}], 1),
        "T_k": call([{**prefix, "10_FORS_roots": 10*16}], 1),
        "H_grind": call([{"PK.seed": 16, "zero_seed_padding": 48,
                          "ADRS_prefix": 10, "digest": 32,
                          "patched_zero_padding": 8, "counter": 2}], 1),
        "PRF_msg_sl": call([{"HMAC_ipad": 64, "opt_rand_PK.seed": 16,
                             "bound_message": bound},
                            {"HMAC_opad": 64, "inner_digest": 32}], 2),
        "PRF_msg_sf": call([{"HMAC_ipad": 64, "PK.seed": 16,
                             "ADRS_prefix": 9, "bound_message": bound},
                            {"HMAC_opad": 64, "inner_digest": 32}], 2),
        "H_msg_sl": call([{"R": 16, "PK.seed": 16, "SL_root": 16,
                           "bound_message": bound},
                          {"R": 16, "PK.seed": 16, "inner_digest": 32,
                           "MGF_counter": 4}]),
        "H_msg_sf": call([{"R": 16, "PK.seed": 16, "SF_root": 16,
                           "ADRS_prefix": 9, "bound_message": bound},
                          {"R": 16, "PK.seed": 16, "inner_digest": 32,
                           "ADRS_prefix": 9}]),
    }
    counts = distribution()
    # 32 message nibbles and three checksum nibbles, 35*15=525 total steps.
    steps = [525-s-digit_sum(480-s) for s in range(481)]
    mean = Fraction(sum(n*v for n, v in zip(counts, steps)), 2**128)
    grind = Fraction(2**128, counts[240])
    modes = {}
    for mode in ("optimized", "full_prefix"):
        c = {name: item[mode] for name, item in calls.items()}
        sl_leaf = 35*c["PRF"] + 525*c["F"] + c["T_sl"]
        sl_tree = 512*sl_leaf + 511*c["H"]
        sf_leaf = 32*c["PRF"] + 480*c["F"] + c["T_sf"]
        sf_tree = 9*sf_leaf + 8*c["H"]
        kg = sl_tree + sf_tree
        # FORS sign + recovering its public key reconstructs all ten trees.
        # Likewise the four lower XMSS layers reconstruct their whole trees.
        sign_parts = {
            "PRF_msg_sl": c["PRF_msg_sl"], "H_msg_sl": c["H_msg_sl"],
            "FORS_PRF": 10*8192*c["PRF"],
            "FORS_F": 10*8192*c["F"],
            "FORS_H": 10*8191*c["H"], "T_k": c["T_k"],
            "five_full_XMSS_trees_before_saving": 5*sl_tree,
        }
        # Top layer omits reconstructing its already-known public root.
        saved = mean*c["F"] + c["T_sl"] + 9*c["H"]
        sign = sum(sign_parts.values()) - saved
        sign_parts["subtract_top_WOTS_verify_and_auth_path"] = val(saved)
        vf = {"H_msg_sl": c["H_msg_sl"], "ten_FORS_F": 10*c["F"],
              "130_FORS_auth_H": 130*c["H"], "T_k": c["T_k"],
              "five_T_sl": 5*c["T_sl"], "45_hypertree_auth_H": 45*c["H"]}
        verify = sum(vf.values()) + 5*mean*c["F"]
        sf = []
        for depth in (1, 2, 3):
            sp = {"PRF_msg_sf": c["PRF_msg_sf"], "H_msg_sf": c["H_msg_sf"],
                  "32_WOTS_secrets": 32*c["PRF"], "240_chain_steps": 240*c["F"],
                  "eight_other_WOTS_leaves": 8*sf_leaf,
                  "auth_subtree_internal_nodes": (8-depth)*c["H"]}
            ss = sum(sp.values()) + grind*c["H_grind"]
            sp["expected_grinding"] = val(grind*c["H_grind"])
            vp = {"H_msg_sf": c["H_msg_sf"], "H_grind": c["H_grind"],
                  "240_chain_steps": 240*c["F"], "T_sf": c["T_sf"],
                  "auth_nodes": depth*c["H"]}
            vv = sum(vp.values())
            sf.append({"per_key_reservation": depth, "leaf_depth": depth,
                       "signature_bytes": 1+16+1+2+32*16+16*depth,
                       "sign_expected": val(ss), "sign_parts": sp,
                       "verify": vv, "verify_parts": vp,
                       "sign_plus_one_successor_keygen": val(ss+kg),
                       "sign_plus_wallet_self_verify": val(ss+vv)})
        modes[mode] = {
            "hash_costs": c,
            "keygen": {"SL_WOTS_leaf": sl_leaf, "SL_root": sl_tree,
                       "SF_WOTS_leaf": sf_leaf, "SF_nine_leaf_tree": sf_tree,
                       "combined_hybrid_key": kg},
            "stateful_per_key_first_three_forms": sf,
            "stateless": {"signature_bytes": 1+16*(1+10*14+45+5*35),
                          "sign_expected": val(sign), "sign_parts": sign_parts,
                          "verify_mean": val(verify),
                          "verify_min": sum(vf.values())+5*min(steps)*c["F"],
                          "verify_max": sum(vf.values())+5*max(steps)*c["F"],
                          "verify_fixed_parts": vf,
                          "verify_variable_formula": "5 * WOTS_TW_verify_steps * F_cost",
                          "sign_plus_one_successor_keygen": val(sign+kg),
                          "sign_plus_wallet_self_verify": val(sign+verify)},
        }
    return {
        "description": "Pinned-source arithmetic; no executed signing or runtime benchmark.",
        "unit": "one SHA-256 compression of a 64-byte block",
        "SHA_padding_rule": "C(L) = ceil((L+9)/64) for L entire input bytes",
        "sources": {
            "wallet_worker": f"https://github.com/syscoin/pali-wallet/blob/{WALLET}/source/wallet/privateFreshWorker.ts",
            "wallet_wrapper": f"https://github.com/syscoin/pali-wallet/blob/{WALLET}/scripts/shrincs-dev/signer.rs",
            "wallet_grind_patch": f"https://github.com/syscoin/pali-wallet/blob/{WALLET}/scripts/shrincs-dev/grind-padding.patch",
            **{f"rust_{n}": f"https://github.com/AppliedPQC/shrincs-rs/blob/{RUST}/src/{n}.rs"
               for n in ("hash", "lib", "wots", "fxmss", "stateless")},
            "spec": f"https://github.com/SHRINCS/shrincs-bip/blob/{SPEC}/SHRINCS.md",
            "stateful_model": f"https://github.com/SHRINCS/shrincs-bip/blob/{SPEC}/impl/meta/stateful_params.py",
        },
        "assumptions_and_limits": [
            "Current development wallet, not an assertion of production deployment.",
            "32-byte already-prehashed zkSYS digest, empty context; other component root is cross-bound.",
            "No optional randomness supplied: opt_rand is the 16-byte PK.seed.",
            "Stateful UXMSS depth 8 has nine leaves. 548/564/580 are per-key leaf-depth forms.",
            "privateFreshWorker has a global used>=3 fast-path gate and rotation n>2 portable gate. Three fast reservations are not replenished forever by rotating keys.",
            "A successor normally starts at the 548-byte per-key form while the worker fast-path budget remains.",
            "SL h=45,d=5,h_prime=9,k=10,a=13,n=16,w=16; 35 WOTS-TW chains.",
            "Pinned fxmss_sign has no auth-node cache. Pinned hash.rs has no seed/HMAC midstate cache.",
            "Optimized counts omit reusable prefix preparation. Full-prefix counts rehash those prefixes on every call.",
            "Expectations model 16-byte WOTS messages/hash outputs as uniform. Linearity of expectation does not require independent layers.",
            "Stateful grind uses the uncapped geometric mean. The 16-bit counter cap makes a negligible correction at shown precision and can return failure.",
            "SL verify maximum is a chain-work upper bound for five layers, not a measured transaction.",
            "Core counts exclude owner HKDF, commitments, frame processing, WASM startup, allocation and caller verification.",
            "privateFreshWorker calls verify_digest after sign_digest; sign+local-verify is tabulated separately.",
            "Successor keygen includes both SHRINCS roots. Cold reconstruction of the current key is not included.",
            "No conversion from SHA compression counts to Keccak permutations, gas or milliseconds is claimed.",
        ],
        "bound_message_bytes": {"external_prefix": 2, "context": 0,
                                "other_root": 16, "zkSYS_digest": 32, "total": bound},
        "hash_calls": calls,
        "WOTS_arithmetic": {
            "digit_sum_counts_formula": "[x^s](1+x+...+x^15)^32",
            "TW_verify_steps_formula": "525 - s - digit_sum_base16(480-s)",
            "TW_mean_verify_steps": val(mean), "TW_min_verify_steps": min(steps),
            "TW_max_verify_steps": max(steps), "C_target_sum": 240,
            "C_accepted_messages": counts[240], "C_expected_grind_attempts": val(grind),
            "C_log2_counter_exhaustion_probability_model":
                65536*math.log1p(-1/float(grind))/math.log(2),
        },
        "modes": modes,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = json.dumps(ledger(), indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(result, end="")
