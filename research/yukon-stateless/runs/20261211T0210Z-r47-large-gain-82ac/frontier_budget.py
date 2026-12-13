#!/usr/bin/env python3
"""Exact size/cost screen; NOT a construction, security proof or measured profile."""
import json

SOURCE = "https://github.com/Layr-Labs/shrincs.golf/blob/20c2611a5c78229ccbf7a1cdde6f4dad55c9f9d0/RULES.md"
BASE_S = 2758
BASE_VERIFY_COMPRESSIONS = 2262
NUM, DEN, CYCLES_PER_BYTE, HASH_CYCLES = 4121, 5024, 200, 130


def target(saved_bytes):
    size = BASE_S - saved_bytes
    max_calls = NUM * size // DEN
    max_cycles = CYCLES_PER_BYTE * size
    return {
        "signature_bytes_saved": saved_bytes,
        "target_signature_bytes": size,
        "max_verify_compressions": max_calls,
        "required_verify_compressions_saved": BASE_VERIFY_COMPRESSIONS - max_calls,
        "max_verify_cycles": max_cycles,
        "ordinary_cycle_allowance_if_at_max_hashes": max_cycles - HASH_CYCLES * max_calls,
    }


if __name__ == "__main__":
    result = {
        "scope": "exact necessary resource arithmetic only; security and executable costs unproved",
        "source": SOURCE,
        "base_signature_bytes": BASE_S,
        "base_verify_compressions": BASE_VERIFY_COMPRESSIONS,
        "targets": [target(x) for x in (0, 16, 32, 48, 64, 96, 128, 256)],
        "one_middle_round_removal_hypothesis": {
            "assumed_signature_saving_bytes": 48,
            "assumed_verify_compressions_saved": 34,
            "remaining_verify_compressions": BASE_VERIFY_COMPRESSIONS - 34,
            "additional_verify_compressions_to_save": BASE_VERIFY_COMPRESSIONS - 34 - (NUM * (BASE_S - 48) // DEN),
            "qualification": "Size and 34-call deltas are a structural hypothesis; see structural screen for source derivation. This arithmetic proves neither attainable encoding nor multi-disclosure security.",
        },
    }
    print(json.dumps(result, indent=2))
