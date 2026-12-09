# Current research status

Updated: 2026-12-09T05:50:15Z  
Run: `setup-20261209T055015Z`  
Phase: baseline preservation and recovery setup.

## Best known starting point

| Item | Current evidence |
|---|---|
| Strict goal | At most 2,499 complete signature bytes |
| Leading local idea | 2,761-byte format/search model |
| Original implementation | No complete cryptographic signer, verifier, or compatible codec in the recovered packet |
| Lean work | Arithmetic/counting/encoding lemmas; prior output imported, not rerun here |
| Round trips | 6,012 abstract integer-format cases reported in the packet; not end-to-end signature tests |
| Cycle headroom | 8,347,224 modeled cycles below the universal 2^36-cycle limit, approximately 0.012%; per-operation allowances remain unproved |
| Signing compression bound | Required exponential-moment bound is not established for the new matched-tree search |
| Pair availability | Poisson-based planning approximation; actual matched-tree distribution remains unresolved |
| Official qualification | Not established |
| New cryptographic advance in setup | None |

The original headline's “signing headroom” must not be read as a proved signing compression budget. The recovered README explicitly identifies the 0.012% figure as a planning margin against the universal cycle limit.

## Starting comparisons

The preflight cites [PR #698](https://github.com/Layr-Labs/shrincs.golf/pull/698), pinned at `ff48d4aa0c615a2b764e5d5953c978b2abf8312e`, as a 2,762-byte proposed entry, and [PR #674](https://github.com/Layr-Labs/shrincs.golf/pull/674) as a 2,802-byte promoted entry. These are historical observations in the recovered packet. Recheck current status and the official contract before comparing results.

Strictly reaching 2,499 requires saving 262 bytes from the 2,761-byte model, or 263 from the 2,762-byte comparison. Under the rule constants recorded at setup, 2,499 bytes allow at most 2,049 verification compressions and 499,800 verification cycles; reconfirm the live contract.

## Next concrete steps

1. Resolve and record the current upstream contract commit and exact PR #698 revision; read the relevant contract and source instructions.
2. Reproduce the recovered arithmetic and Python outputs using the documented toolchain when available. Record each command and actual outcome in a new run directory. A missing Lean installation is a recorded environment gap, not a failed proof.
3. Build a joint byte/compression/cycle frontier from the recovered work. Select a structurally different few-time-signature/outer-tree candidate that could recover roughly 17 hash values of wire budget.
4. For the 2,761 model, retain the precise unresolved equations: actual pair-availability/completeness distribution, refusal/selection behavior, signing exponential moment, full-path machine cycles, and strong-unforgeability of the joint pair/counter transcript.
5. Save the selected candidate and exact next experiment before starting a costly search or proof.

See [checkpoint.json](checkpoint.json) for machine-readable continuation state and [RUNBOOK.md](RUNBOOK.md) for publication rules.
