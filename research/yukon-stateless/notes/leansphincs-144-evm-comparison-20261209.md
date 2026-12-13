# leanSPHINCS 144-bit proposal versus bounded-stateless candidates

Reviewed 2026-12-09. This is a source and arithmetic comparison, not a cryptographic audit, implementation benchmark or deployment approval.

## Outcome

The user's 144-bit reference is a real new proposal: [leanVM PR #1076](https://github.com/leanEthereum/leanVM/pull/1076), inspected at `2ab72b99e961f42509d3990ac0a1ffc14f746e1d`. It uses 18-byte hash values and describes approximately 143-bit classical security. The signature is 9,930 bytes, versus 7,740 for the older version currently priced by EIP-8141. The new verifier needs 596 Keccak permutations, versus 515 before.

Our [32/64/256-use search](../runs/20261209-low-q-3264256-c7a9/REPORT.md) produces much smaller raw signatures, but checks a 128-bit classical coverage component and has no complete scheme/security implementation. The comparison does not establish equal security or cheaper EVM execution.

## Exact parameters and security scope

| Property | New leanSPHINCS draft | Our low-use research |
|---|---|---|
| Hash/node width | 18 bytes | 16 bytes |
| Hash primitive | Keccak-256; SHAKE256 secret derivation | SHA-256 |
| Advertised lifetime | 2^30 distinct messages per key | 32 / 64 / 256 exposures |
| Public key | 36 bytes | 32 bytes |
| Message width | 36 bytes | 32-byte message in the cost model |
| Signature | 9,930 bytes | Smaller: 2,229 / 2,261 / 2,425; faster: 2,485 / 2,485 / 2,489, including proposed profile byte |
| Verification work | 596 Keccak permutations | Fast q32/q64: 854 SHA-256 compressions; fast q256: 2,727 |
| Mean signing work | About 473,000 permutations | Fast q32/q64/q256: 256,644 / 359,117 / 801,339 compressions |
| Successor keygen | 242,688 permutations | Fast q32/q64/q256: 90,559 / 181,119 / 262,527 compressions |
| State for one-time leaf allocation | None | None in the intended construction |
| Quantum qualification | Approximately 72-bit QROM security is a target only; no quantum bound proved in the document | No full quantum security certificate |

SHA-256 compressions and Keccak permutations are different work units. The table does not establish a clock-time or circuit-cost ordering.

The new parameters are h=(8,8,10), FORS k=28,a=10, WOTS base4, 72 chains and fixed sum142. The size ledger is:
`18 + 28*11*18 + 3*(4+72*18) + 26*18 = 9930`.

The verification ledger is:
`2 + 28*11 + 5 + 3 + 3*(74+10) + 26 = 596`.

The [scheme document](https://github.com/leanEthereum/leanVM/blob/2ab72b99e961f42509d3990ac0a1ffc14f746e1d/doc/lean_sphincs/main.tex) describes a single-key classical random-permutation strong-unforgeability bound of `(Q+2^19)/2^143` for at most 1,182,000,000 signing requests, above the advertised 2^30 allowance. Q is the adversary's own forward/inverse permutation queries; honest signer/keygen/final-verification calls are not charged to Q. This differs from our exact coverage-term checks.

The 144-bit hash width is not 144-bit quantum security. The document explicitly identifies about 72-bit QROM security as an unproved target. Hidden256 commitment protection is a separate game in our deployment design and cannot upgrade an exposed signature by addition.

The branch contains updated theorem statements and supporting formal source. Its PR body nevertheless says the full formal port and relevant machine-code proof jobs are unfinished, and the branch has not yet been human reviewed. We did not run its proof build. The scheme document itself notes differences between the formal model's byte layout/secret derivation and the newly specified construction. Do not represent the new implementation as fully proved end to end.

The PR also changes stateful leanXMSS to 1,894 bytes. That figure is not the stateless leanSPHINCS size and does not meet the same restoration requirement.

## Three different EVM costs

### Native protocol verification

The current [EIP-8141 draft](https://eips.ethereum.org/EIPS/eip-8141) prices the older 7,740-byte/515-permutation scheme at 13,200 gas. This is a claim-only native protocol verifier, not ordinary Solidity execution or a universally callable precompile.

Its pricing rationale uses 25.5 gas per Keccak permutation. Extending that rate to the new 596 permutations gives **15,198 gas before rounding**. This is our extrapolation, not an established price for PR #1076.

The new 36-byte public key and message do not directly fit the current draft's 32-byte claim fields. The integration specification needs updating; the draft cannot be assumed to accept the new parameters already.

Our model has no measured EVM verifier. It precomputes and reuses the SHA-256 state after the PK.seed block. The standard EVM SHA-256 precompile accepts complete inputs rather than a reusable compression state. Direct Solidity verification would pay repeated full-hash calls, call overhead, memory/decoding and loops. A native whole-signature verifier could implement the cached state. An EVM-oriented Keccak variant would be a new concrete instantiation needing its own hash framing and security checks.

### Signature data

Current proposed EIP-8141 pricing gives proof bytes a uniform 16-gas intrinsic contribution and EIP-7976 supplies a 64-gas-per-byte floor contribution. These are two branches of fee accounting, not additive per-byte fees.

| Signature | Bytes | 16-gas contribution | 64-gas floor contribution |
|---|---:|---:|---:|
| Our q32 smaller | 2,229 | 35,664 | 142,656 |
| Our q64 smaller | 2,261 | 36,176 | 144,704 |
| Our q256 smaller | 2,425 | 38,800 | 155,200 |
| Our q32/q64 faster | 2,485 | 39,760 | 159,040 |
| Our q256 faster | 2,489 | 39,824 | 159,296 |
| Older leanSPHINCS | 7,740 | 123,840 | 495,360 |
| New leanSPHINCS | 9,930 | 158,880 | 635,520 |

These are signature-byte components only, excluding keys/messages, transaction/frame overhead, account checks, state changes and application execution. The floor is combined through a maximum with ordinary accounting; do not blindly add it to verifier gas. EIP-7976 is displayed as Last Call and 8141 as Draft, so these are proposed-rule comparisons, not assertions about every active EVM chain.

Our fast signatures are about 75% smaller in raw bytes. That advantage helps unaggregated data transport, but neither the security target nor lifetime is matched.

### Aggregated authorization

The current [EIP-8288 draft](https://eips.ethereum.org/EIPS/eip-8288) carries 96-byte dependency records (scheme/message/key,32 bytes each) and proves signature validity in a recursive STARK.

Its displayed fee model includes 3,000 execution gas per leanSPHINCS dependency and an additional 30,000 per dependency for the aggregate-proof contribution, plus data/frame/account/application costs. “3,000 gas” is neither full transaction cost nor direct signature verification. Its field layout also predates the 36-byte update.

The wallet must still generate the signature and deliver it for proving. If either signature is absorbed into an existing zkSYS batch proof, raw signature length alone does not determine settlement gas. Compare prover work, input/DA bandwidth, public commitment binding and proof soundness as well.

The PR's reported aggregate 200-signature improvement (476 to 323 ms on one CPU) is a proving benchmark with stated bus-grind subtraction and broader VM changes. It is not EVM gas or signer latency.

## Direction for our deployment research

leanSPHINCS is a much more developed implementation/reference for Keccak-native and aggregated verification, with a vastly larger lifetime. Our low-use route is a bandwidth optimization for one accepted spend followed by key rotation.

Keep both q64-fast and q256-fast/size as candidates. For a fair EVM decision, add a matched 143-bit classical end-security target and 18-byte hash-width comparison, specify a Keccak-native variant or native SHA verifier, and measure complete authorization/proving cost. Simply stretching our 16-byte fields to 18 bytes would leave the earlier finite-query coverage terms below the new target; parameters and security accounting must be retuned.

No new 144-bit low-use parameter search, signer, gas benchmark or security certificate was produced in this comparison. The original Yukon 2^40 research and hourly schedule are unchanged.

## Sources and reproducibility

- leanVM PR #1076: pinned head `2ab72b99e961f42509d3990ac0a1ffc14f746e1d`; [Rust parameter assertions](https://github.com/leanEthereum/leanVM/blob/2ab72b99e961f42509d3990ac0a1ffc14f746e1d/crates/lean_sphincs/src/lib.rs).
- Scheme document Git blob `f49fe114a12f39bdc95d379e29b93c21469cafe1`; Rust library Git blob `6d1697ae547f5b7ca3f4e2f8d5548c53ddcf32e1`.
- ethereum/EIPs master content read 2026-12-09: EIP8141 blob `2ca0611532ad5ceac0af9fd12209ca52eca81962`; EIP8288 blob `4478997e2df763c121921fc63f160c948a1b91e1`; EIP7976 blob `15abf8001a4296864141700add3bf66c9f1b8721`.
- [EVM SHA-256 precompile specification](https://ethereum.github.io/execution-specs/src/ethereum/forks/prague/vm/precompiled_contracts/sha256.py.html); [our pinned SHA-256 cost model](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/docs/model.md).
- Comparison arithmetic in this note was independently recomputed from the published ledgers; no cryptographic implementation executed.
