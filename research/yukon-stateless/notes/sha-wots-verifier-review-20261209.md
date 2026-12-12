# SHRINCS verifier lanes and SHA-256 versus SHAKE

Reviewed 2026-12-09. This records a scoped implementation review and independent Core correctness checks, not a full cryptographic audit, a release qualification, or a new timing benchmark.

## Decision

Retain SHA-256 for the existing SHRINCS profile and finish qualification of Core #636 and zkOS #30. Retain SHAKE256 for Sentry scheduled voting. A new signature profile can reasonably consider SHAKE/Keccak for conservative construction and integration reasons, but changing the primitive is a versioned scheme change.

The supplied timings compare implementations of SHA-256. They provide no matched measurement against Sentry's already-vectorized SHAKE implementation. Neither caching nor pairing adds security bits or reduces signature size.

## Exact reviewed revisions

| Repository / PR | Head | Base |
|---|---|---|
| [Core #636](https://github.com/syscoin/syscoin/pull/636) | c5d311c65c8be21304c98de826121eb80013c746 | dabb0c633c55a022d466755592f9ea58c1d15cb6 |
| [zkOS #30](https://github.com/syscoin/zksync-os/pull/30) | 2cc85272170d957debae73bcb5122ecf19af8ec8 | 2b7a82e741f85c31ea46587174d046cddf0b326c |

No concrete new defect was found in the inspected padding, cached-state copying, independent lane state, feed-forward, WOTS address construction, lane refill, final scalar tail, endpoint order, or CPU fallback.

Core extracts paired rounds from shared SHA256D64 code. Independent regression checks therefore cover both the new prefixed finalizer and existing double-SHA semantics.

zkOS's new host features are opt-in and compile out for RV32. A host SHA-NI result does not establish a guest-cycle or proof-time reduction.

## What was executed here

Environment: Linux x86-64, AMD EPYC 9V74, g++ 14.2.0, C++20, -O2. The SHA-NI translation unit alone was built with SHA/SSSE3/SSE4.1 instruction flags. Runtime dispatch selected standard scalar and x86_shani(1way,2way) in separate passes.

All thirteen source/dependency files in the reproduction manifest match the Git blob hashes at the recorded head/base. Initial scratch materialization added a trailing newline; this was removed and the harnesses rebuilt before recording the final results.

### Core WOTS differential

The actual new RecoverWots implementation was compared with the actual base implementation. Both are included directly under distinct namespaces.

- 5,251 comparisons in standard scalar mode.
- 5,251 comparisons with x86_shani(1way,2way), paired acceleration confirmed.
- 10,502 total successful comparisons.
- Coverage includes all digit values at chain counts 0..35, all two-chain digit pairs, no-work gaps, a single active chain in every production-profile position, and 4,096 randomized 32/35-chain cases per backend.

These are internal recovery checks, not full transaction admission fixtures.

### Core SHA primitive and SHA256D64

For each of the scalar and accelerated backends:

- 4,096 two-block cases checked against standard streaming SHA-256.
- Prefixes range from zero through eight complete blocks; distinct lane suffixes cover lengths 0..55 including SHRINCS's 38-byte suffix.
- Separate single-block finalization after paired finalization checks prefix immutability.
- Output guards check exact result-buffer bounds.
- 1,024 SHA256D64 batches cover zero through seventeen inputs.
- 8,688 individual double hashes per backend match the standard scalar reference, both out-of-place and in-place.
- Original dispatch SHA/D64 self-tests and the new non-IV pair self-test also execute.

[Harnesses, source manifest, results and reproduction instructions](../runs/20261209-verifier-lanes-hash-choice/README.md).

The Rust implementation and its tests were inspected but not run here because Cargo/rustc are unavailable. The PR's timing, full payment/owner-vector and sanitizer results remain author-reported. No new latency or throughput benchmark was performed.

## Reported timing and what it establishes

All values below are author-reported same-host medians in microseconds.

| Path | Original | Cached scalar | Two SHA-NI lanes | Original / lanes |
|---|---:|---:|---:|---:|
| Core compact | 28.13 | 23.02 | 16.87 | 1.67x |
| Core stateless | 174.06 | 145.12 | 108.66 | 1.60x |
| zkOS compact | 40.37 | 22.07 | 13.15 | 3.07x |
| zkOS stateless | 247.45 | 127.73 | 88.76 | 2.79x |

Sources: [Core PR](https://github.com/syscoin/syscoin/pull/636), [zkOS experiment documentation](https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/docs/shrincs-host-verification-experiment.md).

Core already cached the seed prefix, so its middle step removes generic hasher/padding overhead. The older zkOS host pin did not cache it. The [qualified server manifest at 706592b](https://github.com/syscoin/zksync-os-server/blob/706592b1027aaa3fd2d05746b0f66f3de130ecb7/Cargo.toml) pins host dependencies to 2b7a82e. The later e98c93a verifier caches a generic hasher, but that is a different revision. Earlier review language about cached V33 applies to that newer verifier/guest work, not the actual older host pin.

Pairing executes separate WOTS chains within one signature. Chains retain independent current nodes, addresses and steps, and their endpoints return to original order. It overlaps computation without changing the chain-step count. In Core the compact chain part still uses 32*15-240=240 compressions. Hardware acceleration does not imply that a prover charges less for the same logical SHA operations.

## Current Sentry is already SHAKE256

The current [scheduled profile header](https://github.com/syscoin/syscoin/blob/c5d311c65c8be21304c98de826121eb80013c746/src/crypto/scheduled_wots/scheduled_wots.h) identifies:

- SYS-SCHEDULED-WOTS+-SHAKE-N16-W16-H8-V1.
- 16-byte nodes, base 16, 35 WOTS chains.
- Height-eight tree, 256 leaves, 235 authorized scheduled leaves.
- Public key 32 bytes, WOTS component 560 bytes, full signature 704 bytes.
- Compact signature 592 bytes using authenticated cached subtree roots.

The [private vendor adapter](https://github.com/syscoin/syscoin/blob/c5d311c65c8be21304c98de826121eb80013c746/src/crypto/slhdsa/vendor/slh_wots_internal.h) uses pinned SHAKE-128s WOTS/TREE primitives and explicitly is not the complete SLH-DSA API.

[Current SIMD dispatch](https://github.com/syscoin/syscoin/blob/c5d311c65c8be21304c98de826121eb80013c746/src/crypto/scheduled_wots/wots_simd.cpp) already supports four AVX2 or eight AVX512 Keccak lanes. Core #636 accelerates SHRINCS payments and Sentry-owner authorization, not this scheduled voting algorithm.

A primitive substitution changes derived chain values, roots, signature bytes and verification rules even if field lengths stay constant. Reusing a common SHA library does not itself improve the cryptographic bound.

## Security comparison

[FIPS 205, section 11](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) specifies both SHA2 and SHAKE SLH-DSA variants with matching parameter families and categories. This supports both families for properly constructed hash-based signatures. It does not certify custom SHRINCS or scheduled-WOTS protocols merely because they reuse a primitive.

Both reviewed paths use 16-byte chain values. SHAKE256's name does not turn those into 256-bit values. [FIPS 202, Appendix A](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf) makes SHAKE strength dependent on output length. The generic fixed-target preimage scales for an ideal 128-bit exposed output are about 2^128 classical queries and 2^64 quantum queries; these are hash-task scales, not a complete scheme security rating. [RFC 8391, section 9](https://www.rfc-editor.org/rfc/rfc8391.html) explains the required signature-specific properties and quantum square-root effect.

Correct key-use rules, state recovery, chain/domain addresses, message/context binding, output width, lifetime and the full security reduction remain necessary. Rotation and hidden commitments address different parts of the protocol; a hash-family swap does not upgrade the width or resolve one-time-key reuse.

For a new long-lived profile, the Keccak family deserves consideration. The [Ethereum Foundation recommendation of November 24, 2026](https://blog.ethereum.org/2026/11/24/pqai-1) favors Keccak-256 for its hash-based cryptography and SHAKE256 for PRG/KDF, citing construction/security margin and integration while acknowledging SHA2's native speed. Its LeanVM results do not establish zkSYS/Airbender costs.

[SHA extensions](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sha-extensions.html) directly accelerate SHA-256; SHAKE needs its own implementation. [Keccak function definitions](https://keccak.team/keccak_specs_summary.html) distinguish SHAKE, SHA3 and Keccak domains. Ethereum's Keccak256 opcode is not a drop-in SHAKE256 verifier even where the underlying permutation is reusable.

## Remaining qualification and decision

At the live checks, both PRs were draft/open and their relevant hosted workflows remained queued. Full zkSYS host admission replay remains pending; the documented command is in the detailed zkOS review. Hardware-specific CI must show that the hardware path executed, because its tests can skip unsupported CPUs.

Retain the current algorithms while completing full fixture, architecture and CI qualification. If comparing a future SHAKE/Keccak profile, hold output width, WOTS/tree parameters, lifetime, message binding and security target fixed, then measure optimized native verification, portable/WASM signing and successor generation, and matched guest/prover costs separately. A SHA compression and a Keccak permutation are not interchangeable work units.

This checkpoint adds review evidence only. It does not alter the original Yukon contract, certify a new sub-2500 signature, change release pins, or change the current wallet reservation policy.

