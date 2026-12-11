# Core PR 636 defensive review

Reviewed syscoin/syscoin pull request 636 at head c5d311c65c8be21304c98de826121eb80013c746, base dabb0c633c55a022d466755592f9ea58c1d15cb6. Live metadata still reports this head, draft/open, updated 2026-12-09T17:05:20Z.

## Conclusion

Source review found no apparent new correctness defect in the paired SHA-NI compression or WOTS lane scheduler. This is a verifier implementation change, with no signature-format or hash-family change. Independent exact-source lane differential execution passed 10,502 comparisons: 5,251 with standard scalar dispatch and 5,251 with x86_shani(1way,2way), confirmed paired=1 for the latter. Hosted CI and Sanitizers were both queued when last checked.

## SHA and WOTS invariants checked

- Generic single-block finalization copies the cached state and serializes big endian output; the cached hasher remains unchanged.
- The paired finalizer starts each lane from the same cached state, executes independent 64-round blocks, and adds that original state back to each lane. The shuffle/unshuffle and Save helpers preserve the existing state/output convention.
- PairRounds extracts the first compression rounds from the existing D64 two-way implementation; its other double-SHA transforms remain in place. Existing D64 self-tests still run through AutoDetect.
- Dispatch resets the pair pointer to null and installs it only in the supported x86 SHA-NI branch. Other builds use scalar finalization; ARM SHA support may still accelerate that scalar compressor.
- WOTS SHA-256 chain input is cached PK.seed[16] || zeros[48], followed by address[22] || node[16]. The prebuilt final block places 0x80 at byte 38, zero padding through byte 55, and the total 102-byte message length (816 bits) at byte 56.
- The chain step changes only the low byte of its address field; possible generated steps are 0..14, and the full address was set when filling the lane.
- Chains starting at digit 15 need no hashing and copy the signature element directly.
- Each lane owns a separate 64-byte input block. Output digests are a separate array, so refilling lane 0 cannot overwrite lane 1's pending output.
- The monotonically increasing next index schedules each chain once. Completed tips are stored by original chain index and hashed into the WOTS public key in that order.
- If either paired lane runs out, remaining work is drained through scalar finalization.
- Internal production callers create exactly 32 or 35 base-16 digits, each in 0..15. The seed prefix is exactly 64 bytes in both.
- Scheduling depends on public verification inputs. This review does not establish signer-side constant-time behavior.

## Tests in the PR versus independent checks

The checked-in crypto unit test covers finalized suffix lengths 0, 1, 38, 54, 55 against streaming SHA-256, with a non-IV cached prefix and distinct lane inputs. AutoDetect also self-tests a non-IV pair. The PR description reports standalone payment and owner fixtures, wrong-context/malformed rejection, sanitizer checks, and same-host benchmarks. Those are author-reported, not independently rerun as full protocol tests in this review.

The local exact-source lane differential harness compares the new RecoverWots to the base streaming implementation, in scalar and SHA-NI modes: all digit values at chain counts 0..35, every two-chain digit pair, no-work gaps, single active chain at each production-profile position, and randomized 32/35-chain instances. Compiled with g++ C++20, -O2, -Wall and -Wextra; linked the exact candidate SHA objects. Both runs completed successfully on the AMD EPYC 9V74 host. Scalar run reported paired=0; SHA-NI run reported paired=1. The hardware run requests USE_SSE4_AND_SHANI because the pre-existing detector reads the SHA feature only inside its SSE4-enabled detection branch.

Exact output:

```text
standard: 5251 differential cases passed; paired=0
x86_shani(1way,2way): 5251 differential cases passed; paired=1
Total 10502 exact-source WOTS recovery comparisons passed
```

These optimizations preserve logical SHA-256 compression counts. The compact WOTS+Csum240 path still requires 32*15-240=240 chain compressions. Fixed padding avoids generic hasher overhead; paired SHA-NI overlaps independent chain computations.

Permanent regression coverage for zero-work chains, lane refills, asymmetric tails, and output ordering is useful alongside the full payment/Sentry-owner fixtures. Whole-node testing, supported architecture coverage, and hosted green CI are separate remaining gates.

## Current Sentry hash family

Scheduled Sentry WOTS already uses SHAKE256, and is not changed by this PR.

From src/crypto/scheduled_wots/scheduled_wots.h:
- Algorithm identifier SYS-SCHEDULED-WOTS+-SHAKE-N16-W16-H8-V1.
- n=16 bytes, w=16, 35 WOTS chains.
- Tree height 8 (256 leaves), 235 authorized schedule leaves.
- Public key 32 bytes = PK.seed[16] || PK.root[16].
- Generation seed 48 bytes = SK.seed[16] || SK.prf[16] || PK.seed[16].
- Secret key encoding 64 bytes adds PK.root[16].
- Full signature 704 bytes = R[16] || WOTS[35][16] || authentication_path[8][16].
- Compact signature 592 bytes retains R, WOTS, and first sibling; authenticated cached subtree roots supply omitted upper levels.
- Leaf index is implicit protocol state, not part of the 704-byte output.

From vendor/slh_wots_internal.h:
These are private adapters for WOTS+/TREE from the pinned SLH-DSA-SHAKE-128s primitives, explicitly not an SLH-DSA API.

From vendor/slh_shake.c:
- F = SHAKE256(PK.seed[16] || ADRS[32] || node[16], 16 bytes).
- PRF uses PK.seed || ADRS || SK.seed under a distinct WOTS_PRF address type; chain uses WOTS_HASH.
- Tree and WOTS public-key compression use corresponding addressed SHAKE256 constructions.
- Optimized chains fit one 136-byte SHAKE256 rate block, one Keccak-f[1600] permutation per step.

From scheduled_wots.cpp:
- Prepared transcript = 0 || 33 || ASCII SYS_PQ_SWOTS_SHAKE_N16_W16_H8_V1 || leaf[1] || message[32].
- R = SHAKE256(SK.prf || PK.seed || transcript, 16).
- Digest = SHAKE256(R || PK.seed || PK.root || transcript, 16).

From wots_simd.cpp:
Existing scheduled SHAKE verification uses AVX2 four-lane or AVX512 eight-lane Keccak completion, with CPU/OS feature detection.

Switching this algorithm to SHA-256 could retain field lengths, but changes chains, roots, signatures, derivation outputs and verification rules. It requires explicit algorithm/version and interoperability treatment. PR 636 timings are not a matched SHAKE versus SHA-256 comparison. SHAKE256's name does not change the 16-byte node width.

## Sources

All paths below are at https://github.com/syscoin/syscoin/blob/c5d311c65c8be21304c98de826121eb80013c746/ :
- src/crypto/shrincs_dev.cpp
- src/crypto/sha256.cpp
- src/crypto/sha256_x86_shani.cpp
- src/crypto/scheduled_wots/scheduled_wots.h
- src/crypto/scheduled_wots/scheduled_wots.cpp
- src/crypto/slhdsa/vendor/slh_wots_internal.h
- src/crypto/slhdsa/vendor/slh_shake.c
- src/crypto/scheduled_wots/wots_simd.cpp

PR and reported benchmark/test details: https://github.com/syscoin/syscoin/pull/636 .

