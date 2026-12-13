# Pali #1647 and SHA delegation review

Reviewed 2026-12-09 (America/Vancouver), at Pali head ccccfd3cf0464482e83d03ec82afad35b22efa67, stacked on #1646 base bfae4548d8c9cb21248f4cb12d46e452969dae71.

## Result

No new correctness defect was found in the scoped SHA public-prefix reuse and frame-opening cache changes. An independent run of the PR's 15-round WASM comparison reproduced byte-identical public keys/signatures and approximately 1.9–2.0x keygen/signing speedups. The new hosted cryptographic-vector and native-bundle step passed. Overall CI is not green: a known inherited TypeScript error blocks main/extension builds, and mobile/native qualification remains incomplete.

V31/V32 did receive a portable SHA optimization. The merged result explicitly removed SHA delegation, despite the branch name. Current default V33 includes public-seed prefix reuse, but the default verifier still uses a generic digest clone/update/finalize path instead of the V32 fixed-block/direct-compression implementation. There is no SHA-256 delegation circuit wired into the examined V33 SDK, simulator or GKR worker.

## Independent WASM reproduction

The old and new private signer binaries were extracted from their committed native HTML bundles. The SHA-256 hashes were checked before execution:

* Old: f64e216d9bf76a961507b1524d617e6eea2c65d59765aff8e69aa7f3ce0a119e (54,832 bytes).
* New: d36a88f85b59db09f7607192a9de6ed2c805262c835ee8421e317146cda958aa (54,761 bytes).

The exact [compare-wasm.mjs](https://github.com/syscoin/pali-wallet/blob/ccccfd3cf0464482e83d03ec82afad35b22efa67/scripts/shrincs-dev/compare-wasm.mjs) from the PR was run under Node v24.22.3, Linux x64, for 15 paired rounds, alternating execution order. This is a new execution of the same harness, not an independently designed conformance suite or a source rebuild.

The warmup checks both application contexts and both depth fixtures, all three compact slots and fallback, changed digest/public-seed rejection, and exact output equality. The timed rounds use the same synthetic inputs for both binaries.

| Operation | Old median | New median | Speedup |
| --- | ---: | ---: | ---: |
| Full hybrid keygen | 147.565 ms | 75.128 ms | 1.96x |
| Slot-0 signing | 2.232 ms | 1.149 ms | 1.94x |
| Slot-0 verification | 0.132 ms | 0.074 ms | 1.78x |
| Stateless signing | 837.080 ms | 435.519 ms | 1.92x |
| Stateless verification | 0.732 ms | 0.434 ms | 1.69x |

[Raw benchmark output](../runs/20261209-pali1647-review/benchmark.json) and [provenance](../runs/20261209-pali1647-review/provenance.json) are saved. No phone, browser GUI, source rebuild or prover benchmark was executed in this review. The exact pinned WASM was executed on public disposable fixtures only.

## Why the optimization is compatible

The [SHA patch](https://github.com/syscoin/pali-wallet/blob/ccccfd3cf0464482e83d03ec82afad35b22efa67/scripts/shrincs-dev/sha256-prefix-cache.patch) caches only the state after the 16-byte public seed and 48 zero bytes. The cloned complete digest retains the already-consumed byte length, preserving final padding. The full seed is compared before reuse. Every exposed keygen/sign/verify call opens its own cache scope, with restoration for nested scopes. Nonstandard seed lengths retain the generic behavior.

The patch preserves addresses, message/context framing, cross-root binding, key derivation and the existing eight-byte grinding pad. HMAC is unchanged, and no secret-derived HMAC state is cached. The WASM wrapper calls the free functions wrapped by the cache.

The [worker cache](https://github.com/syscoin/pali-wallet/blob/ccccfd3cf0464482e83d03ec82afad35b22efa67/source/wallet/privateFreshWorker.ts) stores at most three opening records in the one-root unlocked worker: birth plus two recently used rotations. It does not retain signer instances or slot grants. reserveFrame creates a fresh signer and explicitly compares its public key to the reviewed opening. Temporary opening-only WASM memory is cleared.

## Updated source-derived compression counts

These add one public-prefix setup compression per top-level operation to the previous amortized model. Signing also retains two HMAC-prefix blocks omitted by that model.

| Operation | Before #1647 | After #1647 |
| --- | ---: | ---: |
| Full hybrid keygen | 589,416 | 297,049 |
| First compact sign, mean | approximately 8,970 | approximately 4,523 |
| First compact verify | 498 | 256 |
| Stateless sign, mean | approximately 3,391,420 | approximately 1,707,232 |
| Stateless verify, mean | approximately 3,104 | approximately 1,579 |
| Stateless verify, maximum | 5,533 | 2,793 |

Units are SHA-256 compressions. These are source-derived counts, not an instrumented hash trace. The actual timing reproduction above independently supports the expected scale of improvement.

## Current slot policy corrects the earlier PR1637 snapshot

The earlier zkSYS comparison inspected #1637 and described its global three-reservation limit. The current frame branch is based on [#1646](https://github.com/syscoin/pali-wallet/pull/1646), which implements a durable per-key slot journal. #1647 preserves that policy.

A canonical owner read or reconciled receipt matching the locally derived next key advances the journal to the next key's three-slot budget. A pending transaction or merely deriving a successor does not replenish it. Used reservations are not refunded; rollback-retired owners remain stateless; explicit import/restore or missing trusted local journal state remains stateless. Journal tampering or rollback is outside the parent's stated guarantee. The older used>=3 and n>2 gates remaining in privateFreshWorker are for the legacy nonframe path.

Thus normal confirmed rotations on this branch can return to a fresh compact key. They should not be described as globally limited to three frame signatures for the wallet's lifetime.

## Wallet work is larger than the isolated signing number

The durable-slot architecture deliberately reconstructs the CURRENT key in a fresh signer during reserveFrame. Cached opening metadata does not eliminate this keygen. With current/birth opening metadata cached but a new successor still to derive, primitive work is approximately:

2 * keygen + sign + self-verification.

Using the PR's reported medians gives approximately 180 ms, and using this review's medians gives approximately 151.5 ms. If the successor was prepared beforehand, approval-side primitive work is roughly one keygen plus signing: approximately 90.7 ms using the PR's figures or 76.4 ms using this review's figures. These sums are illustrations, not measured end-to-end latency or medians of the complete transaction flow. Cold startup can require more work.

The opening cache removes redundant derivations during review and retries. It does not retain an executable signer as an optimization.

## Hosted CI status

The [new crypto/native bundle step](https://github.com/syscoin/pali-wallet/actions/runs/48344705574/job/148449461351) passed. The retrieved log directly reports matching reference stateful/stateless signatures, payment wire vectors, ordinary contract-call bytes, owner birth/successor vectors, P2MR witnesses in both contexts, and the native cache/one-use signing checks.

That same job then fails type checking:

source/wallet/privateFrameSigning.ts:358:23, TS2737, BigInt literals not available below ES2020.

The expression is ownerCommitment(31337n, ...). Its file blob is e102cb4dddb6a666b17665cac56ed6b27760a427 in both the reviewed head and its base. Replacing this literal with BigInt(31337) is the narrow compatibility fix; raising the entire TypeScript target is unnecessary for this value.

The broader test-all step was skipped after that failure. Known additional inherited mobile issues include NativePortfolio/NativeSentryKeys lint and two sentry-native-lifecycle source-pattern checks. Other mobile browser/native jobs also remain red; this report does not claim every failed job has been fully diagnosed. Physical-device qualification and the whole stacked branch's integration clearance remain open. The 22 local frame tests and cold artifact rebuild are PR-reported evidence, not rerun here.

## V31/V32 history

[Server PR #305](https://github.com/syscoin/zksync-os-server/pull/305), merged August 19, 2026, is the historical optimization. Its branch was named codex/add-sha256-delegation, but its final implementation kept SHA in guest software and explicitly excluded a SHA CSR/circuit/Airbender fork.

[Commit a1d7921](https://github.com/syscoin/zksync-os-server/commit/a1d7921907e600f72a4cdc15f5fef7530caca414) is titled “refactor(v7): replace SHA delegation with portable SLH verifier.”

Recorded fixed-vector performance:

| Old V31 fixture | Original U256 implementation | Final portable implementation |
| --- | ---: | ---: |
| Direct SLH verification | 2,810,587 cycles | 1,369,699 cycles |
| Forwarded SLH verification | 2,804,184 cycles | 1,363,307 cycles |

This is roughly 2.05x, with zero SHA delegation requests. The 45,000-gas charge was unchanged. These are existing historical measurements, not rerun here.

The [supplied V32 source](https://github.com/syscoin/zksync-os/blob/349fd449a73372dd305c0aa3e2cfddab5b8e53c5/basic_system/src/system_functions/slh_dsa_sha2_128_24_verify.rs) contains seed-midstate reuse, raw eight-word state, direct padded blocks for common one/two-node inputs, ordinary sha2::compress256, and a small tail buffer for larger aggregation hashes. Its older SLH parameter set differs from V33 SHRINCS, so its signature/compression counts are not an apples-to-apples algorithm comparison.

## What V33 has, and what delegation would add

[V33 fixed.rs at c940df22](https://github.com/syscoin/zksync-os/blob/c940df22599a854d5e16423ad24df09d8415f91d/supporting_crates/dev-shrincs/src/fixed.rs) already contains the prefix cache from [zkOS #19](https://github.com/syscoin/zksync-os/pull/19), but retains generic hasher cloning/update/finalize. Its blob remains the same in the checked #22 descendant.

The SDK SHA module is an ordinary sha2 re-export. The [current delegation registry](https://github.com/syscoin/zksync-airbender/blob/ad7bdc95a9f3fd752a22a9ed73a2a23f26338e31/common_constants/src/delegation_types/mod.rs) and [GKR circuit modules](https://github.com/syscoin/zksync-airbender/blob/ad7bdc95a9f3fd752a22a9ed73a2a23f26338e31/cs/src/gkr_circuits/delegation/mod.rs) contain Blake2, bigint and Keccak support, with no SHA-256 entry.

| Optimization | Pali #1647 | Released V32 SLH | Reviewed V33 SHRINCS |
| --- | --- | --- | --- |
| Reuse full public-seed prefix | Yes | Yes | Yes |
| Fixed padded blocks and direct compression | No | Yes | No |
| SHA delegation used | No | No | No |

The V32-style direct path should retain V33's approximately 256 compact / 1,579 mean fallback / 2,793 maximum fallback compression counts. It removes general hashing bookkeeping around those compressions. It should not be promised as another automatic 2x improvement.

A real SHA delegation instead changes how the remaining compressions are executed and proved. It needs coordinated request ABI, simulator, circuits, proving, recursive-verifier and identity support. The old prototype was round-level: 64 requests per compression, with schedule/feed-forward still in the guest. Its four-effective-cycle-per-request accounting was a historical geometry weight, not a runtime benchmark. Its SHA identifier is used for Keccak in the later stack, so neither identifiers nor weights can be copied unchanged.

## Existing V33 measurements constrain the forecast

The [#19 hosted singleton log](https://github.com/syscoin/zksync-os/actions/runs/47967932555/job/147150688825) reports:

* 548-byte fixture: 3,676,987 to 2,656,917 whole-block RISC-V cycles.
* 5,777-byte fixture: 14,754,612 to 8,579,298 whole-block RISC-V cycles.

The exact published-guest five-block witness comparison in #19 reports 55,798,639 to 36,062,989 cycles: 35.37% fewer. Yet the same-witness, single-process CUDA comparison reports 23.52/23.45 seconds versus 22.56/22.69 seconds, about 3.7% lower time by midpoint, with unchanged sampled maximum GPU memory of 31,505 MiB. Those proving runs were not rerun in this review.

There is no measured delegation-versus-final-portable speedup in the retrieved evidence. Guest-cycle savings, wallet CPU savings and full proving savings are separate measurements. Additional circuit, memory and recursion work may offset delegation gains.

As a pure illustration, if SHA is half of current execution and becomes four times faster, execution improves 1/(0.5+0.5/4)=1.6x before new overhead. If it is 75%, that figure is 1/(0.25+0.75/4)=2.29x. These are hypothetical shares and speedups, not estimates for current V33 or its GPU prover.

## Update during review: new experimental PRs

[zkOS #29](https://github.com/syscoin/zksync-os/pull/29) appeared during this review at cd6615929141636ef55d6f9e416f4c4acb49cab6. It implements both the real fixed-block portable backend and a round-delegation caller, off by default. The [companion Airbender #19](https://github.com/syscoin/zksync-airbender/pull/19), e167a90907558d0822afeaaee3195d30a110da54, adds standalone circuit synthesis, not an admitted worker path.

Host feature tests use portable execution/emulation; they do not exercise the RISC-V CSR or its proof constraints. The companion reports a 2^20-row circuit domain with 67 RAM and 308 witness columns and two local synthetic tests. No matched guest replay or CPU/CUDA performance is established.

A concrete integration blocker remains: the [new SHA constant](https://github.com/syscoin/zksync-airbender/blob/e167a90907558d0822afeaaee3195d30a110da54/common_constants/src/delegation_types/sha256_round.rs) is 0x7cb, while [KeccakSpecial5](https://github.com/syscoin/zksync-airbender/blob/e167a90907558d0822afeaaee3195d30a110da54/common_constants/src/delegation_types/keccak_special5.rs) already uses NON_DETERMINISM_CSR+11 = 0x7c0+11 = 0x7cb. The [full-statement registry](https://github.com/syscoin/zksync-airbender/blob/e167a90907558d0822afeaaee3195d30a110da54/full_statement_verifier/src/definitions.rs) still has the existing six types with no SHA entry. Assign a nonconflicting reviewed ID across guest, constants, decoder, interpreter/JIT, replay, prover and verifier, or explicitly version the machine. This is a blocker to integrating a disabled experiment, not a demonstrated production vulnerability.

The round backend delegates only SeedPrefix and its suffixes; four message-transcript compression blocks remain ordinary. From the source arithmetic:

| Valid signature | Delegated compression blocks | Round requests |
| --- | ---: | ---: |
| First 548-byte compact | 252 | 16,128 |
| Stateless mean | approximately 1,574.6145 | approximately 100,775 |
| Stateless maximum chain-work bound | 2,789 | 178,496 |

These are predicted request counts, not measured trace rows or timings. They illustrate why round dispatch and extra proof work must be counted.

At this reviewed head, [cargo fmt fails](https://github.com/syscoin/zksync-os/actions/runs/48347395975/job/148458173621). The [exact-head guest build](https://github.com/syscoin/zksync-os/actions/runs/48347395974/job/148458171616) compiles and then fails its artifact identity check: expected app.bin 678790776148ce3c67f2ecbbf976d8409e69ebd2fad3e10b0763923b69b642ac, got 3db7517b0c17d964a614229e4829ae674f1e2f6820895c7b63578858f3834ff3. Default private conformance passed, but guest replay was skipped. Features being disabled is not evidence of identical compiled guest bytes; investigate and qualify the identity rather than merely changing the accepted pin.

## Recommended continuation

Qualify the V32-style portable implementation now present in #29 as the V33 baseline, then compare fully integrated delegation against that baseline with the same compact and fallback fixtures. Record identical outputs, isolated/whole-block RISC-V cycles, full same-witness CUDA wall time, GPU memory, proof size and binding changes. The additional circuit is justified by end-to-end benefit, not by a drop in guest instructions alone.

This review changed research records only. It did not alter the active wallet or verifier PRs, create a delegation, rerun a prover or claim device qualification.
