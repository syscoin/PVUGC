# BLAKE recursion and L1 boundary review

## Scope and evidence

Reviewed Syscoin Airbender registered-reference PR #18 at `9b9a63d83013eff102d9f4a3fb264c9cf9633067` and ten-round draft PR #20 at `ab8fe058803bbfff0ca60b26555a343258cc4bd6`. This is a source review. No Rust build, GPU run, generated-guest execution, cryptographic attack or end-to-end proof was run by this reviewer.

Sources copied under `recursion-sources/` are exact Git blobs: all 33 files matched their GitHub SHA-1 blob IDs after removing an apply-patch-added trailing newline. The two source manifests retain the fetched URL and SHA, including which snapshot each file came from. Source fetches are primarily candidate-head files; files first fetched at the registered head are unchanged in the candidate's 18-file diff.

## Principal findings

1. BLAKE authenticates substantially more than inner Merkle openings. It creates the inner Fiat–Shamir transcript, external permutation challenges, proof-of-work seed transitions, setup commitments, per-program ending identities, and the recursion chain carried into settlement.
2. The outer proof is a Keccak-based GKR/WHIR proof over Proth120 of an RV32 guest that verifies the inner proof. It authenticates execution of that verifier. It does not independently redo the application's original execution or repair an inner verifier that can be made to accept a false statement.
3. The final EVM verifier exports both the application's public output and an auxiliary recursion-chain hash. The EVM verifier template explicitly delegates comparison of that auxiliary hash against the accepted program identity to the registry. Trusted registry/receipt logic is consequently part of the acceptance boundary.
4. The ten-round draft changes the compiled inner profile, but intentionally retains baseline checked-in guests, setup caps, fixtures and cost tables pending regeneration. It is not yet a candidate settlement build.
5. The outer Merkle construction truncates Keccak to **25 bytes / 200 bits**, even though its storage slots are 32 bytes and transcript/PoW outputs remain 256 bits. Restoring BLAKE's ten rounds does not change that separate width/security decision.
6. Neither `Sec100`, full-round BLAKE2s, nor the outer Keccak algorithm label establishes 128-bit quantum or 256-bit classical end-to-end proof soundness.

## Actual proof stage structure

The pipeline follows:

- Application execution: unrolled full-unsigned RV32 circuits, with the application program's delegation proofs.
- Optional unrolled recursion: prove a full-statement verifier guest running the reduced ISA. The default transition uses a calibrated verifier-cycle estimate; `RECURSION_UNROLLED_LAYERS` can fix the number instead.
- Bridge: prove the unrolled verifier in the unified machine.
- Standard unified recursion: repeatedly prove the unified full-statement verifier until the proof has exactly one unified-machine proof plus one BLAKE delegation proof.
- Compression stages: switch the guest to BLAKE special opcodes on the main machine, removing delegation proofs from the resulting compression proof. The first compression guest verifies a standard unified proof; later compression guests verify a compression proof.
- L1 wrap: execute the final compression-verifier guest in the L1-wrap machine and prove that execution with Keccak commitments/transcript over Proth120.
- EVM: check the generated GKR/WHIR proof, return the 64-byte pair `publicInput, auxInput`, and call the configured registry.

Source: [pipeline overview](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover_pipeline/src/lib.rs#L12-L20), [unrolled/bridge/unified loop](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover_pipeline/src/lib.rs#L754-L952), [guest selections](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover_pipeline/src/guests.rs#L24-L100), [L1-wrap dispatch](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover_pipeline/src/l1_wrap.rs#L137-L164).

The current compression-instance schedules are fixed:

| Soundness mode | First compression | Second | Third |
|---|---:|---:|---:|
| Pessimistic conjecture | 2 unified instances | 1 unified instance | 1 final unified instance |
| Ethproofs soundcalc | 3 unified instances | 2 unified instances | 1 unified instance |

The pessimistic final profile uses the `Unified22` circuit; the step profile uses `Unified`. These are validation assumptions, not flexible targets that automatically grow when hashing gets more expensive. See [compression schedule and profile definitions](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover_pipeline/src/lib.rs#L449-L508). The compression verifier requires all delegation counts to be zero; [source](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/unified_circuit_statement.rs#L575-L598).

### “Compression” has two different meanings here

`BlakeMode::Compression` means a delegated BLAKE compression backend. It is the normal recursive verifier's cheap-main-machine path. A `ProofProfile::Compression` is a later proof stage, whose verifier uses BLAKE special opcodes and whose resulting proof carries no delegations. They are not the same switch.

The three BLAKE backends are delegated compression, main-machine special opcodes, and ordinary software. The same abstract hash can be implemented by each; the backend changes proof layout/economics. The code enables pruned Merkle multiproofs when compression is expensive and queries are at least twice the cap size. Source: [BlakeMode and multiproof policy](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/definitions/mod.rs#L116-L186).

## What is actually bound by BLAKE

The full-statement verifier preserves the base program's outputs in registers x10–x17. Its other eight output registers carry a chain describing which programs/setups were accepted.

For each program, the verifier computes:

```text
end_params = BLAKE(padded final_pc || ordered setup caps)
base_chain = BLAKE(0^256 || base_end_params)
next_chain = BLAKE(previous_chain || next_end_params)
```

The setup commits to the program binary. The final timestamp is deliberately zeroed before the ending identity is hashed. Repeated use of the same last program does not extend the chain again: if the last preimage's ending parameters match the current program's parameters, the same auxiliary chain is propagated.

For recursion, the prover supplies a 64-byte preimage; the verifier hashes it and checks equality to the previous execution's auxiliary registers before choosing whether to extend the chain. The host-side `RecursionChain` mirrors this rule.

Sources: [unified identity checks](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/unified_circuit_statement.rs#L211-L299), [host recursion-chain implementation](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/full_statement_verifier/src/recursion_chain.rs#L1-L84), [host profile selection](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/mod.rs#L19-L31).

This makes collision/second-preimage resistance relevant to program/setups authentication as well as Merkle openings. Exactly which attack notion and reduction loss applies to the recursive composition requires a security argument; this review did not produce a forgery or prove a reduction.

### Avoid confusing two different program digests

The host also computes a `FsvDigest` with Keccak-256 over explicit lengths plus decoded binary/text words. The code labels it **host identity only; no proof or transcript depends on it**. That file identity is not a replacement for the BLAKE-based authenticated recursion chain.

Source: [FsvDigest](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/fsv.rs#L19-L30).

## The outer Keccak boundary

The L1 proof type is `GKRProof<Proth120, Proth120, Keccak256MerkleTreeWithCap>`. The CPU implementation invokes its prover with both `Keccak256MerkleTreeWithCap` and `Keccak256Transcript`. L1 tracing rejects any delegation calls; BLAKE operations inside its verifier guest therefore run via main-machine instructions. Sources: [L1 proof/trace type](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/execution_prover/src/prover/proth120.rs#L13-L76), [Keccak CPU proof instantiation](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/jobs/proth120/mod.rs#L55-L80).

The Solidity template checks GKR, permutation/lookup identities, and WHIR, with exact proof-stream consumption. It explicitly does **not** compare the recursion hash to an accepted application identity itself; it sends that auxiliary word to the registry. The registry comparison is a necessary part of accepting the intended application rather than any valid execution with arbitrary output semantics.

Source: [EVM final checks and registry call](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_evm/src/templates/gkr.sol#L749-L790). This review did not inspect the current externally deployed Syscoin receipt registry, so it establishes the generated verifier's contract, not a fresh deployment attestation.

The consequence is structural: if an attacker could cause the inner verifier to accept a false inner statement while producing the trusted auxiliary identity, an otherwise sound outer proof could honestly attest to that execution. Merely hashing the outer proof with Keccak cannot repair this. Conversely, an internal BLAKE distinguisher that does not yield such false acceptance does not by itself break the outer construction.

### Outer Merkle width is 200 bits

`KECCAK256_MERKLE_DIGEST_BYTES = 25`; bytes after the first 25 are zeroed in each 32-byte leaf/node/cap slot. Transcript seeds and PoW stay 256-bit. Parent nodes hash two zero-padded 32-byte child slots. This is an independent design parameter from the number of BLAKE rounds.

Sources: [digest truncation](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/keccak256_hash_leafs.rs#L42-L67), [parent hashing](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/keccak256_for_everything_tree.rs#L33-L42), [Keccak transcript](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/keccak256.rs#L6-L16).

For an ideal 200-bit hash, the usual birthday collision exponent is 100. Ideal quantum collision-query algorithms give an exponent near 200/3 = 66.7, under their oracle/memory model. This is not a demonstrated proof-forgery cost or an operational quantum-runtime estimate. The relevant primary quantum reference is Brassard, Høyer and Tapp, [Quantum Algorithm for the Collision Problem](https://arxiv.org/abs/quant-ph/9705002), which states O((N/r)^(1/3)) expected function evaluations. Similarly, ideal 256-bit hashes have 128-bit classical collision and approximately 85.3-bit ideal quantum collision-query exponents; their 128-bit quantum preimage exponent is a different property.

## Ten-round candidate: what is done and what remains

PR #20 makes `USE_REDUCED_BLAKE2_ROUNDS = false` and defines `INNER_BLAKE2S_ROUNDS` from it. The native and RV32 full-statement calls use that constant. The candidate's diff also repairs literal `true` choices in execution proof challenge generation and WHIR verification and creates proof-specific transcript aliases so generic defaults do not silently retain seven rounds.

The artifact and trusted-parameter envelopes carry `inner_blake2s_rounds`, compare it against the build, and interpret a missing field as legacy seven-round data. This is useful early rejection. It is not an authenticated proof of which rounds a submitted object actually uses. Tests must still reject cross-profile objects after an adversary relabels the metadata.

The FSV registry paths and descriptor fields remain the same; descriptors identify soundness mode, program, profile and backend, but contain no round count. `load_fsv_exact` reads the registry path, decodes the ELF, and computes its digest; it does not itself authenticate a compiled round-count manifest. PR #20's checked-in files at those paths remain baseline artifacts. Its documentation expressly prohibits using them as ten-round artifacts.

Before qualification:

1. Regenerate delegation setup caps, generated circuit verifiers and all recursive/L1 guests from the selected profile.
2. Verify the exact guest ELF/digests and reduced-ISA properties; avoid loading the baseline registry paths by accident.
3. Regenerate fixture chains from the application layer, including both soundness modes and both delegated/main-machine verifier paths.
4. Recompute trusted setup parameters, program ending parameters and recursion-chain identities.
5. Rebuild the outer Keccak setup frontier and generated EVM artifacts, because the inner verifier guest/ROM changed.
6. Run digest, transcript and challenge parity on actual CUDA and RV32; compile smoke checks alone do not execute those paths.
7. Run bidirectional rejection with relabeled metadata and the correct/incorrect trusted registry identity.
8. Recalibrate the automatic recursion cost tables and validate fixed compression-instance geometry.
9. Run identical-input stage timings, memory, proof sizes and delegation chunk counts through private settlement before any release registration.

Sources: [candidate qualification checklist](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/docs/research/v33-inner-blake2s10.md), [FSV descriptors](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/fsv_binaries.rs#L44-L83), [guest loading](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/fsv.rs#L98-L140). The PR's claimed 26 CPU tests and cross-compilation were not independently rerun here.

## Cost model: concrete caveat

The automatic unrolled-to-unified switch calls an affine census, with per-family cycles and delegation calls. Tables are empirically calibrated to exact guest digests. The runtime table lookup keys only on `FsvDescriptor`; it does not compare the current guest digest to `table.guest_digest`. A test checks that correspondence. The current ten-round PR does not update the table files.

This is a qualification and performance-planning risk, not a demonstrated proof-soundness defect. Stale estimates can select an inappropriate recursion transition or fail the monotonic-decrease assertion. Recalibration should occur before using automatic stage selection for ten-round benchmarks. It is reasonable to add a fail-fast production guard for a guest/table digest mismatch.

Sources: [census model/table lookup](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/cost_model/census.rs#L1-L15), [runtime lookup](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/cost_model/census.rs#L73-L91), [test-only digest check](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/cost_model/census.rs#L196-L206).

No matched whole-prover 7-vs-10 benchmark was established in this review. The round-work ratio 10/7 is not a prediction of end-to-end proof time. Delegated inner hashing increases rows in a specialized circuit; later compression/L1 guests pay hashing costs on the main machine; changing a chunk boundary can add an entire proof and alter the next recursive workload.

## Security claims that the source supports

The Ethproofs configuration says its 100-bit targets are **WHIR PCS component bounds, not whole-system or GKR soundness**. The pessimistic mode has explicit conjectural list-size assumptions; its listed ceilings are tolerances, not derived list bounds. Ten rounds leave those schedules unchanged.

Sources: [Ethproofs scope](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/gkr/prover_config/example_configs/ethproofs_soundcalc.rs#L1-L59), [pessimistic L1 assumptions](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/gkr/prover_config/example_configs/special_configs.rs#L150-L167), [L1 Johnson-bound component accounting](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/gkr/prover_config/example_configs/special_configs.rs#L252-L290).

A whole-system classical bound must compose PCS, GKR/permutation/lookup, Fiat–Shamir and hash assumptions across all relevant proof instances. A quantum claim additionally needs the applicable quantum random-oracle/adaptive security analysis; simply dividing a source's nominal classical target by two is not a valid derivation. Full-round BLAKE improves conservative primitive margin, but does not solve these separate proof-system accounting questions.

## Follow-up: confirmed deployed-source outer width, not an unused generic default

The 25-byte finding is present in the **registered-reference source** `9b9a63d...`, not merely in a new generic helper or the ten-round draft.

- The actual L1 proof type fixes `Keccak256MerkleTreeWithCap`; the CPU L1 prover instantiates that tree and `Keccak256Transcript`. Leaf outputs go through `keccak_merkle_digest_from_bytes`, which truncates to 25 bytes; parent outputs call the same helper.
- CUDA independently defines `MERKLE_DIGEST_BYTES = 25` at [keccak256.cuh:284](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/keccak256.cuh#L284-L305). Its leaf implementations truncate at lines 343 and 378, and `hash_node` truncates its result at line 305. Its native Merkle kernels actually call `hash_leaf` and `hash_node`: [keccak256_merkle.cu](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/keccak256_merkle.cu#L5-L39). The Proth120 trace and WHIR pipelines import the Keccak tree routines, and the intermediate WHIR commitment constructs the cap through those routines: [proth120 WHIR commit](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/whir/src/proth120/commit.rs#L8-L16), [top-tree/cap construction](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/whir/src/proth120/commit.rs#L115-L132).
- The Solidity generator imports the Rust 25-byte constant and emits the digest width plus a mask of 25 `ff` bytes followed by seven zero bytes: [assemble.rs:29](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/src/generator/assemble.rs#L29), [constant emission](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/src/generator/assemble.rs#L811-L860).
- Both tracked generated contracts actually contain `__TEMPLATE_DIGEST_BYTES = 25` and the 200-bit mask: [pessimistic contract](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/generated_contracts/pessimistic_conjecture/merged/src/GkrWhirVerifier.sol#L182-L184), [Ethproofs contract](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/generated_contracts/ethproofs_soundcalc/merged/src/GkrWhirVerifier.sol#L182-L184).
- Wire encoding asserts the seven discarded bytes are zero, then emits only the first 25. Parent hashes still consume 64 bytes consisting of two zero-padded 32-byte child slots: [encoding/digest.rs:5–25](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/src/encoding/digest.rs#L5-L25). Thus **25-byte wire nodes and 32-byte in-memory/transcript slots do not imply different entropy widths**.
- The GPU permutation executes all 24 Keccak rounds; the helper's `ROUNDS` template controls rounds per unrolled iteration, not a reduced total-round security profile. No seven-round Keccak claim follows from the existence of that template.

This is source-level CPU/CUDA/EVM agreement. It is not an independently executed parity test or a new check of deployed runtime bytecode. The reviewed documentation explicitly explains the truncation but does not state its design rationale. That 200 bits yields a nominal 100-bit classical birthday bound is arithmetic; associating that choice with the `Sec100` policy is a plausible inference, not a documented rationale established here.


