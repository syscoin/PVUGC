# BLAKE usage in the Airbender circuit and prover

Reviewed December 9, 2026, America/Vancouver. This review compares the registered V33 reference named in [Airbender PR18](https://github.com/syscoin/zksync-airbender/pull/18), commit `9b9a63d83013eff102d9f4a3fb264c9cf9633067`, with the new ten-round draft [PR20](https://github.com/syscoin/zksync-airbender/pull/20), commit `ab8fe058803bbfff0ca60b26555a343258cc4bd6`. Findings apply to these exact snapshots. The PR20 head was refreshed during the review and still matched that commit.

## Decision

**Continue with ten-round BLAKE2s as the conservative inner profile, but keep PR20 unqualified.** The dive found two concrete source-level propagation defects in that draft, in addition to the regeneration and benchmark work it already acknowledges. The registered seven-round construction was not shown broken by this review or by a transfer of the cited boomerang attack.

The most important observations are:

1. BLAKE is security-critical: it binds inner polynomial commitments, Fiat–Shamir challenges, grinding, and the recursion/program identity checked at settlement.
2. The existing circuit already supports ten rounds. Switching a delegated compression from seven to ten adds three round rows and three main-machine CSR instruction rows; it does not require a new ten-round algebraic circuit.
3. PR20 still builds production CPU Merkle trees with seven rounds, while selecting ten for the production CPU transcript, CUDA hashing, and recursive verification. Older `program_prover` proof calls also retain seven-round transcripts.
4. The circuit and host runtime have pre-existing accepted-control-domain differences that deserve adversarial correspondence tests. No reachable bypass of a fixed recursive verifier was established.
5. The outer proof uses Keccak, but its Merkle digests retain only 25 bytes. Full-round BLAKE alone cannot establish 128-bit quantum or 256-bit classical end-to-end proof soundness.

## 1. Confirmed PR20 qualification blockers

### CPU Merkle construction silently retains seven rounds

The selected candidate profile is ten rounds, but the following types disagree:

```rust
// Candidate global selection:
pub const USE_REDUCED_BLAKE2_ROUNDS: bool = false;

// Unchanged proof tree alias omits the const argument:
type DefaultTreeConstructor = Blake2sU32MerkleTreeWithCap<Global>;

// Underlying generic declaration still defaults to seven:
struct Blake2sU32MerkleTreeWithCap<
    A: GoodAllocator = Global,
    const USE_REDUCED_BLAKE2_ROUNDS: bool = true,
> { /* ... */ }
```

This is reachable production code. `cpu_execution_prover` explicitly binds its transcript to the global constant, but imports the unbound default tree. Its proof job passes both into the GKR prover. Its precomputation and memory jobs also use that default tree. Both leaves and parent nodes therefore remain seven-round on this CPU path.

Sources: [global selection](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/definitions/mod.rs#L5-L10), [tree alias](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/mod.rs#L15-L18), [generic default and parent hashing](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/blake2s_for_everything_tree.rs#L9-L12), [CPU transcript and tree imports](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/upstream.rs#L27-L44), [production proof call](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/jobs/baby_bear/proof.rs#L59-L65).

The resulting mismatch is:

| Component in PR20 | Actual selected rounds |
|---|---:|
| Production CPU setup, memory and witness Merkle construction | **7** |
| Production CPU transcript | 10 |
| CUDA BLAKE hash core | 10 |
| Recursive verifier leaves, paths and multiproofs | 10 |
| Older program prover inner GKR transcripts | **7** |

**Expected consequence:** different commitments/challenges or verification rejection when the components meet. This is a source-level correctness and parity blocker. It is not an observed accepted-proof downgrade; no mixed-profile accepted proof was generated. Both const-generic choices compile, so successful compilation cannot catch this configuration mistake.

### Older program prover inner transcripts also retain seven rounds

`program_prover/src/unified.rs` imports the generic `Blake2sTranscript` and passes it bare into an inner GKR proof call. The type defaults to `true`, or seven rounds. Four analogous call sites remain in `program_prover/src/unrolled.rs`. PR20 changed external memory Fiat–Shamir and PoW calls to ten rounds, but left these inner proof type arguments implicit.

Sources: [unified proof call](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/program_prover/src/unified.rs#L756-L765), [unrolled example](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/program_prover/src/unrolled.rs#L1241-L1250), [generic default](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L19-L20).

The focused repair is to bind the proof-specific tree alias and those five transcript type arguments explicitly to the profile constant. A small proposed patch is included in this checkpoint. It was checked for clean application to exact source copies; **it is uncompiled and was not applied to PR20**. Generic library defaults need not change.

## 2. Where BLAKE is used

The registered primitive is reduced BLAKE2s-256, using the first seven rows of BLAKE2s's SIGMA schedule. It is not BLAKE3. BLAKE2s's specified full compression uses ten rounds; the number of rounds and the surrounding transcript construction are separate choices. See [primitive constants](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/lib.rs) and [RFC7693](https://www.rfc-editor.org/rfc/rfc7693.html).

| Use | What enters the hash | Why the proof needs it |
|---|---|---|
| Setup commitments | Encoded circuit/setup polynomial data | Binds the circuit and program being proved |
| Memory and witness commitments | Field words grouped into configured leaves | Prevents changing committed execution data after challenges |
| Merkle parents and caps | Ordered child digests; complete 256-bit inner digest | Authenticates queried openings |
| Global memory/delegation Fiat–Shamir | Final register values/timestamps, PC, circuit/delegation IDs and caps | Binds execution boundaries before shared consistency challenges |
| GKR/WHIR Fiat–Shamir | Initial statement/caps, then protocol messages and claims | Derives challenges after the relevant commitments |
| PoW and subsequent query generation | Public seed and chosen 64-bit nonce; subsequent seed expansion | Implements the protocol's grinding/query rules |
| Recursive verification | Recomputed leaves, paths, transcripts and challenge checks | Makes inner proof verification part of the next proven execution |
| Program/recursion identity | Padded ending PC, ordered setup caps, previous chain and new ending parameters | Carries the accepted program history to settlement |

The exact stage and framing inventory is in [host-gpu-transcript.md](host-gpu-transcript.md), with pinned links for each path. The identity and outer-verifier trace is in [recursion-boundary.md](recursion-boundary.md).

### The transcript has a custom public chaining-value mode

An initial commitment starts from the configured BLAKE2s IV. A later commitment resets the compression chaining value to the previous 32-byte transcript seed and hashes the new message. This is not standard secret-keyed BLAKE2 and is not simply hashing `seed || message`.

Further randomness blocks hash the previous 32-byte seed from the fixed IV. PoW hashes the 32-byte seed followed by an eight-byte nonce, with actual final length 40 bytes; successful output advances the seed. Relevant query helpers skip the digest word conditioned by the PoW predicate. See [seeded commitment](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L58-L77) and [challenge/PoW utilities](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/gkr/prover/transcript_utils.rs#L142).

Consequently, saying every BLAKE invocation begins at a fixed IV would miss a central proof-system use. Changing the compression to ten rounds restores full-round primitive margin; it does not turn this custom transcript into a separately proved standard construction.

### Merkle domain framing comes from the protocol

Leaves hash serialized field words with actual byte count and final-block handling. Parents hash a single final 64-byte block, `left_digest || right_digest`, from the configured IV. There is no explicit leaf/parent prefix or tree-level tag in that primitive. A 64-byte leaf shares the raw hash domain with a parent message.

Configured leaf width, tree depth, cap size, ordering and query indices constrain how a verifier interprets those bytes. Those constraints matter, but are not themselves a proof of domain separation or seven-round strength. No leaf/node substitution forgery was established. See [leaf hashing](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/merkle_trees/blake2s_hash_leafs.rs#L40), [parent hashing](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/hash.cuh#L150), and [path verification](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/mod.rs#L112).

An empty-input API difference was investigated: generic GPU `absorb_stream` does not compress a zero-word input, but GPU transcript kernels finalize empty input correctly. Zero-width base-oracle caps are omitted, and recursive WHIR oracles require nonempty data. No accepted protocol commitment using the degenerate GPU leaf result was found.

## 3. What the circuit actually proves

The BLAKE delegation uses CSR `0x7c7`. x10 points at chaining/extended state, x11 at the message block, and x12 carries the reduced/full flag, Merkle mode/side, and round-selection bits. Both modes use one circuit ID.

One delegation row performs one BLAKE2s round: four column G functions and four diagonal G functions, with selection among the ten existing SIGMA permutations. The guest helpers emit seven or ten identical CSR instructions. The VM/JIT can batch those calls, but replay emits individual instruction/delegation witnesses with register and memory timestamps.

For the intended one-hot round mask, full mode performs feedforward only at round ten. Reduced mode performs it at round seven. The state updates and mask shifts are constrained. A general-purpose instruction supporting both modes does not make the round count freely selectable inside a fixed, correctly bound recursive verifier guest.

Sources: [helper instruction counts and control constants](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/common_constants/src/delegation_types/blake2s_with_control.rs), [caller selection](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/round_function_delegation_impl.rs#L79-L112), [final-round constraint](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/mod.rs#L270-L298), [replay](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/replayer/delegations/blake2_round_function.rs).

The normal hashing instruction takes counter/finalization state from its caller. The fixed guest must therefore be proved to make correct calls; the row alone does not independently enforce an entire streaming-hash API.

### Two existing circuit/runtime correspondence questions

**Non-one-hot masks:** the circuit decomposes ten Boolean round bits but explicitly does not constrain exactly one to be set. A source test deliberately sets round-index 6 and 9 together and expects satisfaction for both arithmetizations. VM/JIT entry paths reject such a mask. This is a real difference in accepted input domains, not just a missing comment.

Valid helper constants and constrained subsequent shifts preserve one-hotness, so this difference alone is not a demonstrated attack on the fixed verifier. The remaining obligation is to establish that approved programs cannot reach malformed controls, or to enforce an appropriately gated one-hot constraint and align all implementations. Padding/inactive rows must be considered before adding such a constraint. See [control decomposition/TODO](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/mod.rs#L227-L298) and [multi-hot test](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/wider_tables.rs#L1951-L1987).

**Instruction-run length versus mode:** decoder/JIT recognition counts seven or ten CSR instructions, while runtime mode comes from x12. No explicit equality check was found in the inspected paths. Helpers match them correctly. Test seven-opcode/full-mode and ten-opcode/reduced-mode combinations, malformed masks, and entry into a continuation across decoder, VM, JIT, replay and verification. This is a pre-existing correspondence question; no accepted bad proof was shown.

The full ABI and constraint analysis, including limits of coverage, is in [circuit-delegation.md](circuit-delegation.md).

## 4. How the 2014 attack relates to these modes

The cited [Hao paper](https://eprint.iacr.org/2014/1012) reports a 7.5-round BLAKE2s keyed-permutation distinguisher at 2^184 work, covering rounds 2.5–10. It also gives practical 6.5-round Type-I quartets. Its analysis excludes initialization/finalization and uses selected internal states/messages. Those quartets are not ordinary hash-output collisions, and our first seven schedule rounds are a different interval.

The application comparison must therefore satisfy both the actual input constraints and a useful forgery objective. Merkle parents fix IV, counter and finalization. Later leaf blocks and seeded transcripts have changing chaining values, but those values must arise through the protocol. Six upper working words remain fixed IV words; the counter and final flag constrain two others. Feedforward produces an eight-word digest from the sixteen-word working state.

This review did not transfer the published distinguisher to a Merkle collision, transcript manipulation, recursion-identity substitution, or accepted false proof. Nor does the constrained-state observation prove the absence of such attacks. Ten rounds is a conservative margin decision; assigning 184 or 92 bits to the prover from that paper would be unsupported.

## 5. Recursion and the outer boundary

The pipeline proves application execution, then verifier executions through unrolled/unified recursion, then compression stages, and finally the Proth120 L1 wrapper. Ordinary recursion uses delegated BLAKE. Later compression guests use BLAKE special opcodes on the main machine so their proofs have no delegation circuits. The L1 wrapper also rejects delegation calls.

There are two different uses of “compression”: `BlakeMode::Compression` names the delegated BLAKE backend, while a compression proof stage deliberately moves hashing onto the main machine. Confusing these names gives the wrong performance model.

The authenticated recursion chain is BLAKE-based. Schematically:

```text
end_params = BLAKE(padded final_pc || ordered setup caps)
base_chain = BLAKE(zero_chain || base_end_params)
next_chain = BLAKE(previous_chain || next_end_params)
```

The implementation avoids extending again for a repeated last program. Setup caps bind the program binary, and the verifier checks the supplied previous-chain preimage against auxiliary output registers. A separate Keccak `FsvDigest` is only a host file identity. Sources: [recursion chain](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/full_statement_verifier/src/recursion_chain.rs), [guest checks](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/unified_circuit_statement.rs#L211-L299), [host digest scope](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/fsv.rs#L19-L30).

The outer proof is Keccak-based GKR/WHIR over Proth120, proving execution of an inner-verifier guest. The generated EVM verifier returns the application output and recursion identity; its registry is responsible for matching the accepted identity. If the inner verifier could accept a false statement while producing that identity, a sound outer proof could faithfully attest to that execution. Outer Keccak does not independently repair the inner failure. This is composition reasoning, not an exploit claim. See [L1 proof type and no-delegation requirement](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/execution_prover/src/prover/proth120.rs#L13-L76) and [Solidity registry boundary](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_evm/src/templates/gkr.sol#L769-L790).

### Outer Merkle outputs retain 200 bits

The actual CPU, CUDA and generated Solidity profiles retain the first **25 bytes** of each Keccak Merkle digest and zero the remaining seven bytes in a 32-byte slot. The wire encoder emits 25 bytes. Parent inputs still use two padded 32-byte slots. Transcript and PoW outputs remain 256-bit. This is independent of the inner BLAKE round count.

Sources: [CPU width](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/merkle_trees/keccak256_hash_leafs.rs#L42-L67), [CUDA width](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/keccak256.cuh#L284-L305), [generated Solidity](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/generated_contracts/pessimistic_conjecture/merged/src/GkrWhirVerifier.sol#L182-L184), [wire encoding](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/verifier_evm/src/encoding/digest.rs#L5-L25).

An ideal 200-bit hash has a generic birthday collision exponent of 100. Ideal quantum collision-query algorithms give an exponent near 200/3 = 66.7, under their oracle/memory assumptions; [Brassard, Høyer and Tapp](https://arxiv.org/abs/quant-ph/9705002) is the primary reference. These are hash-property comparisons, **not measured attack costs, demonstrated proof-forgery complexities, or end-to-end proof ratings**. Full 256-bit inner outputs similarly should not be confused with 256-bit collision security or an automatically proved 128-bit quantum proof.

The source's `Sec100` accounting is also scoped: the Ethproofs configuration explicitly describes WHIR PCS component bounds, not whole-system or GKR soundness. Pessimistic mode has additional conjectural assumptions. Any whole-system classical/quantum claim must compose these with GKR, lookup/permutation, Fiat–Shamir, hash and recursion assumptions. See [scope of the soundness calculation](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/gkr/prover_config/example_configs/ethproofs_soundcalc.rs#L8-L58).

## 6. Actual cost implications of ten rounds

For a fixed number C of delegated compressions, the round-row counts are 7C and 10C. The difference is exactly 3C delegation rows plus 3C CPU CSR instruction rows, with associated memory/register work. The specialized circuit already has a logical trace length of 2^20 and two bits of base packing; choosing ten does not enlarge the existing row definition. Fixed-capacity chunk counts can jump as occupancy changes. More chunk proofs then increase the next recursive verifier's workload. See [circuit geometry](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/circuit_defs/blake2_with_compression/src/lib.rs#L11-L38).

Later main-machine hashing has another asymmetry: seven-round block/node paths have handwritten assembly, while ten uses the existing const-generic full-round special-opcode path. Compiler behavior and code size can affect the comparison. The candidate correctly routes ten-round aligned transcript commits away from the seven-only helper.

The current fixed compression schedules are 2→1→1 unified instances in pessimistic mode and 3→2→1 in Ethproofs mode. More inline hashing must still fit those geometries. The automatic unrolled-recursion estimator also uses tables calibrated to specific guest digests; its runtime lookup does not check the stored digest, and PR20 does not recalibrate the tables. Treat this as a qualification/performance risk, not an established soundness failure. See [fixed schedule](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover_pipeline/src/lib.rs#L449-L508), [census lookup](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/cost_model/census.rs#L73-L91), and [test-only digest consistency](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/full_statement_verifier/src/host_utils/cost_model/census.rs#L196-L206).

Therefore 10/7 describes added round work or rows for fixed compressions, not whole-proof latency. Benchmark native/CUDA hashing, delegated recursion and inline compression/L1 separately, then measure the complete pipeline. Record hash calls, round rows, main-machine rows, chunk counts, recursion iterations, median/p95 time, peak memory and proof bytes. A displayed compression count may stay unchanged while round rows grow.

## 7. What was independently checked

- Reviewed 146 source copies representing 131 distinct repository/ref/path combinations. Every preserved source copy matched its fetched Git blob SHA after normalizing a tool-added terminal newline. `reviewed-sources.json` records paths, commits, blob hashes and SHA-256 values.
- Extracted the exact registered/candidate CUDA compression bodies and constants, compiled their arithmetic as ordinary C++ on the CPU, and compared **45,396 compression outputs** against an independent Python model: 22,698 for each round count.
- Checked the independent full-round model against Python `hashlib.blake2s` on **1,024 messages**, including zero input and block boundaries. All 1,024 reduced/full message pairs differed, as expected for distinct profiles.
- Included **1,024 changing-chaining-value sequences per mode** and **4,096 arbitrary compression inputs per mode**, with counter/finalization cases. These feed the total above; do not add them again as separate compression totals.
- Independently reproduced PR20's full-round Merkle parent vector and its nine-bit PoW vector, including nonce **113**.
- Prepared a narrow proposed patch and checked clean application against exact source copies. No Rust compilation or runtime validation of that patch was performed.

The CPU shim validates compression arithmetic only. It does not run CUDA launch/memory behavior, Rust type instantiations, RV32 execution, circuit constraints, proof generation or private settlement. The independently written wrapper handles empty messages; it does not claim that raw GPU `absorb_stream` itself implements that empty-input API. There is no Rust/Cargo or CUDA toolchain available in this execution environment. PR20's reported 26 CPU tests and RV32 cross-compilation remain author-reported evidence, not independently rerun tests here.

## 8. Concrete completion sequence

1. Fix the two profile-propagation defects before regenerating artifacts. Exercise the actual default tree and proof helpers against independent ten-round vectors and against CUDA/verifier outputs.
2. Run complete seven- and ten-round sequences across scalar, delegated, replay, circuit and inline paths. Resolve malformed-control/run-length behavior with adversarial differential cases.
3. Regenerate delegation setup caps and generated verifier sources, then rebuild all recursive/compression/L1 guests with the selected profile. Keep each profile's artifacts distinguishable.
4. Rebuild trusted parameters, program endings, recursion identities and the outer Keccak setup/frontier/EVM artifacts. Even unchanged algebraic circuits have different hash commitments; changed inner guest ROM also changes the outer setup.
5. Regenerate complete fixture chains for both soundness modes. Verify rejection in both directions after profile metadata is maliciously relabeled; envelope checks are not the cryptographic boundary.
6. Recalibrate recursion cost tables against the rebuilt guest digests and validate fixed compression geometry, including a workload near a BLAKE delegation chunk boundary.
7. Run actual same-input CPU/CUDA/RV32 parity, complete 7-vs-10 proof measurements, and private settlement before considering release registration.

The recommended direction is still ten rounds. The immediate engineering work is explicit profile binding and qualification. A separate whole-system quantum analysis remains necessary if 128-bit quantum security is the deployment goal. Production code, release pins, registry entries and PR20 were not modified by this review.

## Supporting artifacts

- [Host/GPU/transcript detail](host-gpu-transcript.md)
- [Circuit/delegation/runtime detail](circuit-delegation.md)
- [Recursion/outer-boundary detail](recursion-boundary.md)
- [Independent executable arithmetic check](verify_hash_modes.py)
- [Validation results](validation-results.json)
- [Proposed profile-binding patch](proposed-pr20-profile-fix.patch)
- [Source provenance](reviewed-sources.json)

