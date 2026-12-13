# BLAKE2s circuit, delegation, and runtime review

## Scope and conclusion

Reviewed the BLAKE2s round delegation at **syscoin/zksync-airbender `9b9a63d83013eff102d9f4a3fb264c9cf9633067`** (PR #18 head), and the relevant source delta in PR #20 at **`ab8fe058803bbfff0ca60b26555a343258cc4bd6`**. This is static source review, not a completed end-to-end proof, generated-artifact audit, CUDA execution, or formal soundness proof.

**The circuit and runtime already implement both seven and ten rounds. PR #20 selects the existing ten-round path for inner proof hashing; it does not add three rounds inside an individual delegation circuit row or introduce a new CSR/circuit type.** The switch needs consistent newly built verifier programs, setup commitments, and recursive artifacts. A stronger inner compression function does not by itself establish overall 128-bit soundness.

I did not identify a demonstrated ten-round bypass in the reviewed change. I did identify pre-existing differences between the circuit's accepted control words and the host runtime's accepted control words, and an independent opcode-run-length/mode coupling that deserve explicit adversarial differential tests. The normal helper-generated calls use constants and consistent instruction sequences, so these observations are not, by themselves, evidence that a prover can downgrade a fixed ten-round recursive verifier.

## 1. Exact instruction ABI and profile selection

The delegation CSR is **0x7c7**: `NON_DETERMINISM_CSR = 0x7c0`, plus seven. The ABI uses x10, x11, and x12:

| Item | Meaning | Circuit handling |
|---|---|---|
| x10 | 128-byte-aligned pointer to eight chaining words followed by sixteen extended-state words | 24 indirect read/write words |
| x11 | 64-byte-aligned pointer to sixteen input words | 16 indirect read words |
| x12 bit 16 | Reduced-round flag | Boolean |
| x12 bit 17 | Current Merkle node is right child | Boolean |
| x12 bit 18 | Merkle compression mode | Boolean |
| x12 bits 19–28 | Ten round-selection bits, indices 0–9 | Split into ten Booleans |
| x12 low 16 bits | Unused by this instruction's arithmetic | Output constrained to zero; input not required to be zero here |
| x12 bits 29–31 | Outside thirteen defined high-half bits | High half is decomposed into thirteen bits |

The normal-mode initial x12 constants are `0b1000 << 16` for full rounds and `0b1001 << 16` for reduced rounds. The first round bit is set in each. The Merkle mode and side flags are ORed into these constants.

The reduced helper emits **seven** identical `csrrw x0, 0x7c7, x0` instructions. The full helper emits **ten**. Both use the same ABI and delegation ID. The implementation's `const REDUCED_ROUNDS: bool` selects both the corresponding control word and matching helper.

Primary sources:

- [CSR constants and seven/ten helper assembly](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/common_constants/src/delegation_types/blake2s_with_control.rs#L1-L112).
- [CSR base](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/common_constants/src/lib.rs#L32-L38).
- [Guest caller selects flag and helper](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/round_function_delegation_impl.rs#L79-L112).
- [Circuit ABI allocation](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/mod.rs#L71-L140).

PR #20 sets `prover::definitions::USE_REDUCED_BLAKE2_ROUNDS = false` and exports `INNER_BLAKE2S_ROUNDS = 10`. The recursive verifier imports the same profile constant; its proof-specific transcript aliases carry that const parameter. WHIR multiproof node compression changes from hard-coded `<true>` to `<USE_REDUCED_BLAKE2_ROUNDS>`. This is a build-time choice. The underlying general-purpose instruction still supports seven-round application calls, which does not make the inner verifier's hash strength proof-controlled.

- [Candidate profile](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/definitions/mod.rs#L5-L10).
- [Verifier imports and backend mode](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/lib.rs#L212-L235).
- [Proof-specific transcript aliases](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/structs.rs#L1-L8).
- [Multiproof compression call sites](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/multiproof.rs#L260-L300).

## 2. What a delegation row proves

A row performs **one BLAKE2s round**, consisting of four column and four diagonal G functions. Each round uses one of the ten existing BLAKE2s SIGMA permutations. The default wider-table and alternative legacy arithmetizations share the control/ABI allocation.

On the first round:

- Normal hashing takes the first eight extended words from the chaining state and installs the IV in words 8–11, 13, and 15. Words 12 and 14 retain the caller-supplied counter/finalization values.
- Merkle compression starts from the configured IV and fixed one-block settings: byte count 64 and final-block mask all ones.
- Merkle input is current node || sibling, or sibling || current node, selected by the side bit. The sibling occupies the first eight x11 input words.

The caller advances its `u32` byte counter and puts `t ^ IV[4]` and `final_mask ^ IV[6]` into extended words 12 and 14 before the first delegated round. The circuit is a compression instruction, not an independently self-contained streaming-hash API: correctness of normal-mode counter/last-block choices depends on the proven caller program. The state implementation explicitly limits a stream to less than 4 GiB because its byte counter is 32-bit.

After a round, the circuit preserves the three mode bits and shifts the ten round bits left, dropping bit 9. It writes zero into x12's low half. It preserves the chaining state before finalization, then applies BLAKE2s feedforward `h[i] XOR v[i] XOR v[i+8]`. Merkle mode uses the configured IV in place of the original chaining value.

For a valid one-hot mask, the finalization condition is round index 9, or index 6 with reduced mode. Thus **full mode does not feedforward at round seven**. It completes three further rounds and feedforwards at round ten.

Sources:

- [First-round initialization and message selection](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/wider_tables.rs#L261-L436).
- [Constrained round-mask shift](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/wider_tables.rs#L551-L578).
- [Finalization flag](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/mod.rs#L270-L298).
- [Output selection and feedforward](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/wider_tables.rs#L692-L790).
- [Caller counter and finalization](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/round_function_delegation_impl.rs#L79-L112).

## 3. Host execution, replay, and trace correspondence

The ordinary VM and x86 JIT batch the seven or ten CSR calls into one host computation. They require the initial round mask to be a power of two with index zero, select the count from x12's reduced flag, execute exactly that many SIGMA rounds, update the state once, and advance register/memory timestamps to the last invocation.

The replay path expands the batched call into:

- Seven or ten CPU instruction trace records in the ADD_SUB/LUI/AUIPC family.
- Seven or ten delegation witnesses, each recording x10/x11/x12 accesses, the twenty-four state reads/writes, sixteen input reads, and its invocation timestamp.
- A chain of x12 updates and state memory writes with previous-round timestamps.

This is the intended mechanism that makes the ten-round computation part of the proven execution rather than a host-only calculation. I reviewed these producer paths; I did not independently re-prove the generic RAM/permutation argument, ROM binding, generated witness evaluator, or every CPU instruction constraint.

The decoder checks that a BLAKE call is a run of seven or ten identical CSR opcodes and records continuation ranges; JIT generation likewise counts seven or ten opcodes. The decoder and JIT count the physical instruction run independently of the runtime's x12 mode bit.

Sources:

- [VM mode validation and count](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/vm/delegations/blake2_round_function.rs#L19-L71).
- [VM round execution and counters](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/vm/delegations/blake2_round_function.rs#L110-L197).
- [Replay CPU records](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/replayer/delegations/blake2_round_function.rs#L89-L136).
- [Replay per-round witnesses](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/replayer/delegations/blake2_round_function.rs#L190-L350).
- [JIT host implementation](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/jit/delegations/blake.rs#L25-L64).
- [IR run recognition](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/ir/simple_instruction_set.rs#L835-L870).
- [JIT run recognition](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/riscv_transpiler/src/jit/impls.rs#L2312-L2338).

## 4. Pre-existing validation gaps: precise limits

### Non-one-hot masks are admitted by the circuit

The common circuit explicitly contains a TODO rather than a constraint that the round mask is one-hot. Its message selection sums contributions from every asserted round bit. It therefore defines arithmetic on some control words outside the host runtime's accepted domain.

This is confirmed by an existing test, not merely inferred from a missing assertion. `multi_hot_final_round_control_keeps_final_xor_boolean` supplies both round-index 6 and 9, zero state/message, and asserts that **both** arithmetizations are satisfied. The constrained final flag is:

`r9 + r6 * (reduced - r9)`.

For those two bits set together, the flag equals `reduced`; round seven takes priority so the flag remains Boolean. It does not equal a normal single-round execution with a single SIGMA permutation.

**Security interpretation:** this establishes a circuit/host accepted-domain difference. It does not demonstrate an exploitable path from a valid proof to a malformed control word in a fixed recursive verifier. Helper-generated initial constants are one-hot, and constrained register updates preserve the intended sequence. Exploitation would require showing that a malicious prover can reach or substitute such a word despite the fixed program and memory/register consistency arguments, or that an intended application accepts arbitrary control words. I did not establish that path.

Recommended hardening decision: either explicitly constrain one-hotness for executed round rows, with correct handling of padding/inactive rows, or document the broader instruction semantics and test the security invariant that approved programs cannot reach malformed controls. A blindly added global `sum(bits)=1` could conflict with inactive/padding rows; it needs the common delegation execution gating reviewed.

### Opcode-run length and mode are independently interpreted

The physical CSR run must be seven or ten instructions, but runtime count is selected from x12. In the paths reviewed I did not find an explicit equality check coupling these quantities. Helpers pair them correctly. Adversarial tests should exercise a ten-opcode run with reduced mode and a seven-opcode run with full mode, as well as middle-of-run entry and malformed masks. The desired outcome is a consistent rejection or precisely specified behavior across decoding, VM, JIT, replay, and proof verification.

This is a pre-existing invalid-input correspondence concern, not a PR #20-introduced vulnerability or a demonstrated proof forgery.

Sources:

- [No one-hot constraint; final-flag construction](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/mod.rs#L227-L298).
- [Existing satisfied multi-hot test](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/cs/src/gkr_circuits/delegation/blake2_round_with_extended_control/wider_tables.rs#L1951-L1987).

## 5. Cost and circuit geometry

The delegation circuit already has **`TRACE_LEN_LOG2 = 20`**, and physical/virtual base packing of two bits. Its algebraic round function already contains selection among all ten SIGMA rows. Merely switching a caller from reduced to full mode does not change this row's geometry, lookup types, delegation ID, or required state width.

For the same number of delegated compressions, moving from seven to ten adds:

- Three delegation rows per compression, a 42.86% increase in this row count.
- Three CPU CSR instruction rows per compression in the ADD_SUB family.
- Associated register and indirect-memory accesses and witness-generation work.

The number of fixed-capacity circuit chunks can jump when occupancy crosses a boundary. Recursive verification then depends on how many chunks/proofs must be verified. A per-compression row ratio is not a whole-prover latency forecast.

There is also a backend-specific asymmetry. The special-opcode backend has handwritten seven-round block/node assembly. Ten rounds use the existing unrolled Rust special-opcode full-round path. PR #20 correctly stops the aligned-transcript optimization from unconditionally invoking the seven-round-only helper. This makes an actual matched RV32 execution and proof benchmark particularly important: the ratio can reflect different compiler/register-allocation behavior as well as three extra cryptographic rounds.

The verifier statistics count **hashes/compressions**, once per helper, not individual BLAKE rounds. A round switch may leave that displayed hash count unchanged while increasing instruction/delegation counts. Report both.

Sources:

- [Circuit ID, trace capacity, packing](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/circuit_defs/blake2_with_compression/src/lib.rs#L11-L38).
- [Special-opcode full-round implementation](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/use_special_opcodes_impl.rs#L287-L307).
- [Block backend split](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/use_special_opcodes_impl.rs#L749-L794).
- [Node backend split](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/use_special_opcodes_impl.rs#L867-L915).
- [PR #20 aligned transcript correction](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L86-L148).

## 6. Required evidence before treating the profile as deployable

Existing source tests compare the wider-table circuit, legacy circuit, and an integer model for all ten round indices, both reduced/full flags, three message modes, and four input patterns: 240 cases per circuit. The large differential test invokes `skip_if_ci!()`; its existence does not show it ran in the reported PR checks. The separate multi-hot Boolean test has no such skip. I did not execute either test here.

The following evidence remains material to the migration:

1. Run complete seven- and ten-round compression sequences through host scalar, guest delegation, replay, and compiled circuit witness paths; include normal streaming, final partial block, transcript seed reset, and left/right Merkle cases.
2. Match ten-round RV32 execution to the candidate verifier binary and its registered program commitment, not a source-only host test or a smoke binary built with baseline setup inputs.
3. Generate setup caps under the selected inner hash and rebuild the full recursive artifact chain. An unchanged algebraic circuit does not make its old seven-round hash commitment a ten-round setup commitment.
4. Prove and verify complete candidate fixture chains, including final wrap and actual settlement verification. Verify cross-profile rejection after envelope checks are bypassed or tags are maliciously relabeled; metadata is not a cryptographic boundary.
5. Exercise the malformed controls/run lengths above to resolve actual producer/circuit correspondence, with no exploit claim until an accepting bad proof is demonstrated.
6. Benchmark both backend choices using the same workload/hardware, and report delegated rows, CPU rows, chunk counts, recursive depth, proof time/memory, and final verification separately.

PR #20's draft description already acknowledges that setup caps, recursive artifacts, CUDA parity, end-to-end timings, cryptographic cross-profile rejection, and private settlement remain pending. Source-level consistency is useful progress; it is not proof that these artifacts are ready.

## Coverage inventory

Saved pinned source files under `blake-dive/circuit-sources/`. Inspected common ABI/control, default wider-table arithmetic selection and feedforward, legacy shared interface, scalar baseline, round delegation backend, special-opcode seven/full path split, VM/JIT execution, decoder/JIT opcode grouping, replay witness production, witness ABI, circuit definition, and relevant candidate call-site/profile changes.

Not exhaustively reviewed: every G-function carry/lookup constraint, generic compiler and memory proof soundness, generated witness code and layouts, all optional backends (notably G-function delegation), CUDA runtime, checked-in ELF identities, private verifier pins, and end-to-end recursive/settlement proof artifacts. No GitHub writes or code changes were performed.

