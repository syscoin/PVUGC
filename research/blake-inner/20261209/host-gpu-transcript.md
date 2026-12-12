# Airbender inner hash: host, GPU, Merkle, and transcript source review

## Scope and conclusion

Read-only source review at registered PR18 commit `9b9a63d83013eff102d9f4a3fb264c9cf9633067`, compared with draft PR20 candidate `ab8fe058803bbfff0ca60b26555a343258cc4bd6`. No builds, CUDA execution, proof generation, GitHub edits, or cryptographic attack reproduction were performed by this subagent. Other team work may provide separate test evidence. This note distinguishes observed source behavior from security implications.

The registered inner primitive is **seven-round BLAKE2s-256**, not BLAKE3. It secures Merkle commitments and Fiat–Shamir challenges throughout BabyBear proofs. PR20 moves most explicit call sites and CUDA to ten rounds, but the current candidate retains a concrete production CPU mismatch: **the default Merkle tree still selects seven rounds while the CPU transcript selects ten**. An older program prover path also retains the generic transcript's seven-round default. These are qualification blockers, not evidence that the registered seven-round prover can be forged.

Ten rounds is the conservative recommendation for these roles. Fixed geometry and constrained inputs are useful protocol facts, but they do not establish a security level for reduced-round BLAKE2s or make a raw-permutation paper automatically applicable or inapplicable. Full rounds also does not by itself prove the soundness of the entire proof system.

## 1. Confirmed candidate propagation gaps

### 1.1 Production CPU Merkle construction remains seven rounds

The chain is direct and does not depend on generated code or runtime type inference:

1. [prover/src/definitions/mod.rs:5](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/definitions/mod.rs#L5) selects `USE_REDUCED_BLAKE2_ROUNDS = false` and labels the selected artifact profile ten rounds.
2. [prover/src/merkle_trees/mod.rs:15](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/mod.rs#L15) defines `DefaultTreeConstructor = Blake2sU32MerkleTreeWithCap<Global>`, omitting the Boolean.
3. [prover/src/merkle_trees/blake2s_for_everything_tree.rs:9](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/prover/src/merkle_trees/blake2s_for_everything_tree.rs#L9) declares that Boolean's default as `true`. Therefore this alias is exactly `Blake2sU32MerkleTreeWithCap<Global, true>`.
4. The tree's parent construction passes its own Boolean to `compress_two_to_one` at line 88; leaf construction passes it to the leaf hasher at lines 192–202. Both use seven rounds.
5. [cpu_execution_prover/src/upstream.rs:27](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/upstream.rs#L27) explicitly defines the production CPU transcript as `Blake2sTranscript<USE_REDUCED_BLAKE2_ROUNDS>`, hence ten rounds, but imports the unchanged default tree at line 44.
6. [cpu_execution_prover/src/jobs/baby_bear/proof.rs:59](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/jobs/baby_bear/proof.rs#L59) passes that tree and transcript together to `prove_configured_with_gkr_with_storage_and_backend`.
7. The CPU precomputation builds setup commitments with the same tree at [cpu_execution_prover/src/precomputations/baby_bear.rs:67](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/precomputations/baby_bear.rs#L67). CPU memory commitment paths use it for merged/recomputed oracles and ordinary unified traces at [cpu_execution_prover/src/jobs/baby_bear/memory.rs:69](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/jobs/baby_bear/memory.rs#L69) and [cpu_execution_prover/src/jobs/baby_bear/memory.rs:169](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/cpu_execution_prover/src/jobs/baby_bear/memory.rs#L169).

**Implication (source inference):** the purported ten-round CPU profile is mixed: seven-round leaves and parent nodes, ten-round Fiat–Shamir. CUDA nodes/leaves and recursive verifier Merkle paths are ten-round in PR20. Ordinary proofs from these differently configured components should disagree or reject. This is a compatibility/correctness blocker and a reason the reported compile and small vector tests cannot qualify the integrated profile. No accepted mixed-profile proof was produced here; do not characterize it as a demonstrated silent security downgrade.

**Focused remedy to evaluate, not applied here:** bind the proof-specific default tree alias to the profile constant, then audit its consumers and run a CPU commitment/parity test that exercises the alias itself. Changing only library defaults risks altering intentionally independent uses; explicit proof aliases are clearer.

### 1.2 Program prover still instantiates the generic transcript with its seven-round default

[program_prover/src/unified.rs:28](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/program_prover/src/unified.rs#L28) imports `prover::transcript::Blake2sTranscript` directly. At [program_prover/src/unified.rs:756](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/program_prover/src/unified.rs#L756), the proof call passes the bare type name and the default tree. The generic transcript declaration remains `const REDUCED_ROUNDS: bool = true` at [transcript/src/blake2s.rs:20](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L20). Thus that call uses seven rounds.

The analogous direct import is at [program_prover/src/unrolled.rs:40](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/program_prover/src/unrolled.rs#L40), with bare transcript type arguments at lines 1246, 1395, 1477, and 1826. PR20 changed the program-level external memory challenge and PoW calls to the global profile constant but left these inner GKR proof calls at the library default.

This is distinct from the modern `cpu_execution_prover` transcript, which is already explicitly bound to the profile constant. The tree issue affects that production backend as well; the transcript-default issue is specifically demonstrated in these `program_prover` call sites.

## 2. What the primitive actually computes

The source fixes BLAKE2s full rounds to 10 and reduced rounds to 7 in [blake2s_u32/src/lib.rs:21](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/lib.rs#L21). It uses a 256-bit chaining value/output and 512-bit message blocks. `CONFIGURED_IV` applies the unkeyed BLAKE2s-256 parameter word `0x01010020` to IV word zero, rather than the BLAKE3 mode flags.

At each ordinary compression, the 16-word working state is:

- Words 0–7: current chaining value.
- Words 8–11: fixed IV[0–3].
- Word 12: low 32-bit byte counter XOR IV[4].
- Word 13: IV[5] (the high counter is not exposed by this small-message implementation).
- Word 14: final-block flag XOR IV[6].
- Word 15: IV[7].

After the selected rounds, eight output words are the feedforward XOR of the old chaining value and the two halves of the working state. See [blake2s_u32/src/baseline.rs:106](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/baseline.rs#L106). The CUDA header implements the same preparation, sigma schedule, final flag, counter and feedforward; PR20 changes its local `ROUNDS` from 7 to 10 at [gpu/hash/native/hash.cuh:22](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/gpu/hash/native/hash.cuh#L22).

This is a compression interface, not an unrestricted 512-bit permutation input. Equally, it is inaccurate to say every invocation starts from the same hash IV: later blocks of a long message chain, and transcript updates deliberately set the old seed as the new chaining value.

## 3. Usage and security responsibilities

| Stage/use | Input and framing observed | Security role | Registered / candidate |
|---|---|---|---|
| Program memory/delegation challenge | Final register values with timestamps, final PC/timestamp, circuit family or delegation identifiers, memory caps; buffered hash | Binds execution boundaries and committed traces before common permutation/delegation challenges | Global constant 7 / 10 where PR20 changed explicit calls |
| Base oracle commitments | LDE field values grouped by configured column/leaf geometry; 32-bit field representations; zero padding only at final block; actual byte count/final flag | Binds memory, witness and setup polynomial oracles | Default CPU tree 7 / **still 7**; CUDA 7 / 10 |
| Circuit GKR initial transcript | Inits/teardowns top bits, external challenges, setup cap, memory cap, witness cap in specified order | Binds commitments before lookup and sumcheck challenges | Production CPU explicit 7 / 10; old program prover bare type 7 / **still 7** |
| GKR transcript continuations | Flattened extension-field coefficients and protocol outputs, committed using current seed as chaining value | Makes adaptive sumcheck/claim challenges depend on preceding messages | Selected transcript's round count |
| WHIR recursive oracle commitments | Extension-field values/residue polynomial encodings, configured grouping, Merkle cap | Binds each low-degree/folding oracle before queries/challenges | CUDA 7 / 10; host generic tree inherits alias issue |
| WHIR transcript, PoW and query indices | Caps/messages update seed; PoW hashes seed plus 64-bit nonce; raw challenge stream skips PoW-filtered word for queries | Prevents adaptive choice of openings and accounts for grinding | Explicit candidate profile 10 in checked paths |
| Recursive proof verification | Reads leaf words and sibling digests, recomputes fixed-depth paths and transcript, compares full 256-bit caps | Enforces the inner proof's commitment/Fiat–Shamir conditions inside the next proof stage | Verifier constant/calls 7 / 10 |
| Final Proth120/L1 wrapper | Separate Keccak tree/transcript infrastructure | Proves execution of the selected recursive verification program and binds its public result | PR20 states unchanged; recursion-boundary review covers exact terminal path |

Source anchors: global memory FS [circuit_defs/trace_and_split/src/lib.rs:392](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/circuit_defs/trace_and_split/src/lib.rs#L392) and [circuit_defs/trace_and_split/src/lib.rs:489](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/circuit_defs/trace_and_split/src/lib.rs#L489); prover initial transcript [prover/src/gkr/prover/mod.rs:970](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/gkr/prover/mod.rs#L970); recursive initial transcript [verifier_common/src/gkr/mod.rs:161](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/gkr/mod.rs#L161); GKR and WHIR helpers [prover/src/gkr/prover/transcript_utils.rs:7](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/gkr/prover/transcript_utils.rs#L7); GPU stage1 setup/cap ordering [gpu/circuit_prover/src/baby_bear/orchestration/stage1_forward.rs:215](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/circuit_prover/src/baby_bear/orchestration/stage1_forward.rs#L215); GPU WHIR recursive commitment [gpu/whir/src/baby_bear/oracle_commit.rs:54](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/whir/src/baby_bear/oracle_commit.rs#L54); recursive leaf/path [verifier_common/src/whir/mod.rs:112](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/mod.rs#L112).

The last row is not an independent repair for a broken inner proof: if an inner verifier accepts a false claim because its commitment/transcript assumptions fail, a sound outer proof can faithfully prove that verifier execution. This is a composition inference, not a demonstrated attack.

## 4. Merkle leaves, parent nodes, and domain separation

### Exact observed formats

A standard leaf is a sequence of field-element words, grouped according to trace columns, offsets and extension-field coefficients. The CPU calls `as_u32_raw_repr_reduced()` when serializing. It initializes the configured IV, absorbs full 64-byte blocks, zero-pads any partial final block, and counts only meaningful bytes. See [prover/src/merkle_trees/blake2s_hash_leafs.rs:40](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/merkle_trees/blake2s_hash_leafs.rs#L40) and [prover/src/merkle_trees/blake2s_hash_leafs.rs:68](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/merkle_trees/blake2s_hash_leafs.rs#L68). Coset accessors can arrange offsets/columns differently, but the constructor and verifier agree on a configured layout.

Every parent node is the same hash mode applied from the configured IV to one final 64-byte block containing `left_digest || right_digest`. CPU [blake2s_u32/src/baseline.rs:233](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/baseline.rs#L233) and GPU `hash_node` implement this directly. There is no explicit leaf/parent prefix byte or tree-level tag in that primitive.

Caps concatenate full eight-word digests; no truncation is performed by `MerkleTreeCapVarLength::add_into_buffer` ([prover/src/merkle_trees/mod.rs:32](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/merkle_trees/mod.rs#L32)). Recursive ordinary and multiproof paths compare all eight words after traversing the supplied/compiled depth ([verifier_common/src/whir/mod.rs:112](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/mod.rs#L112), [verifier_common/src/whir/multiproof.rs:241](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/multiproof.rs#L241)).

### What the geometry establishes—and does not

The actual protocol uses a fixed grammar: configured leaf width, trace/domain size, cap size, path depth, coset/order convention, and query indices. Ordinary constructors require power-of-two sizes. Recursive WHIR's constructor requires nonempty monomial coefficients, positive power-of-two values per leaf, and LDE factor greater than one ([gpu/whir/src/baby_bear/mod.rs:100](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/whir/src/baby_bear/mod.rs#L100)). A parent message is 64 bytes; a leaf of exactly that size shares its raw hash domain.

Therefore the statement “leaf and node hashes are explicitly domain-separated” is unsupported. The more accurate statement is that role/length/depth are supplied by protocol structure; generic leaf/node domain separation is not in the hash format itself. Reusing the same hash mode for several roles is not by itself a demonstrated forgery. Conversely, restricted field values and fixed tree geometry do not prove seven-round cryptanalytic strength. A proper proof must account for the concrete domains and the protocol's accepted encodings.

This review checked canonical serialization by the honest prover; it does not claim every malicious proof word is canonical before hashing. The generated verifier's field-input parsing and shape constraints require separate tracing before relying on that restriction in a security argument.

## 5. Transcript semantics and attacker influence

The transcript is a custom public-seed construction optimized for verifier cost, documented in [transcript/src/blake2s.rs:8](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L8):

1. `commit_initial(data)`: start at configured IV and hash the data.
2. `commit_with_seed(seed, data)`: set the **chaining value** to `seed`, reset the byte counter, hash only `data`, and return the resulting chaining value. This is not `H(seed || data)`, and it is not BLAKE2's standard secret-key parameter mode. See lines 58–77 and `reset_with_chaining_value` at [blake2s_u32/src/state_with_extended_control/mod.rs:68](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/blake2s_u32/src/state_with_extended_control/mod.rs#L68).
3. Raw challenge draws initially emit current seed words; additional digest blocks advance by hashing the 32-byte seed from the fixed IV. Fresh-draw helpers explicitly advance past a digest already consumed.
4. PoW starts from fixed IV and hashes `seed[32 bytes] || nonce[8 bytes]`, with little-endian nonce words and final length 40 bytes. The successful digest becomes the new seed. Query helpers discard the first word whose acceptance was conditioned by PoW.

Sources: [transcript/src/blake2s.rs:262](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L262), [transcript/src/blake2s.rs:306](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L306), [transcript/src/blake2s.rs:344](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L344), [prover/src/gkr/prover/transcript_utils.rs:142](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/prover/src/gkr/prover/transcript_utils.rs#L142).

The high-level grammar commits relevant public/boundary inputs and caps in specific order. Circuit initial FS omits empty oracle caps because the compiled layout specifies whether each set exists; it does not append generic length labels between all chunks. The global memory transform includes padded circuit/delegation-ID blocks. CUDA chunk boundaries are merely streaming boundaries: `chunk_0 || chunk_1 || ...` is hashed without extra separators ([gpu/hash/native/hash.cu:386](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/hash.cu#L386)).

**Attacker influence by mode:**

| Mode | What is externally influenced | What is not a freely chosen full permutation state |
|---|---|---|
| Merkle parent | Leaf values and sibling digests, hence children; proof siblings are raw digests | Initial chaining value/configured IV, counter64 and final flag are fixed |
| First leaf block | Candidate witness/leaf words within protocol's accepted encoding | Initial chaining value and upper IV/counter/flags |
| Later leaf block | Prior message blocks influence chaining value | Chaining value must arise from prior hashing, rather than being an independent arbitrary input |
| Seeded transcript update | Prior commitments/messages and any allowed grinding influence seed | Seed is constrained by earlier transcript execution; upper IV words/counter/final flag remain structured |
| PoW/challenge expansion | Public seed plus chosen nonce for PoW | Fixed-IV hashing; output must satisfy the PoW predicate |

This is why the 2014 paper cannot be dismissed merely by “we use fixed IV,” and also why a distinguisher or quartet for a broader permutation/compression model is not automatically an Airbender collision or accepted false proof. Exact attack freedoms, chaining/feedforward, message encoding, and the entire commitment/transcript use must be mapped. This note does not settle the paper's exact attack complexity/application; the separate cryptanalysis review does.

## 6. Empty input discrepancy examined

The generic CUDA `absorb_stream` helper leaves the initialized state untouched for zero words, whereas the recursive host WHIR hash helper can finalize an empty block. This does not establish a reachable proof vulnerability.

- GPU transcript kernels do **not** use that zero-length stream shortcut. Both initial and seeded transcript kernels unconditionally perform the final compression, including for zero input: [gpu/hash/native/hash.cu:390](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/hash.cu#L390) and [gpu/hash/native/hash.cu:441](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/native/hash.cu#L441).
- The leaf wrapper explicitly documents zero-width trace parts as dummy-tree work whose result is discarded: [gpu/hash/src/blake2s/hash.rs:39](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/hash/src/blake2s/hash.rs#L39).
- The actual circuit transcript omits zero-width caps: [gpu/circuit_prover/src/baby_bear/orchestration/stage1_forward.rs:225](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/circuit_prover/src/baby_bear/orchestration/stage1_forward.rs#L225).
- Recursive WHIR oracles require nonempty coefficients and positive leaf width ([gpu/whir/src/baby_bear/mod.rs:100](https://github.com/syscoin/zksync-airbender/blob/9b9a63d83013eff102d9f4a3fb264c9cf9633067/gpu/whir/src/baby_bear/mod.rs#L100)).

Thus an API-level empty-stream test may differ from the standard BLAKE2s empty-string digest; describe that scope accurately. No accepted protocol commitment relying on that degenerate output was found.

## 7. What PR20 gets right, and qualification still needed

The candidate explicitly updates CUDA's rounds, the global profile, program-level external FS/PoW, the CPU WHIR query reconstruction helper, recursive WHIR leaf/path/multiproof calls, and proof-specific recursive transcript aliases. The RV32 aligned-transcript fast path now branches on its const Boolean: seven rounds can use the specialized assembly helper, while ten rounds uses the generic state-based full-round path. Source: [transcript/src/blake2s.rs:94](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/transcript/src/blake2s.rs#L94), [verifier_common/src/structs.rs:1](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/structs.rs#L1), [verifier_common/src/whir/mod.rs:126](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/mod.rs#L126), [verifier_common/src/whir/multiproof.rs:276](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/verifier_common/src/whir/multiproof.rs#L276).

This is more than one constant change. The default-tree and program-transcript gaps above show why whole-profile propagation needs a concrete parity test. Before qualification:

- Bind all proof-specific tree/transcript types to the selected profile.
- Exercise CPU tree construction, GPU construction, normal verification and multiproof verification with the same leaf vectors and complete proof input.
- Demonstrate a valid ten-round proof through each recursive stage and terminal verifier.
- Regenerate setup caps/guest identities/fixtures where their contents change; metadata tags alone do not make old caps valid.
- Test cross-profile rejection cryptographically as well as at artifact-envelope parsing.
- Benchmark the matched full pipeline, including the RV32 full-round fallback and real CUDA kernels. Ten versus seven rounds gives a round-work ratio of 10/7; it does not establish a whole-proof timing ratio.

PR20's own research checklist is [docs/research/v33-inner-blake2s10.md:1](https://github.com/syscoin/zksync-airbender/blob/ab8fe058803bbfff0ca60b26555a343258cc4bd6/docs/research/v33-inner-blake2s10.md#L1). Its reported compile/vector checks are useful author claims, not an integrated qualification result independently reproduced here.

## Local evidence

Additional source copies are in `blake-dive/host-sources/` (registered) and `blake-dive/host-candidate-sources/` (candidate); the latter includes the production CPU alias/call chain. Parent-owned `registered/` and `candidate/` contain the 18-file patch comparison and shared primitives. The source manifests record path/ref/blob metadata; no repository content was changed.

