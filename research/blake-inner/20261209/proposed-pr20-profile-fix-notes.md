# Proposed PR #20 profile fix — uncompiled, nonproduction

Base: `ab8fe058803bbfff0ca60b26555a343258cc4bd6`.

The patch explicitly binds `DefaultTreeConstructor` and all five bare `Blake2sTranscript` proof-generic arguments in `program_prover::{unified,unrolled}` to `USE_REDUCED_BLAKE2_ROUNDS`. It preserves the reusable Merkle-tree and transcript types' generic defaults. No candidate source or remote PR was changed.

Validation: the three input files' Git blob hashes were checked against pinned source manifests, and `git apply --check` followed by `git apply` passed in a temporary subset. After the parent canonicalized the downloaded sources, these checks were repeated directly from the canonical local copies; all three matched the exact pinned Git blobs. No Rust build or runtime/proof test has run. This is a minimal proposed repair of the confirmed omissions, not a claim that every profile-dependent path or artifact is now correct.

## One meaningful runtime regression

Add an integration test, `cpu_inner_profile_roundtrip`, with two stages in the same fixture:

1. Exercise the actual `DefaultTreeConstructor`, using its `ColumnMajorMerkleTreeConstructor<BabyBearField>::build_over_leaf_hashes` API and `PathQueryable::get_cap`, over four predetermined 32-byte leaf digests and cap size one. Leaves are byte sequences `00..1f`, `20..3f`, `40..5f`, `60..7f`; convert each consecutive four bytes into one little-endian u32. Compare the produced root to an independently generated full-round BLAKE2s-256 fixture: hash each pair's 64 bytes with an RFC-compatible independent library, then hash the two resulting 32-byte digests. Do not compute the expectation with Airbender's profile constant or its default tree type. This fails on the original PR's seven-round alias and exercises the real CPU tree implementation. Also check leaf hashing through the constructor API in a follow-up case if its fixture representation is readily available.

2. Run the real CPU `program_prover` entry points on a minimal existing executable fixture that performs non-memory arithmetic, memory access, and a delegation. Parameterize the test over unified and unrolled proving. Generate fresh setup commitments under the selected profile; produce complete proofs through those entry points and verify them with the ten-round verifier built for that fixture. This exercises the actual generic transcript arguments changed by the patch, including delegation proving, rather than testing an unrelated `Blake2sTranscript<false>` instance. The original mixed-profile proofs should fail verification; the repaired pipeline must succeed. Retain a seven-round-build proof fixture and require cryptographic rejection by the ten-round verifier even if off-chain round tags are relabeled. This last check must reach cryptographic verification rather than pass only because a JSON tag differs.

For the stated four-leaf input, Python's independent `hashlib.blake2s` yields root bytes `1affdb93f36e6e18af55a0ddfbd20e514309130dc383a6472fcea1d19748596d`. This reference computation ran; the Airbender runtime test did not.

The tree-root stage gives a small, independent diagnosis for the CPU alias error. The real proof roundtrip is the runtime regression for transcript binding. A test that merely asserts `USE_REDUCED_BLAKE2_ROUNDS == false`, inspects a type constant, or compares two paths using the same default cannot cover the observed bug. The proposed integration test may be expensive; it belongs in an explicitly run proof-profile regression gate, not a misleading fast source-only check.
