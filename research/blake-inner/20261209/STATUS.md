# BLAKE circuit/prover review — completed source audit

See [REPORT.md](REPORT.md), [findings.json](findings.json), and [checkpoint.json](checkpoint.json) for final results. The candidate remains unqualified. Two profile-binding defects are confirmed at PR20 head ab8fe058803bbfff0ca60b26555a343258cc4bd6. The proposed patch is uncompiled and was not applied to the PR. The independent arithmetic check passed 45,396 cases; no Rust/CUDA/circuit/full-proof execution was performed.

## Earlier in-progress checkpoint

# BLAKE circuit/prover review — active checkpoint

User request: deep dive on BLAKE usage in the circuit and prover, following discussion of seven versus ten rounds and IACR ePrint 2014/1012.

## Exact snapshots

- Registered V33 reference: syscoin/zksync-airbender PR18, 9b9a63d83013eff102d9f4a3fb264c9cf9633067.
- New ten-round candidate: PR20, ab8fe058803bbfff0ca60b26555a343258cc4bd6. This is an unqualified draft; current checked-in guests and setup/fixture data are seven-round references.

## Confirmed source findings so far

1. Inner Merkle commitments, Fiat–Shamir, PoW, and recursion identities use reduced BLAKE2s in the registered reference. The transcript can use the previous seed directly as its chaining value; a fixed-IV-only dismissal of the paper would be incomplete.
2. The existing BLAKE delegation circuit supports seven and ten rounds under one circuit ID. One delegated compression creates seven or ten round rows. Ten adds three delegation rows and corresponding machine instructions, not a new ten-round circuit row.
3. PR20 has a concrete propagation blocker: DefaultTreeConstructor omits the const-generic round argument, whose default remains true/seven. The CPU execution prover uses that alias for setup, memory and proof commitments, while its explicitly selected transcript and verifier/GPU paths use ten. This is a source-level profile mismatch, not a demonstrated proof forgery.
4. Terminal L1 uses a Keccak/Proth120 proof around execution of the inner verifier. Its security and exact truncation/configuration are being checked separately; outer hashing cannot independently repair false inner acceptance.

## Work remaining

- Finish the exact call-site inventory and assess any additional implicit seven-round defaults in PR20.
- Document circuit/runtime constraints, reachable input control, domain framing and reduced-round attack applicability.
- Check native compression arithmetic against independent vectors; distinguish this from unexecuted Rust/CUDA/end-to-end proof tests.
- Finish trace/chunk/cost-model and recursive artifact migration requirements.
- Save final report, source manifests, executable checks and precise next steps on this branch. Do not modify production release pins or assert qualification.

This checkpoint preserves an ongoing review. Read the subsequent REPORT.md when present. The 2014 paper is evidence of internal permutation structure; no application-level collision or proof forgery has been established by this review.

