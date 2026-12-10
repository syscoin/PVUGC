# R20 proof checkpoint: complete keygen prefix, signing trace underway

This is continuing Lean proof work, not a qualified Yukon submission.

## Checked results

The complete keygen decoder prefix is proved against the actual contest machine: the entry jump plus 7489 decoder instructions return to the original program at 0x1004 with the required registers and complete restored memory. Its axiom audit permits only `propext`, `Classical.choice`, and `Quot.sound`.

The generic loading-state connection now compiles for arbitrary secret keys/messages. It includes exact byte-loader semantics, partial final words, disjoint input memory, and a word/byte packing inverse. The loading axiom audit is clean. Concrete signing data checks remain under `wip/` until compiled.

The larger signing decoder exceeded the local memory budget when every instruction carried the entire 1540-word symbolic map. The revised proof uses 471 small trace blocks, carrying only the words each block touches. The generic composition and coverage proofs connect those blocks to the full machine state for arbitrary untouched memory. At least 16384 signing instructions are checked; per-batch status receipts record further progress.

The existing program-proof dependencies and the changed-image replay are still building with three workers and memory monitoring. A transitive submission-closure estimate is 973 entries before the new decoder/loading modules; final packaging will consolidate helpers and check the 1000-entry limit.

## Remaining qualification work

Finish the signing trace and final memory restoration; complete concrete loader/initial-state integration; compile the replay endpoints and complete `Solution`; run the full certificate axiom/policy checks; then refresh the official leaderboard and submit an actual qualifying improvement through the normal workflow.

The dimensions S=2760, A=27859, C=552000 remain experimental and unqualified. This checkpoint is on the research branch; no official upstream acceptance is claimed.

## Provenance

R19 bytes: syscoin/PVUGC `7e2fd1b4e5203ae1da925af2038356bd8a3f541e`. Upstream proof/code basis: Layr-Labs/shrincs.golf `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`. Exact Lean: 4.33.1, compiler commit `819816b2e0a3bf405af45ae5c7af2491d8f5bee6`. Project pins and trusted files remain unchanged. `SOURCE-MANIFEST.json` records source hashes; evidence files distinguish completed checks from active work.
