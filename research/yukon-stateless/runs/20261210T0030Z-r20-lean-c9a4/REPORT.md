# R20: R19 Lean qualification in progress

Updated: 2026-12-10T01:59:51.605706+00:00.

The candidate remains **unqualified**: no complete Solution certificate or official verifier receipt exists yet.

The actual keygen decoder and its entry jump are kernel checked (7490 instructions/cycles including entry). Signing trace batches checked at this snapshot: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]. The prefix proofs preserve arbitrary untouched memory; the generic loading lemmas quantify over arbitrary key and message inputs.

The byte-loader bridge, word packing, zero-prefix elimination, packed-data splits, partial final-word padding, table-key uniqueness, and all four concrete keygen/sign initial/target memory checks are kernel checked. The complete certificate source is drafted; whole-state and full program/certificate compilation remain in progress. Individual source status is recorded in SOURCE-MANIFEST.json; work-in-progress modules must not be treated as checked proofs.

The unchanged upstream cryptographic proofs and replayed keygen/sign continuations are building under the pinned Lean 4.33.1 compiler. The checked component axiom audits use only propext, Classical.choice, and Quot.sound. The full submitted certificate still needs its own transitive audit.

Claim to qualify: S=2760, A=27859, C=552000. Compared with pinned upstream 3b7c5ade (A=31804), this saves 3945 image bytes. This is a projected improvement, not an official leaderboard result. The leaderboard must be refreshed before submission.

Remaining: finish sign trace/restoration and concrete loading, compile replay and complete certificate, consolidate source to the submission entry limit, audit the final package, then use the normal upstream hosted verifier. The Yukon CLI is installed but has no authenticated session; that is an access requirement for the final submission, not a proof limitation.
