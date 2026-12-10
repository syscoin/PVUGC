# R20: R19 Lean qualification in progress

Updated: 2026-12-10T02:38:32.127885+00:00.

The candidate remains **unqualified**: no complete Solution certificate or official verifier receipt exists yet.

Both concrete startup decoders are kernel checked: key generation takes 7489 instructions/cycles and signing takes 60271 before the entry jump. The generic entry-jump adapters add one step each. Signing trace batches checked at this snapshot: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]. The final signing theorem proves exact restoration of all target values, cleared scratch, registers, and arbitrary untouched memory. See DECODER_PROOF_REPORT.md for checked theorem statements and measured compiler results.

The byte-loader bridge, word packing, zero-prefix elimination, packed-data splits, partial final-word padding, table-key uniqueness, all four concrete keygen/sign memory checks, and all six full loading-state equalities are kernel checked. The loading theorems quantify over arbitrary key and message inputs. The complete certificate source is drafted; actual-image adapters and full program/certificate compilation remain in progress. Individual source status is recorded in SOURCE-MANIFEST.json and checked against receipt source hashes where recorded. Legacy receipts without compile-time source hashes are labeled explicitly. Work-in-progress modules must not be treated as checked proofs.

The unchanged upstream cryptographic proofs and replayed keygen/sign continuations are building under the pinned Lean 4.33.1 compiler. The replay images have compiled. Removing unused security imports from the runtime wrappers reduced the early runtime closure by 644 modules; the final certificate still includes the required full security proof. The decoder, loading, and generic transport axiom audits use only propext, Classical.choice, and Quot.sound. The full submitted certificate still needs its own transitive audit.

Claim to qualify: S=2760, A=27859, C=552000. Compared with pinned upstream 3b7c5ade (A=31804), this saves 3945 image bytes. This is a projected improvement, not an official leaderboard result. The leaderboard must be refreshed before submission.

Remaining: compile the actual-image adapters, replay continuations, and complete certificate; compile and audit the exact consolidated source package; then use the normal upstream hosted verifier. The current staging draft passes the submission source-policy limits, but has not yet passed its full certificate build. The Yukon CLI is installed but has no authenticated session; that is an access requirement for the final submission, not a proof limitation.
