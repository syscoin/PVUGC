# R50 checkpoint — actual component passes and one caller-cost repair

Observed at 2026-12-11T10:39:30.819621Z. This is a research checkpoint. The candidate has no complete Solution certificate, no new upstream submission, and no accepting receipt.

## Candidate and live reference

Accepted/promoted [#809](https://github.com/Layr-Labs/shrincs.golf/pull/809#issuecomment-7616439126) is S2758/A19816/C551600, score185086266728, exact source54398711633e6cc4ed9c821c6c32f5474100f076 and promoted37d62fe56ff01637edbed77731c43916ed240058. The latest recorded live read at10:24UTC left that reference unchanged; #813 was pending. All18 non-submission root entries match the pinned trusted source.

The frozen R50 claim remains S2758/A19300/C551600, score185086266212: keygen3346, signer10912, verifier5042. Its516-byte claimed improvement is entirely ours relative to #809:508 keygen bytes plus8 fold bytes. There is no signature-size reduction and no executable rebase in this checkpoint.

## Genuine progress and the actual blocker

VM2 Ordinary v2 passed in11.023seconds and its conditional Simulation passed in5.023seconds. The four checked transport bridges are TraceSimRun, PeerSafetyBridge, PeerTraceBridge and VmKeygenTransport. The current inventory records85 checked VM2 components plus14 compatible inputs; that inventory is separate from the101-module final closure. The complete original guest instantiation and final Solution remain pending.

The noticed normal-Lake guest v3 has now completed with exit1 in1666.27seconds, with minimum available memory7323MiB. The three earlier source relocation repairs genuinely passed: TreeLeafFieldPoly90seconds, TreeLeafFieldCoef102seconds and SrFrameSG260seconds. TreeLeafFieldDiv102seconds, TreeLeafFieldPrf96seconds, TreeLeafFieldRun87seconds and SrFrameKG110seconds also passed. The final log SHA256 is `cf89890d0a89e6c57158ea6497456cd453ca10e3916542186154ed4347fe64f1`; its before/after source manifest is unchanged.

The remaining recorded error is TreeLeafChain: the inherited local predicate says45, while the selected compact fold has a45-cycle absorbing branch plus its caller instruction, requiring46. The failed module emitted no object or trace. This is a real source-proof mismatch, not a timeout or resource stop.

The reviewed repair changes exactly three files. TreeLeafChain and TreeLeaf become byte-exact accepted809 sources. KeygenTree retains the peer SafeSimRun/SafeSteps extensions while restoring three caller-cost literals and adding a trailing attribution notice. The local Rt definition changes45 to46; the exported41100/48500 and41000/46600 budgets and the tree resource bounds remain unchanged. No image, query program, fold implementation or safety premise changes. The immutable patch passed read-only `git apply --check`, but it is uncompiled and not adopted. Patch SHA256 `473598504a8a07b9a8f357a9468e2964204c10fc26399d8d1dac49fde98f12ef`; manifest SHA256 `14a1a1049d66702a5414abe95a20770dbb46c5d3b32a528f6fbe7f2300ba767f`. A coherent source-provenance/notice recipe and an actual normal-Lake rebuild are still required.

## Fresh packaging and next exact queues

The separate fresh source snapshot `d94d80fbc350cf6bbfde23aad7b2e81db11e3ab7d86b9163c2291b0fc5e5ef7a` passed the unchanged official source policy:989 regular files,1000 entries,17,041,657source bytes. Its101-module bundle is850,945bytes, SHA256 `058591afaa77c9b84c99501f1a706bdd59b17eee1c1d80440b5ac0d8389597b3`. Exact literal image extraction reproduced3346/10912/5042. This snapshot predates the caller-cost repair; it is preserved as a historical source-policy pass, not a qualified candidate.

The dependency-accurate held plan has62 native modules, then six public unlockers whose77 external candidate prerequisites are already represented by63 seed and14 staged-delta modules, then45 more native modules. Six final leaves still depend on the whole public security closure and the final bundle. All queues are source-only; they need fresh source pins after the cost repair. No extra CI job was launched.

The mandatory pre-upload gates remain the exact full Solution build, all five exported types and allowed-axiom audit, unchanged source policy, and fresh live-record/source-image comparison. A full local isolated comparator run is not a new pre-upload requirement when the authorized hosted route performs official verification. A useful VM2 memory diagnostic does not establish official acceptance.

## Public proof checkpoint and publication

[The unchanged public-common job](https://github.com/syscoin/PVUGC/actions/runs/48750398977) remains active at workflow headff3563d3fddf2fe77517b14acccb3917fb824921. Six single-download deltas have passed strict source/import/artifact/original-trace validation:173 new modules plus150 original seeds, zero blocked,451 remaining. The latest staged manifest SHA256 is `ebddf9f26aeb7c3a9cd7821e3679dcb996ea30f73685e0b79f021d174aa399fd`. Checkpoints07/08 are uploaded but have not been staged here. Batch09 was observed active since10:31:44UTC. No unvalidated artifact is called reusable, and no artifact has been relabeled as a whole certificate.

This update is based on the independently read research head `ed9309dd5cecaf088cc3e1ec28837c2818e751ff`. Only the R50 checkpoint object and R50 status section are updated; all concurrent non-R50 JSON values and all other status sections are preserved. Publication uses an expected-head non-forced ref update and independent remote verification. No private recovery identifiers, credentials or new implementation source are included.
