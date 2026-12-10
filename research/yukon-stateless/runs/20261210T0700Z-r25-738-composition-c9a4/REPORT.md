# R25: combine the accepted key generator with the smaller signer and verifier

**Claim: S=2760, A=23356, C=552000. The complete combined certificate is still being checked.**

This candidate is based on accepted upstream #738 at 8ff2aff450a5394148651e617c124ec061a68ff8. The latest observed official record is S=2760, A=23394, C=552000, score 185220488034, confirmed by its [accepting receipt](https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885). The new candidate's exact image lengths total 23,356 bytes, a claimed 38-byte program improvement at the same signature size. Recheck the live record before submission.

The candidate uses five unchanged keygen modules from that accepted result. Its keygen machine bytes exactly match #738: 4,724 code bytes plus 250 data bytes. Its signer and verifier machine bytes exactly match the earlier R25 candidate: 12,391 and 5,991 bytes. All cross-image shared instruction lists and raw table values match. The source/image comparison is reproducible from comparison/analyze_hybrid.py and its exact-hash receipt. These source checks establish the byte composition; they do not replace a combined Lean certificate.

Our prefix-dictionary encoding contributes two program bytes. The remaining savings are inherited from upstream authors. The new keygen is 62 bytes smaller than R25's previous keygen; R25's signer and verifier together are 38 bytes smaller than #738's. The complete attribution and exact source lineage are in [candidate/README.md](candidate/README.md) and the prepared upstream note.

The source identity is 91796ded4b7c74e4ec844a21978e257e47809cdb6a2a51aef667bf223b5eb44c, with 982 regular files. Reconstruction from the exact accepted base, frozen source overrides and the recorded deletion must reproduce every published source hash. The original source-policy checker remains unchanged. Historical source packages and proof receipts retain their original identities.

The bounded PairEJ3 theorem, its component axiom audit and genuine selected-source Lake rebuild are already recorded in [the preceding R25 checkpoint](../20261210T0407Z-r25-lean-745-c9a4/REPORT.md). Four explicit Mathlib.Data.List.GetD consumer imports passed pinned Lean with all existing proof bodies unchanged and are included here. Their isolated receipts are preserved. The larger PairEJ2 calculation still needs bounded prefix staging; an owner-pair-only split hit the RAM guard and is not a completed proof.

The new keygen and four import changes affect dependent Lean modules. Exact source continuity is recorded in candidate/source-continuity.json. The previous startup pass receipts must not be relabeled as new executions. Normal Lake hash checks will rebuild affected dependencies; the final Solution compile and all-five-export axiom audit remain mandatory.

The exact selected-source startup/runtime group passed normal pinned Lake in 186.654 seconds, with 5797 MiB minimum available RAM. Its eleven requested targets cover the three images, keygen decoder and initialization, both startup callers and the four import consumers. Exact source and artifact hashes are in evidence/retarget738-runtime-success.json. This group pass is separate from the complete security certificate.

The independent GitHub workflow's request and observation, when included, carry their own exact source identity. A queued job is not a verification pass. Full local certificate checking, the isolated stock verifier, and official Yukon acceptance are separate milestones. No official acceptance or upstream upload is claimed by this checkpoint.
