# R29 — correct R28's finite proof witness; portability to a pending shorter signature

Verified promoted #738 remains S2760/A23394/C552000, score185220488034 at 1e5f5e8f3eac62d4918bf671e7ca9849e4ca808e. [Accepting receipt](https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885). Re-read the official rules and open submission comments; no better official score in the checked set. #760 claims S2759/A23538 and reports a successful local comparator, but its official GitHub comment only dispatches the benchmark. Do not treat its claim as acceptance.

## Actual defect and repair

The prior R28 unchecked `KgDec.lean` offset witness has an erroneous **253 at index 93** instead of 250. The list therefore decreases 253→251. The exact finite model rejects dwords 92 and 93, so `dwOk_all` cannot pass on that draft. Corrected only that offset in a new isolated WIP copy, preserving the historical draft. The repaired list exactly matches the R28 emulator-recorded 97 offsets. All 96 finite word conditions (strict continuation, terminal, value, in-place and exit guard) pass independent exact 64-bit arithmetic. The total loop has 2017 steps, with 2020 total startup steps, matching R28's concrete replay. No executable changes or new size claim. The corrected theorem remains kernel-unchecked. Evidence: finite-offset-check.json; reproduction script check.mjs. The finite checks in this run were executed in JS, not in Lean.

## Shorter-signature portability

Pinned pending #760 head ad21d767d952f3516cf1c06f61d4930d0ef12820. Its first 17 keygen words exactly match #738's decoder and it differs in precisely three of 96 target words (indices 6–8). Re-encoded just those words using R28's fixed signed-digit profile. All 96 word conditions pass, retaining 244 physical / 253 logical bytes, nine implicit zeros, 0xffff00 aligned data base, 2020 calculated startup steps. Its claimed 250-byte embedded keygen could lose six bytes (conditional A23532/score185153379308). This is a future transfer experiment only: no complete image replay or new caller proof, no full solution, no official qualification. Preserve jerryfane/abhay and all inherited credit. Reproduce using adapt760.mjs and the R28 decoder-screen.json. No parameter sweep beyond the fixed-profile check.

## Ownership and blockers

Selected 91796… accepted-738 composition A23356 unchanged. Last remote heartbeat 07:18:40 UTC; cannot access /workspace/scratch/208b9feaa22d/yukon-proof in this execution, and GitHub DNS from shell fails. No local Lean/Lake/Yukon on this host. Do not infer the other compiler has stopped from that. The queued independent CI job 48485951887 targets superseded 43c6… and remains pending; no full certificate. No duplicate compiler or CI launch, no upstream upload, no new acceptance. Yukon sign-in absent per last checkpoint and upstream connector previously denied write. Final proof and audit must be checked before formal submission.

Next: keep active qualification; R28 repair is ready for component checking if selected. If #760 becomes verified, retarget only after exact current floor and source recheck. 
