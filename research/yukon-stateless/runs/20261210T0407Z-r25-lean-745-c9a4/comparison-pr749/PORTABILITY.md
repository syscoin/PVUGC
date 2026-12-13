# Bounded portability review of pending PR #749

## Result

There is no direct transplant of the checked R25 119-byte witness or its data-specific theorem. The prefix-dictionary technique still reduces the size within the same token format, but #749 uses a different startup pipeline and has only 50 cycles of source-bound verifier margin. No new candidate was created and no compiler was run.

Exact source: `943c543bac225a5e1a8f6c472a5406c487f87271`, submission `c16efe5f-36e6-43ff-8ba6-28939c4a1215`. It was validating, with no accepted receipt, at the 2026-12-10 04:27:36 UTC status check. This source analysis does not verify its claimed S = 2759, A = 25264, C = 551800 result.

The isolated source snapshot contains 967 regular submission files. Its source-tree SHA-256 is `63a90f09bcb9b0856b665a87a6cfa8bcd71d078528389cece6b9be455b6d8bd2`; the downloaded archive SHA-256 is `921304c518b3279bd468e95d25c691b997541c29b2bccc4b904daaff05563341`. The RISC-V semantics, statement module, toolchain pin, and dependency manifest match the selected trusted contract hashes. `source-manifest.json` records every file hash.

## Table and decoder compatibility

Both versions have 178 words / 1424 bytes at the same ro-table base. However, #749 changes 70 bytes: 50 in the first 824 bytes and 20 in the final 600 bytes. Its table SHA-256 is `9906861c29f6a526ddca6e4bd2b56d90e80e7ccc5c482e326ec1e5e227639a8e`, compared with R25's `90f29a6a889ccba22aefd2018adcbfbdb16d819081c235e93d0a2ea8f1064522`.

The prefix reference that enabled R25 still exists: offsets 734 through 736 are `[8, 9, 8]`. Nevertheless, running the checked 119-byte stream against the new prefix produces 20 wrong tail bytes, first at offset 1282. Its correctness theorem cannot simply be renamed or reused with the new table.

#749 has no `TailLZ`, `RodecQ`, or `MtExpandQ` module. Its verifier uses a 28-word unary `MtExpand`, the 21-word `Rodec` on the first 160 ro words, and an 8-word `NibbleTail` plus one preparation instruction for the final 18 words. Its stored startup payload is 200 + 400 + 72 = 672 bytes, and the startup theorem states 14360 steps/cycles. The 28-word expander serves four weighted tables, so the old single-table Q startup is not a drop-in replacement.

## Bounded encoding calculations

Only the existing TailLZ format and the two already motivated cuts were evaluated. These are data-only Python checks, not Lean proof results or actual modified program scores. Instruction placement and in-place safety have not been established.

| Output region | No initial prefix | Existing prefix available | Loop cost with prefix |
|---|---:|---:|---:|
| Last 600 bytes, cut at word 103 | 121 stored bytes | 120 stored bytes | 3865 |
| Last 144 bytes, cut at word 160 | 38 stored bytes | 35 stored bytes | 949 |

Thus the same prefix idea saves one encoded byte at the 103-word cut, but the new stream is 120 bytes, not the checked R25 stream. A new finite witness and data-specific theorem are required.

Source arithmetic independently reproduces `Rodec`'s 3271-step total and gives 2140 steps for its first 103 words including setup. Replacing the 160-word decoder and nibble tail with that prefix plus a new 600-byte TailLZ costs 2140 + 3866 = 6006, versus the existing 3271 + 1 + 576 = 3848: an increase of 2158 cycles before any new control-flow overhead. Replacing only the 144-byte nibble tail costs 950 versus 577, an increase of 373. Both exceed the current 50-cycle margin. The latter comparison also omits the cost in stored code of replacing nine instructions with seventeen.

The source verifier sum is `130 * 2263 + 58000 + 30000 + 42000 + 110000 + 1700 + 1500 + 14360 = 551750`, under a 551800 cap. A useful port would need additional cycle reduction or a tighter proved bound elsewhere, in addition to startup/data integration. This review did not search for such a change.

## Shared security source impact

Following candidate imports from `Match.TopP` and `Match.SearchP6` gives:

| Quantity | Count |
|---|---:|
| Selected R25 closure | 754 |
| #749 closure | 748 |
| Shared module names | 748 |
| Byte-identical shared sources | 605 |
| Changed shared sources | 143 |
| Changes confined to import lines | 5 |
| Changes in source bodies | 138 |
| Old modules no longer in the closure | 6 |
| New module names in that closure | 0 |

The four known precise-import overrides account for four import-only changes. `S2795.PairLinkA` is the fifth. The six removed closure modules are `S2795.MeanChain`, `MeanRound`, `MeanTab`, `PairLink`, `PathLink`, and `PathReal`.

Body changes include the weighted-codebook parameters, digest encoding, wire codec, load/mean/fire/path certificates, search budgets, and pair/path bounds. The full per-module old/new hashes are recorded in `common-security-comparison.json`. The 605 identical source texts do not imply that their compiled objects remain reusable: imports from changed parameter/proof modules can invalidate dependents.

## Scope and evidence

The selected A23418 sources and active build cache were untouched. The only new material is this isolated source snapshot and its analysis artifacts. No compiler, remote mutation, generated candidate, proof claim, or retarget was initiated.

Primary sources: [PR #749](https://github.com/Layr-Labs/shrincs.golf/pull/749), [Img.lean](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/Img.lean), [VfBoot.lean](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/VfBoot.lean), [Rodec.lean](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/Rodec.lean), and [VerifyTop.lean](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/VerifyTop.lean).
