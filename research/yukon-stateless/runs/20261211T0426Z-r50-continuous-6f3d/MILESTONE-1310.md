# R50 checkpoint — 2026-12-11 13:06 UTC

The exact candidate source now includes the genuinely checked two-literal VfBoot repair. Its source-tree SHA256 is `ae01d0ccdd77034c62776ee4bdcecff4061608dc99034d3968ddb94dac895926`; the old60fa snapshot is preserved. All image-defining and selection sources are byte-identical, retaining S2758/A19300/C551600 and3346/10912/5042 image bytes. The unchanged source-policy checker actually passed the new snapshot in3.548 seconds:989 regular files,1000 policy entries and17,042,264 source bytes. Full Solution and the five-export audit are still pending.

VfBoot passed local normal Lake in138.137 seconds; the targeted SgGen/SignBoot startup build also passed in293.638 seconds, with5782MiB minimum available RAM. These are component proofs. The three native modules from the previous corrected job remain genuine and adopted.

The source-only native continuation was published at commit865e888c31152c1c53aaf9068a9ed60b20e48e23 and ran as [48788098950](https://github.com/syscoin/PVUGC/actions/runs/48788098950), attempt1/job149993606441. It has already failed before any candidate compiler: the common-input metadata preparer rejected `LOCAL_FROZEN_MANIFEST_CHANGED`. The actual failure is preserved and a narrow consistency repair is being prepared. No proof result is attributed to this failed run, and the checked component sources/objects are unaffected. This is separate from the earlier missing-workflow setup failure and the genuinely diagnosed VfBoot proof failure.

Public common checkpoints20/21 have passed strict staging, owner adoption and normal pinned Lake replay in24.074 seconds. The total is425 new modules plus150 genuine seeds:575 ready and199 remaining. No original source, artifact or trace byte was rewritten.

## Refreshed frontier

At the13:05UTC read, master is still41ca6b6c3d415ea5b0849ecc56e4e9dce9b48b84 and its claim still records accepted/promoted [#813](https://github.com/Layr-Labs/shrincs.golf/pull/813#issuecomment-7619525679), S2758/A19332/C551600, score185086266244. The live rules are byte-identical to the pinned trusted copy, SHA256 `f8dd0d211a24b7d78c054f8b78db6b48179e19155557ebf7a19c48be25cfe89c`. Pending#814 A19034 and#815 A19030 still have only dispatch comments; new pending#816 claims A19320 and also has only a dispatch comment. No pending result is called accepted.

The selected A19300 claim remains32 bytes below the verified record. Our own contribution remains516 program bytes versus pristine#809 (508 keygen +8 fold), with no signature reduction. These two comparisons are not added together. No image rebase was made.

## Two new completed signature experiments

The position/load allocation experiment combined the earlier35-field/663552-build topology with new position probabilities. It evaluated11,523 factorized rational profiles and produced exact supporting-line lower bounds over every normalized position distribution. Even this unconstrained relaxation leaves the raw same-position direct q2 tuple charge0.042595 bits above the old charge; q3/q4 remain0.924290/1.619375 bits above. The full exact rational certificate and a standalone verifier are included here. This is not the full binomial/adaptive security bill or an impossibility theorem for a changed topology.

The second experiment keeps all12 middle rounds, replacing one three-field round by a two-field antichain and jointly assigning512/1024/2048 owners with compensating narrow neighbors. All90 profiles failed the measured q1/q2 comparison. The best has middle build647168 and conditional S2742, but q2 is2.927 bits worse for initial owner count16; the other position classes and q3/q4 also lose. An independent explicit-mask implementation checked1104 local cases. A concrete four-disclosure witness shows that the depth-two round can make an unopened owner recursively known, so the old small-disclosure/firewall argument cannot be inherited. The witness is a coverage-obligation counterexample, not a complete forgery.

Both new families remain research-only and are stopped before qualification. The previously completed hybrid signer also remains rejected for the material objective:10880 bytes, only32 additional bytes after every assembled cost, despite passing bounded startup and30 owner replays. None of these experiments changes the selected A19300 images or proves a new secure scheme.

## Remaining work and continuity

Complete TopP/KeygenTop, native sign/verify closure, final keygen leaves, rebuilt bundle/Solution and the exact five-export type/allowed-axiom audit remain required before the authorized normal upstream submission. No complete certificate, new competition upload or official acceptance exists. Official comparator/isolation verification follows through the hosted submission route after the required local gates.

This checkpoint starts from current research head `7a5b02e6b9e85edbb6a7d652ec26b7d66de00dde`, preserves every concurrent non-R50 field/section/file, and publishes with an expected-head, force=false update followed by remote readback. All failed receipts and prior source identities remain historical evidence.
