# Public #809 common-proof prebuild — prepared, not dispatched

This job compiles public proof components only. It is not a full candidate build, an allowed-axiom certificate audit, an isolated comparator run, or an official acceptance. It contains no private VM engine source and receives no Yukon credential.

## Concrete source and work partition

The source is exactly Layr-Labs/shrincs.golf commit `54398711633e6cc4ed9c821c6c32f5474100f076` (#809). `ShrincsGolfCandidate.Match.TopP` has 774 candidate modules. The authentic import-closed seed has 150 already built modules, leaving 624 targets in topological order. The 27 modules also needed by the active local 128-module guest closure are all seeded; its 101 guest-only modules are excluded. The optional `strict9` partition is retained for diagnostic recovery and is import-closed relative to the same seed.

R43 has been cancelled through the normal GitHub controls. A separate trusted metadata-only step performs a fresh read of the fixed GitHub API URL for run 48669512933 using the automatic GitHub Actions token with actions:read. It checks the exact run ID, repository and head commit and saves only the expected public status fields. That process exits before compiler preparation. The compiler receives the public JSON and its hash/time receipt, never the token, and refuses to build while the observed run remains active. This replaces an actual unauthenticated HTTP403 rate-limit failure without weakening the retirement gate. The archived R43 sources and outputs do not establish a reusable candidate cache. Root preserved its empty verifier logs and terminal status independently.

## Source credits and redistribution notices

The exact source snapshot is [GumbiiDigital's public #809 submission](https://github.com/Layr-Labs/shrincs.golf/pull/809), commit `54398711633e6cc4ed9c821c6c32f5474100f076`. Its unchanged proof components and genuine compiled artifacts are reused with their original source headers. This prebuild claims no authorship of those components.

The inherited source lineage includes [yukonautominer #804](https://github.com/Layr-Labs/shrincs.golf/pull/804), [altantosun #790](https://github.com/Layr-Labs/shrincs.golf/pull/790), [GumbiiDigital #798](https://github.com/Layr-Labs/shrincs.golf/pull/798), [prasincs #789](https://github.com/Layr-Labs/shrincs.golf/pull/789), and abhay's [#775](https://github.com/Layr-Labs/shrincs.golf/pull/775) and [#749](https://github.com/Layr-Labs/shrincs.golf/pull/749). These credits identify the publicly documented source chain; they do not attribute every declaration to a single author or claim any unobserved official acceptance.

Exact copies of upstream `LICENSE` (Apache-2.0) and `THIRD_PARTY_NOTICES.md` from that pinned #809 commit accompany this package, every exported component delta archive, and its outer checkpoint artifact. The upstream notices record VCVio, riscv-zkvm and the SPHINCS proof lineage from leanEthereum/leanMultisig through sig.golf. Dependency revisions remain in the original `lake-manifest.json`, and upstream dependency licenses remain in their repositories. No source header, seed archive member, original trace byte, or executable image is altered by this packaging addition.

## Workflow and cache

`yukon-public-common.yml` is prepared for `.github/workflows/yukon-public-common.yml` on the existing `ci/yukon-r42-verify-20261210` branch. Only this new workflow path and `research/yukon-stateless/ci/r50-common/**` trigger it, so the obsolete R42 verification workflow is not retriggered. A standard `ubuntu-26.04` runner is used with a 360-minute job limit; the compiler work budget is 300 minutes.

The branch choice is deliberate: the genuine R42 cache `yukon-trusted-ubuntu26-x64-3b7c5ade-lean4331-v1` was saved on that branch before candidate evaluation. It is 3,568,972,053 bytes and contains trusted dependencies/toolchain/tools only. The restore action fails quickly on a miss; this plan does not silently rebuild that cache or assume that sibling branches can restore it.

The selected trusted source is `4ec66126dec5d108f3a2cd3862802d3bc6b7131d`. All 37 non-submission files are pinned in `TRUSTED-MANIFEST.json`, and its 15 dependency commits plus the original Lake configuration are checked. The earlier 3b7c5ade trusted tree has the same non-submission root entries. The pinned Lean and Lake binary hashes and all 98 direct external import-object hashes are checked before candidate evaluation. A complete before/after inventory distinguishes absent files from unequal existing hashes. Any unequal existing object stops immediately without an overwrite. Only absent pinned external prerequisites are built through normal Lake under the same single-worker/resource guard, with actual logs retained; every resulting hash must then equal the recorded boundary. No source or options are changed and no trace is rewritten by the preparer.

The unchanged `verifier/check_submission.py` runs on the complete exact public #809 submission before objects are installed or candidate code is evaluated. The local source-only rehearsal passed with 998 entries, 16,091,523 source bytes, no policy errors, and the original S2758/A19816/C551600 claim.

## Authentic seed and transport

The original seed archive is `public809-topP-seed150.tar.zst`, 61,018,803 bytes, SHA256 `2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c`. Its 1,204 members were independently decompressed and verified, including 1,050 genuine normal-Lake outputs, exact public sources, original non-synthetic traces, configs, and an import-boundary manifest. No traces were fabricated or rewritten.

Normal Git read works, but the noninteractive push dry-run returned `fatal: unable to get password from user`. No credential was requested and no ref was changed. The approved alternative is detached public GitHub blob chunks. `SEED-CHUNKS.json` lists ordered 524,288-byte chunks with byte counts, offsets, SHA256 and exact Git blob IDs. The runner verifies every chunk and the joined whole archive before using it. Root owns review, tree/commit creation and publication; detached blob upload alone does not start the job.

The workflow package consists of this reviewed runner/YAML and metadata reader, `CLOSURE-809.json`, `SEED-MANIFEST.json`, `EXTERNAL-IMPORTS.json`, `TRUSTED-MANIFEST.json`, `strict9.json`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, this attribution plan, the completed `SEED-CHUNKS.json`, and its `seed-chunks/` files. The large original archive need not be committed alongside the chunks.

The first two preparation failures and their exact logs are preserved separately: a Lean-quoted package directory spelling, then an unauthenticated GitHub metadata rate limit. Both fixes retained their original checks. The third run passed the metadata, source-policy and all 117 chunk checks, then stopped before installing candidate seeds at the strict external-object gate for `VCVio.EvalDist.Expectation`. Stock setup omits that candidate-only external prerequisite. An earlier genuine normal-Lake build took 9.011 seconds and reproduced all eight historical artifact hashes; this evidence motivates the bounded missing-prerequisite build, not acceptance of an absent or unequal object. An isolated source/artifact-only preflight checked all remaining filesystem stages, 98 external hashes, 1,204 archive members and 1,050 original seed artifacts. A separately bounded normal-Lake no-build attempt reached its 55-second wall cap without a Lake error or candidate compiler and left all1,050 seed artifacts,774 sources and eight config artifacts unchanged. That bounded stop is not a pass. Root retained the hosted workflow's full600-second normal-Lake no-build gate before any candidate compilation; the optional local preparer check does not add a new qualification requirement or require a duplicate local run.

## Execution and recovery

`run_public_common.py prepare` installs only the pinned public common source closure and exact seed artifacts into the unchanged trusted Lake project. Original traces must pass normal `lake --rehash --no-build build` for all 150 seed modules, with all 1,050 output hashes unchanged afterward. Only then can compilation start.

Each batch builds a single ready target at a time on one CPU with `LEAN_NUM_THREADS=1`, no credential environment, a 1,536 MiB MemAvailable floor, a 512 MiB disk floor, and an owned process-group stop. More than one live Lean worker stops the batch. Original configs, dependency revisions, trusted files and all 774 candidate source hashes are rechecked. A module has a 30-minute limit; batches yield between modules after 10 minutes, preserving real completed outputs even if a later module fails or reaches a resource guard. A stopped module is never automatically retried.

Every checkpoint exports only newly completed modules with original `.olean`, `.ilean`, `.trace`, `.c` and hash sidecars, source/import/artifact SHA256s, actual commands, exit/resource receipts and logs. Archives are uploaded after every bounded batch with 14-day retention. A checkpoint is acknowledged only after a successful upload; failed uploads remain eligible for the next checkpoint, so their completed modules are not silently dropped. The last successful target must be `ShrincsGolfCandidate.Match.TopP`, followed by a final normal-Lake `--rehash --no-build` validation of that exact target. In strict9 mode only those nine targets are validated. The final job status clearly fails if the requested target set is incomplete while retaining partial evidence.

Root's final candidate remains a separate coherent source freeze and must still rebuild its bundled module and complete Solution, inspect allowed axioms, pass source policy, and pass the official comparator. Reuse of these outputs must validate every compiler/source/import/artifact identity and allow normal Lake to rebuild changed dependencies. This prebuild does not bypass any final gate.

## Local preparation checks already executed

- Python parser/bytecode syntax check passed for the runner.
- YAML parsed successfully with 130 concrete steps.
- Both full624 and strict9 target orders were checked against the exact import DAG.
- The complete original public #809 source policy passed.
- The genuine seed and all archive members passed independent hash checks.
- No new Lean compiler, GitHub workflow, official upload, or remote ref was started by this preparation.
