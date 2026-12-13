# Pali #1653 follow-up: reviewed-SDK admission fixed

Reviewed on 10 December 2026. Final head and checks observation: **09:40:00 Vancouver / 17:40:00 UTC**.

## Decision

**W1 is fixed at `091bf3c511d8e87abcf203b63d5ebede55eb5363`.** All three reviewed-SDK bootstrap jobs now execute and succeed. The same-repository gate, SDK pin and artifact-integrity path are preserved. The wallet remains a draft: newly unblocked downstream CI now reaches a real TypeScript build failure, and native/mobile qualification is still incomplete.

This conclusion supersedes W1's unresolved status at the previously reviewed `22ffaf4880767484026ab55ca3bb4492e04cbec8`. It does not erase that historical failure or qualify the full application.

## Exact delta

The new head is one commit ahead of the previous reviewed head, with no divergence. The PR base remains `b49bf5b3671ed27ec41b5d88e14ce0f417ad8242`. Only three files change, each adding the same branch to its reviewed-SDK condition:

- `.github/workflows/main.yml`
- `.github/workflows/mobile.yml`
- `.github/workflows/mobile-native-qualification.yml`

The newly admitted branch is `codex/v33-frame-account-cleanup-review`, within the existing same-repository condition. There are no changes to product source, tests, packages, locks, WASM, the reusable SDK workflow or the artifact installation action. I fetched and independently Git-blob-verified all three complete workflow files and compared them with the previously verified source snapshots. [Exact commit](https://github.com/syscoin/pali-wallet/commit/091bf3c511d8e87abcf203b63d5ebede55eb5363).

The current-head bootstrap controls are all successful:

| Workflow | Exact successful job |
|---|---|
| Extension | [149357363523](https://github.com/syscoin/pali-wallet/actions/runs/48603908858/job/149357363523) |
| Mobile | [149357363570](https://github.com/syscoin/pali-wallet/actions/runs/48603909006/job/149357363570) |
| Native qualification | [149357363450](https://github.com/syscoin/pali-wallet/actions/runs/48603909274/job/149357363450) |

The inspected extension bootstrap log checks out the existing SDK pin `b3a7caf3a5408ee4a5050567ff547cea1a45c253` and successfully publishes the reviewed artifact. The downstream extension log installs the artifact and gets past the former registry-resolution failure.

## W3: the now-reachable extension type check fails

**Priority: P2, build/qualification defect; high confidence.** This was already present in the unchanged application source at the previous head. It is newly exposed by repairing the workflow admission, not introduced by the three-line CI fix.

The [current-head `yarn test-all` job](https://github.com/syscoin/pali-wallet/actions/runs/48603908858/job/149358352354) reaches `tsc --pretty --noEmit` and reports **154 errors in six files**, then exits before the subsequent `yarn test-all` command. These errors should not be represented as 154 independent defects; 148 are in MainController and many cascade through retained legacy paths.

A small, independently source-confirmed example is the stale page barrel export:

```ts
export * from './SmartAccount';
```

It remains at [source/pages/index.ts line 9](https://github.com/syscoin/pali-wallet/blob/091bf3c511d8e87abcf203b63d5ebede55eb5363/source/pages/index.ts#L9), while the cleanup removed the SmartAccount page module. A fresh directory listing at the new immutable ref confirms the module is absent, and TypeScript reports TS2307 for that export. Additional logged categories include numeric `signatureBytes` assigned to the string-valued preview `Summary`, retained SmartAccount/controller references and two BigInt literals under the existing lower-than-ES2020 target.

**Disposition:** complete the cleanup and its type/test integration, including the stale barrel export, then rerun the real dependency-resolved type check and downstream tests. Keep the explicit native-Frame/public-signing restrictions while fixing compilation. The observed build errors do not establish a fund-theft or signing-authority bypass.

## Other current checks

At the final observation, the new head had **23 check runs: 10 successful, 12 failed, and one in progress**. All three SDK jobs are among the successes. The remaining in-progress job is the iOS qualification build. This is an observation timestamp, not a claim about eventual completion.

Selected failures were inspected:

- The [mobile types/behavior/native-bundles job](https://github.com/syscoin/pali-wallet/actions/runs/48603909006/job/149358125461) installs packages successfully but stops at the moderate-level npm audit gate: four low and four moderate reports. Exploitability through wallet runtime paths was not established by this delta review.
- The [Android native qualification job](https://github.com/syscoin/pali-wallet/actions/runs/48603909274/job/149358142715) records 321 passing host tests and two skips, then fails resolving `org.gradle.toolchains.foojay-resolver-convention` 1.0.0 while configuring the native build. This is not a successful Android custody/cold-restart run. The review did not establish whether that plugin-resolution failure is transient or a persistent repository/configuration problem.

The current run also has successful recovery-interoperability and several mobile-browser checks. Other failed browser/visual jobs were not fully diagnosed in this delta pass. There is no basis for replacing the existing public-payment or physical-device qualification gaps with a green overall status.

## Does the 31-case local Frame result carry forward?

**Yes, as inherited evidence for identical runtime/test files, with exactly the original limitations.** The entire delta consists of three workflow condition changes. The runtime sources, test inputs, WASM bytes and package pins used by the focused harness are unchanged. A repeat of those same local tests would not test GitHub's workflow selection or artifact path; the successful current-head SDK jobs are the relevant new controls.

I did not rerun the 31-case suite or claim a new local execution at this head. Its earlier 31/31 result remains valid for the identical files: actual pinned WASM; official pinned Ethers via an import shim; only the disposable slot-journal Noble hash/hex imports replaced by equivalent Node helpers; tank RPC/credit/receipt observations mocked. It remains a focused Frame result, not a controller, full application, native-device, real tank, or public 5757 integration result. [Original validation method](VALIDATION.md).

The new workflow-only commit changes no funding semantics, state-gas budgets, private custody capability, recovery rule or public release gate. Those earlier review conclusions remain unchanged.

## Provenance

The `delta-091bf3c/` evidence directory contains the compare/commit metadata, three verified workflow sources plus the verified page-barrel source, a reconstructed exact workflow diff, selected public CI logs/excerpts, the final PR/check snapshot and SHA-256/Git-blob manifest. [Manifest](delta-091bf3c/provenance.json), [final observation](delta-091bf3c/final-recheck.json), [verified workflow delta](delta-091bf3c/verified-workflow-delta.patch).

No product code, workflow, branch, PR comment, or live wallet state was changed by this review.
