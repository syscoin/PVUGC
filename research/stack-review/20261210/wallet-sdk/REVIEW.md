# Wallet and SDK stack review — 10 December 2026

> Follow-up: Pali #1653 moved to `091bf3c511d8e87abcf203b63d5ebede55eb5363`. W1 is fixed, and the unblocked compiler exposes W3. Read [DELTA-091bf3c.md](DELTA-091bf3c.md) for the current status; this original report records the earlier reviewed head.

## Decision

**Revise Pali #1653 before treating hosted qualification as available.** Its new branch is missing from all three reviewed-SDK admission lists, so the SDK bootstrap skips and clean jobs fall through to unpublished registry packages. Exact-head Actions logs confirm dependency installation fails before the relevant wallet code runs. The focused Frame implementation passed 31 local tests, with the execution qualifications below; those tests do not cure the build integration defect or qualify public zero-SYS payments.

No fund-theft, signature-domain bypass, or compact-slot reuse defect was established in the prioritized paths. That is a bounded result, not approval of all 39 PRs or the full 341-file Pali #1623 foundation. Public payment deployment remains explicitly disabled, and several open branches contain independent fixes that are absent from the latest Frame cleanup branch.

This subreview covers 25 open Pali PRs, nine SDK PRs in **sidhujag/sysweb3**, syscoinjs-lib #26, syscointx-js #23/#24, coinselectsyscoin #3, and dapp-portal #41. `syscoin/sysweb3` has no open PRs. `pr-triage.json` distinguishes focused source review from broader inventory/patch triage.

## Confirmed finding W1: new Frame branch skips its required SDK bootstrap

**Priority: P2; regression/qualification impact: medium; confidence: high. Recommendation: revise.**

Reviewed head: [`syscoin/pali-wallet#1653`, 22ffaf4880767484026ab55ca3bb4492e04cbec8](https://github.com/syscoin/pali-wallet/pull/1653), base `b49bf5b3671ed27ec41b5d88e14ce0f417ad8242`.

The `reviewed-sdk` conditional names the preceding branches through `codex/shrincs-wasm-prefix-cache`, but omits `codex/v33-frame-account-cleanup-review`. The new base is not `codex/p2mr-sentry-wallet` either, so neither admission arm matches. Consumer jobs explicitly run after a skipped SDK job, but install the reviewed artifact only after a successful SDK job. This causes ordinary registry resolution of the unpublished SDK versions in the lockfiles.

Source: [.github/workflows/main.yml](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/.github/workflows/main.yml), [.github/workflows/mobile.yml](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/.github/workflows/mobile.yml), [.github/workflows/mobile-native-qualification.yml](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/.github/workflows/mobile-native-qualification.yml).

Observed failure and control:

- On the reviewed #1653 head, all three `reviewed-sdk` check runs are `skipped`.
- The [extension test job](https://github.com/syscoin/pali-wallet/actions/runs/48597103035/job/149332672994) fails fetching `@sidhujag/sysweb3-keyring` 2.1.25, with a registry 404.
- The [mobile types/behavior/bundles job](https://github.com/syscoin/pali-wallet/actions/runs/48597102944/job/149332672948) fails fetching `@sidhujag/sysweb3-utils` 1.1.284, with a registry 404.
- Its immediate base #1647 is admitted by the whitelist and all three corresponding SDK builds succeeded. Its downstream failures occur later and have separate causes.

The fresh #1653 check set contains 19 failures, three skips, and two successes; the success labels are Vercel preview comments and pre-commit, not wallet integration. Failures should not be presented as 19 independent product defects: this one bootstrap fault fans out across the jobs.

Fix the three workflow admission conditions for the reviewed same-repository branch, retain artifact-integrity verification, and rerun dependency-resolved types, behavior, native and extension gates. Several parallel branches (#1632, #1644 and #1645) also currently show three skipped SDK jobs; their metadata warrants the same admission audit, although this finding's fetched failure logs establish #1653 directly.

## Confirmed finding W2: phrase-default branch introduces a failing formatting gate

**Priority: P3; impact: low; confidence: high. Recommendation: revise.**

Reviewed head: [`Pali#1652`, 59b5a8bce2ac9dafbce08602b59b1bedcb510648](https://github.com/syscoin/pali-wallet/pull/1652).

The new `createP2MRPaymentAccount` rejection at MainController line 7952 violates the required formatter. The [exact-head yarn test-all log](https://github.com/syscoin/pali-wallet/actions/runs/48460475154/job/149198352977) reports one lint error at that new string. The tested frame-wire phase passes; the run stops at lint before the unit-test phase. This is a small concrete merge gate, not a cryptographic finding.

The equivalent #1647 lint phase has zero errors, but then fails its extension translation-bundle check for `mobile.accounts.derivedBody` in PrivateKey.tsx. The separate #1643 branch replaces that key with a shared settings key. That fix is not inherited by the latest Frame branch. Mobile #1652 also stops at its npm audit gate with four low and four moderate dependency reports; no runtime exploitability determination was made from that audit output alone.

## Tank and native-payment boundary

The reviewed wallet helpers preserve the intended distinction between native transfer value, prepaid credit, and a quoted fee source:

- `readFrameTankCredit` requires the locally supplied address/runtime hash, reads `creditOf(payer)` and `totalCredits()` at the same canonical block, and refuses an unavailable or inconsistent pinned runtime.
- `quoteFrameFunding` requires actual SYS for native call value. It takes the whole maximum fee from tank credit if sufficient; otherwise the SYS balance must cover the whole cap after reserving call value. Liquid ERC-20 balance does not count as tank credit.
- `prepare` repeats the funding observation before signing and rejects a change between the reviewed fee source and that observation.
- Receipt lookup verifies the envelope ID, sender, canonical block/index, frame statuses, payer, exact `frameFeePaid`, and consistency with reported gas price. It never substitutes `gasUsed * effectiveGasPrice` for the exact fee, and an unknown asset remains unknown rather than becoming SYS by default.
- The included fee source can differ from the old quote. A prepaid label requires the expected tank address and runtime at the receipt block. Application revert is distinct from completed authorization and owner rotation.

Sources: [nativeFrameFunding.mjs](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/nativeFrameFunding.mjs), [eip8141PrivateRpc.mjs](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/eip8141PrivateRpc.mjs).

**The public 5757 path is not wired.** `pairPinnedZksysFrameRpc` is a generic helper requiring an approved descriptor. It is not in the private custody WeakSet. `preparePrivateWalletFrame`, replacement and exact-retry paths require that private capability; the worker also checks the private 31337 chain domain. The product dispatch rejects the old EVM signing routes, and the private preview is isolated from public Send/injected/WalletConnect dispatch. This is a deliberate draft restriction, not a working native public release. The source documentation is explicit about the missing deployment inputs and qualification.

Source: [privateFrameSigning.ts](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateFrameSigning.ts), [privateNativeFrameProfile.ts](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateNativeFrameProfile.ts), [v33-frame-custody-release.md](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/docs/v33-frame-custody-release.md).

### Cross-stack test gap: wallet tank fixture does not match OS tank state gas

The zero-SYS test supplies a synthetic tank runtime (`0x60006000fd`), mocked credit reads and receipt data. Its paying VERIFY frame has **state gas zero**, and it signs a nonzero tip. The native-gas subreview found OS #31 reserves 201,960 state gas for the tank's two-slot debit, or 302,940 with a distinct priority-fee recipient, within the paying VERIFY frame. Therefore this fixture is not evidence that its exact envelope will execute through OS #31.

There is no active public send regression established here: the existing fixed-budget adapter is explicitly private, it pairs the 31337 RPC only, and no production tank estimate result is consumed by the wallet on this branch. The public helper accepts caller-provided budgets. Classify this as a **known integration/qualification gap**. A real shared fixture must obtain and authorize sufficient per-frame execution/state budgets, then run the exact signed bytes through the actual tank-aware OS and matched server/guest. Merely asserting that a wallet mock accepted the transaction is insufficient.

Source: [eip8141-tank-payment.test.mjs](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/scripts/shrincs-dev/eip8141-tank-payment.test.mjs). No actual tank deployment address or immutable runtime pin was found in the reviewed wallet path; those are required inputs in the release document. The native-gas subreview located the real legacy contract at [server v0.24.4, ZkSysGasTank.sol](https://github.com/syscoin/zksync-os-server/blob/d22deb8a5ba6ab96296a913d34934d6af27b6909/contracts/src/zksys/ZkSysGasTank.sol). Its existence does not supply the missing public wallet deployment pin or an attested live 5757 integration.

## Compact slots, replacement and recovery

The private slot journal hashes the encrypted backup identity, uses a per-wallet rotation cursor, and shares it across RPC views of that private seed. The extension store uses a Web Lock plus a strict-durability IndexedDB transaction. A reservation consumes the journal index before the capability is returned to the caller for signing; failures do not roll it back. The worker also reconstructs the review from derived owners and requires the fresh signer public key to match the cached opening before reserving.

Ordinary reopen can retain a valid local grant. An explicit imported restore invalidates compact eligibility, even with the same backup. An absent/copied journal does not create a compact grant. The examined `observe` and `consume` paths never reopen an older rotation after a higher rotation has been committed. This is local storage safety, not proof against rolling back the entire device or duplicating an enrolled storage image; the source records the assumption.

Replacements authenticate every retained competing raw envelope, preserve sender/nonce/rotation/current and successor commitments, compare all protected frame fields through the signing hash, and calculate a fee bump using each competitor's projected maximum gas. A larger stateless witness changes the calldata floor and required total cap. The original encrypted signed envelope remains in the journal even after inclusion, so a reorg retry can resend exactly those bytes without reserving a new leaf.

Sources: [privateFrameSlots.ts](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateFrameSlots.ts), [privateFrameSlotDb.ts](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateFrameSlotDb.ts), [privateFreshCapability.ts](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateFreshCapability.ts), [privateFrameReplacement.mjs](https://github.com/syscoin/pali-wallet/blob/22ffaf4880767484026ab55ca3bb4492e04cbec8/source/wallet/privateFrameReplacement.mjs).

Pali #1644 is a separate receipt-message fix. It explicitly explains an included transaction whose account advanced again in the same block, rather than treating end-of-block state as that transaction's intermediate owner. The current #1653 branch still fails closed on the exact nonce/rotation mismatch but lacks that clearer message. No unsafe resubmission was found: lookup throws before the exact retry path. This is a branch-integration and usability concern, not a demonstrated reuse bug.

## SDK and public issuance

The active SDK repository is `sidhujag/sysweb3`. Its newer v2 derivation branch (#128/#129/#130/#131/#133/#134) and reviewed-v1 compatibility branch (#132/#135) must not be treated as interchangeable artifacts. Pali #1650/#1651/#1652 select the v1 Noble-only backport `df73d324…`; #1649 selects a different SDK revision `96b138b4…`. The exact source and integrity checks in #1651 help preserve that choice in release and Canary builds.

SDK #135's new Sentry cold/voting APIs are explicitly **encoding checks**, not signature validators. They bind canonical leaf/control bytes to a supplied trusted registration context; the four-item cold witness requires the stateless length/prefix. A correctly shaped invalid signature can still pass the named encoding function, as documented. No reviewed production consumer was found treating that function as complete transaction authorization.

The reviewed-v1 keyring at #135 still restricts SHRINCS payment signing to registered Syscoin regtest 31337. Adding main/test release profile codecs does not enable public signing. Its PSBT signer requires full parent transactions, matches their hashes and outputs, rejects contradictory witness metadata and nondefault sighash, verifies the returned SHRINCS proof, and finalizes on a copy for multi-key windows. A dapp-provided derivation hint must still derive the exact owned output root before it can be signed.

Pali #1652 removes standalone random-key account creation from the product choice and documents phrase recovery. Its successor acceptance fixture uses a test-only recovery marker and modeled canonical observations. The document explicitly says it does not implement public recovery format or wallet enrollment. A restored first spend and its next compact successor spend still need actual Core/Blockbook, extension/mobile, and second-device recovery qualification.

Sources: [SDK135 p2mr.ts](https://github.com/sidhujag/sysweb3/blob/15742b7448871cb78c4c0a381baffb31ce4c98de/packages/sysweb3-sentry/src/p2mr.ts), [SDK135 payment-p2mr.ts](https://github.com/sidhujag/sysweb3/blob/15742b7448871cb78c4c0a381baffb31ce4c98de/packages/sysweb3-keyring/src/payment-p2mr.ts), [Pali1652 launch policy](https://github.com/syscoin/pali-wallet/blob/59b5a8bce2ac9dafbce08602b59b1bedcb510648/docs/pq-launch-account-policy.md).

## Sign-in and hidden-key claims

Pali #1642's sign-in challenge binds origin, chain identifier, full genesis, address, nonce and expiry in a tagged digest. The wallet checks authority before consent, before signing and after verification; the server acceptance helper requires an atomic consumed-challenge callback. It requires a stateless 5,777-byte proof and does not consume compact leaves. Transport exposure is limited to the opt-in imported regtest path.

**Sign-in reveals the account public key.** That is intentional and both consent screens disclose it. Any claim relying on an unrevealed payment/owner key must stop applying to that key after this sign-in, as after a spend that opens it. This is a security-model consequence, not a discovered consent bypass. The code has a separate signing context, which prevents using this proof directly as a payment proof; that context does not hide the public key contained in the result.

Source: [PQ_SIGN_IN.md](https://github.com/syscoin/pali-wallet/blob/8c28ab308aab9f8f5b6a2518c9086fd309f49290/scripts/shrincs-dev/PQ_SIGN_IN.md), [pqSignIn.ts](https://github.com/syscoin/pali-wallet/blob/8c28ab308aab9f8f5b6a2518c9086fd309f49290/source/shared/pqSignIn.ts).

## Other PR triage

- syscoinjs-lib #26: reviewed changed fee-template selection, exact BigInt amount conversion, PoDA framing and proof-header/receipt binding. Fee classification is documented as a wallet-owned hint, not spending authorization. Its bridge P2MR commitment helper remains the older SLH `0xc2` template; it is not a native SHRINCS bridge capability. Both current Node-version CI checks pass.
- syscointx-js #23 and coinselectsyscoin #3: reviewed P2MR witness/output-size accounting, dust preservation and PoDA sidecar contribution. The changed code truncates sidecar bytes before applying fee rate and carries that contribution through selection, optimization and reporting. Neither head has GitHub check runs; this review did not reproduce their dependency-resolved suites.
- syscointx-js #24 changes only the cross-spawn lock entry; no new runtime logic was identified. No check runs were returned for this head.
- dapp-portal #41 adds discovery/display and the Pali mobile deep link. It does not add a signing trust decision. Source tests check the pinned Web3Modal link formatter and display normalization; the review did not execute the Portal dependency tree.
- Pali #1622 and #1641 have green current check sets. #1622's changed funding path retains full-parent checks for multi-input/hardware/replacement/dapp paths; the single-input native P2WPKH shortcut binds the amount at review and confirm. #1641 is documentation only. These are lower-risk than the Frame/native and key-derivation paths, although #1622 still changes transaction preparation behavior.

## Validation and limits

Local: **31/31 focused current-head Frame tests passed** using Node 24.22.3 in a disposable copied tree, an unshared network namespace, an empty environment, and Node filesystem permissions restricted to that tree. The WASM bytes match the source-pinned SHA-256 `d36a88f85b59db09f7607192a9de6ed2c805262c835ee8421e317146cda958aa`. Ethers is the official 6.17.0 bundled build at `3ea4c226dd0b3a074abf90748de9d11192027f4f`, exposed through a test-only import shim. Only the slot journal's Noble SHA-256/hex utility imports were replaced with Node crypto equivalents in the disposable harness; this validates the actual journal algorithm but is not a Noble-package integration test. Full package installs, controller tests, compiled mobile apps, physical devices, and public settlement were not run locally.

The suite exercised real SHRINCS authoring/verifying and failed controls for stale chain/code/state, wrong profile, conflicting pending nonce, exact witness-length replacement accounting, one-winner concurrent reservations, failed persistence, restore, rollback and unsupported fee labels. The tank node and receipt remain mocked. `validation-frame-tests.txt` records the complete result.

Source copies are bound to immutable commit refs and independently checked against Git blob SHA-1; `source-manifest.json` also records SHA-256. Patch snapshots preserve the connector's per-file patch representations, including missing/truncated patch fields; their hash is not represented as a full raw git diff hash. Direct PR lists were re-read after retrieval and the 38 wallet/SDK/library heads were unchanged; Portal #41 was separately pinned during triage. No subject-repository code, branch, comment or review was changed.

Before a release decision, the three next actions are: repair and rerun the SDK/CI integration; assemble one explicitly pinned release branch containing the intended parallel fixes; execute a shared signed native/tank fixture through the real OS/server/contract and both wallet hosts. The current evidence supports continued draft work, not public release approval.
