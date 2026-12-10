# Syscoin stack review — 10 December 2026

## Decision

**The new work is making useful progress, but the open stack is not ready for a combined release approval.** This pass established one important proof-guest liveness defect, several concrete build/test/workflow defects, and a substantial native-payment integration gap. It did not establish a new fund-theft, signature-forgery, fee-inflation, or receipt/finality-acceptance path in the prioritized boundaries inspected.

The current Airbender push fixes both BLAKE selector problems from the preceding review. Current Core SHA/WOTS and Pali Frame paths passed focused execution. Those positive results belong to their exact revisions and tested scope; they do not qualify separate descendants or complete public payment/proof flows.

The user requested this review and authorized durable GitHub research checkpoints. Product code was reviewed without merging, repinning, deploying, signing live transactions, or changing product branches.

**Publication follow-up:** the final head check caught Pali #1653 moving to `091bf3c511d8e87abcf203b63d5ebede55eb5363`. The one-commit delta changes only three workflow allowlists. It fixes W1, and all three reviewed-SDK bootstrap jobs now pass. The unblocked compiler exposes W3 below. Runtime/WASM/test sources are unchanged, so the earlier 31-case result is inherited evidence, not a newly executed run. The other product heads were unchanged at the publication recheck. See the [Pali delta review](wallet-sdk/DELTA-091bf3c.md).

## Scope and freshness

The inventory queried **38 stack repositories**, finding **224 open PRs in 25 repositories**: 205 code/application/dependency changes, two research PRs and 17 documentation PRs. Every open head/base pair was refreshed at **09:21:08 Vancouver / 17:21:08 UTC** and remained unchanged. Exact-head check-runs for all 224 were refreshed at **09:24:24 Vancouver / 17:24:24 UTC**. The Pali record is updated separately for the 09:40 publication follow-up, with its prior head preserved. [Inventory](inventory.json), [per-PR triage](triage.json), [check snapshot](exact-head-checks.json).

The depth differs by PR. Native fee accounting, wallet durability, current verifier lanes, selected Core authority transitions, settlement finality, publication and proof receipts received source/caller review. Smaller changes received patch triage; large foundations received selected-boundary coverage. **Core #609 changes 1,934 files and its complete patch transport failed.** Its file inventory and selected descendant sources were available, which is insufficient for a complete consensus-replacement audit. Geth #42 and bridge #112 are other explicit broad-coverage limits. A row in the inventory is not a merge recommendation.

| Review area | Open PRs | Main coverage |
|---|---:|---|
| Core, Geth, bridge/contracts, Blockbook, Sentry backend/UI, zkSYS bridge | 60 | Selected authorization/consensus boundaries, patch triage, current SHA/cache execution |
| Pali, active sysweb3 fork, transaction libraries, portal | 39 | Signing/journal/retry/restore, domain and fee-source logic, focused Frame execution |
| zkOS | 29 | Native payment/gas tank, allocator and proof-guest changes, staged dependencies |
| zkOS Server | 45 | Native fee sidecars, finality/replay, durable publication, receipt/job identity, IMT budgets |
| Airbender and Era contracts | 21 | BLAKE profile delta, proof/receipt boundary, deployment/genesis plan |
| Platform, crypto forks, Reth, legacy Era | 11 | Compatibility/dependency changes and older runtime/workflow triage |
| Research and documentation | 19 | Report/doc inventory and patch triage; no re-proof of research claims |

## 1. Concrete findings that need changes

### N1 — OS #28 grows a vector through a proof allocator that forbids growth

**Priority: high for candidate liveness; revise before promotion.** This is a deterministic source-established failure, not a hash collision or accepted invalid proof. It is in the draft optimization; a live public deployment affected by this exact candidate was not established.

At [OS #28](https://github.com/syscoin/zksync-os/pull/28), head `98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c`, the new two-buffer PoDA implementation starts its tail-digest vector with no reserved capacity. Every complete 2 MiB tail adds a 32-byte digest. The actual proof system uses `BootloaderAllocator = ProxyAllocator`, and that allocator's `grow` unconditionally panics. In the exact Rust compiler used by the guest-build job, a vector of 32-byte elements initially allocates four entries, then grows on its fifth push. [Generator](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/basic_bootloader/src/bootloader/block_flow/zk/post_tx_op/da_commitment_generator/syscoin_commitment_generator.rs#L25-L78), [allocator](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/proof_running_system/src/system/bootloader.rs#L20-L46).

The threshold is **12,582,881 payload bytes**, or **12 MiB including the 31-byte framing prefix**: one first chunk plus five complete tails. That is within the generator's 64 MiB framed limit. The panic happens in the infallible write path before the new size-error boundary can return an error. The exact deployed batch settings' reachability of that threshold was not established.

Existing host tests use the growing Global allocator and therefore miss this constraint. The small, direct repair is to reserve all **31 tail digests, 992 bytes**, or use a bounded array/list. Test the fifth completed tail and the exact maximum under a guest-faithful allocator, then replay the changed RV32 guest. This review independently verified the candidate and exact Rust-library blob identities. It did **not** run the Rust/RV32 reproducer because that toolchain is unavailable locally. [Full finding, controls and unexecuted harness](native-gas/os28-allocator-finding.md).

The build job's failure against old guest artifact hashes is separate and expected for a changed guest. Updating artifact pins alone cannot repair this allocator failure.

### CB-01 — The fixed Core #636 implementation is missing from later experiments

Current [Core #636](https://github.com/syscoin/syscoin/pull/636), `23264da5e7dd351e413cb75593b3d26da31929e1`, fixes the MSVC exhausted-lane reset by resetting its fields explicitly. The newer #637–647 experiment stack descends from the older implementation. Current #647 still contains the old assignment, and its exact-head Windows job fails with C2679 there. [Current fixed source](https://github.com/syscoin/syscoin/blob/23264da5e7dd351e413cb75593b3d26da31929e1/src/crypto/shrincs_dev.cpp#L90-L105), [stale descendant](https://github.com/syscoin/syscoin/blob/49ac71b007f62151f2bf65c944a570cf02097d22/src/crypto/shrincs_dev.cpp#L90-L104), [failure](https://github.com/syscoin/syscoin/actions/runs/48371099641/job/148543250611).

**Action:** carry the existing portability fix into the intended composition and rerun the affected Windows jobs. A new PR number does not mean the branch includes a later push to its parent.

### CB-02 — Core preparation-schedule fixtures no longer match the new inputs and persisted schedule

The shared schedule now depends on the preparation, SegWit and deterministic-masternode heights. Some tests still expect the old configuration shape; another constructs a test `Consensus::Params` without initializing the newly consulted SegWit field. A watchdog fixture restarts its existing datadir with a different pinned schedule.

Exact-head CI shows two configuration assertions, an MSan read through the uninitialized **test** object, and the intended schedule-pin rejection on restart. This does not establish an uninitialized production-network configuration. [Test helper](https://github.com/syscoin/syscoin/blob/49ac71b007f62151f2bf65c944a570cf02097d22/src/test/pq_registry_tests.cpp#L245-L262), [MSan job](https://github.com/syscoin/syscoin/actions/runs/48371101404/job/148543256744), [watchdog failure](https://github.com/syscoin/syscoin/actions/runs/48371101404/job/148543256640).

**Action:** initialize and populate all relevant fixture fields, update expected preparation starts, and establish the intended schedule at first startup. Preserve the production schedule pin. The examined causes do not explain every failed Core job; remaining failures still need disposition.

### W1 — Pali #1653 SDK admission: fixed during this review

At [Pali #1653](https://github.com/syscoin/pali-wallet/pull/1653), head `22ffaf4880767484026ab55ca3bb4492e04cbec8`, the new branch is absent from all three reviewed-SDK workflow admission lists. The SDK jobs skip, while consumers continue and try to install unpublished registry packages. Exact-head logs fail with 404s for `@sidhujag/sysweb3-keyring` 2.1.25 and `@sidhujag/sysweb3-utils` 1.1.284. Its immediate #1647 parent passes those SDK bootstrap jobs. [Extension failure](https://github.com/syscoin/pali-wallet/actions/runs/48597103035/job/149332672994), [mobile failure](https://github.com/syscoin/pali-wallet/actions/runs/48597102944/job/149332672948).

The later `091bf3c511d8e87abcf203b63d5ebede55eb5363` commit adds the intended branch to all three conditions while retaining the same-repository gate and reviewed artifact pin. All three SDK bootstrap jobs now succeed. **W1 is closed at the new head.** The older 19 failed checks were largely a fan-out of integration problems, not 19 independent wallet vulnerabilities. [Fix](https://github.com/syscoin/pali-wallet/commit/091bf3c511d8e87abcf203b63d5ebede55eb5363), [successful bootstrap](https://github.com/syscoin/pali-wallet/actions/runs/48603908858/job/149357363523).

### W3 — Pali's unblocked application build still fails after the cleanup

At the new head, dependency installation succeeds and `yarn test-all` reaches TypeScript, which reports **154 errors in six files**. One direct source defect is `source/pages/index.ts:9` exporting `./SmartAccount` after that module was deleted. Other compiler failures include the `Summary`/numeric `signatureBytes` mismatch and stale controller/SmartAccount references. These are cleanup/build defects already present before the workflow-only fix, newly observable once SDK installation succeeds; they are not 154 independently established vulnerabilities. [Stale export](https://github.com/syscoin/pali-wallet/blob/091bf3c511d8e87abcf203b63d5ebede55eb5363/source/pages/index.ts#L9), [exact-head compiler job](https://github.com/syscoin/pali-wallet/actions/runs/48603908858/job/149358352354).

**Action:** complete the deleted-route/export/controller/type cleanup and rerun dependency-resolved builds and tests. Keep the draft unpromoted. The narrow Frame tests do not compile every extension/controller path. Mobile audit remains failed, and the observed Android qualification reaches passing host tests before a Gradle plugin-resolution failure; neither is evidence of a completed native custody/device run. [Delta evidence](wallet-sdk/DELTA-091bf3c.md).

### Smaller concrete qualification defects

| Area | Observed issue | Required disposition |
|---|---|---|
| [Pali #1652](https://github.com/syscoin/pali-wallet/pull/1652) | Added rejection string fails formatting/lint at MainController line 7952; the affected job stops before unit tests | Format the addition and rerun. [Job](https://github.com/syscoin/pali-wallet/actions/runs/48460475154/job/149198352977) |
| [Sysnode-info #65](https://github.com/syscoin/sysnode-info/pull/65) | Browser fixtures omit the chain now required by the correct signing guard; 1,194 Jest tests pass but ten browser flows time out on a disabled button | Supply matching chain identity in positive fixtures and keep mismatch negatives. [Job](https://github.com/syscoin/sysnode-info/actions/runs/48370719769/job/148541891356) |
| [OS #31](https://github.com/syscoin/zksync-os/pull/31) | New tank-estimate test imports fail cargo fmt | Apply formatting; this is separate from the accounting assessment |
| [Airbender #20](https://github.com/syscoin/zksync-airbender/pull/20) | New Merkle module imports fail cargo fmt | Apply formatting; proof-artifact qualification remains a separate gate |
| [Legacy Era #28](https://github.com/syscoin/zksync-era/pull/28) | Fork-sync workflow reverses the two ancestry tests: when upstream is ahead, it reports “No update needed” | Correct the branch ordering; isolated Git graph execution reproduced both reversed ahead/behind decisions. [Source](https://github.com/syscoin/zksync-era/blob/4e4fb042653cda2ad161f612437f12a2b01b4401/.github/workflows/sync-fork.yml#L43-L62), [results](legacy-era-sync-validation.json) |

OS #31 and Server #445 also retain dependency versions flagged by their exact-head audit jobs. Separate dependency-repair PRs exist but are not in these branches. The reports identify the advisories and versions; this review did not establish exploitability through the deployed fee paths. A failed older title check followed by a successful rerun is not another source defect. [Native CI discussion](native-gas/native-fee-review.md).

## 2. Native payment and the gas tank

### The inspected accounting is internally coherent

The main revisions are **OS #31 `d093bc08aab366e7dd1015229c441d8bf040ec12`** and **Server #445 `134a28c912cc3e5a4f44571fc8324be3e9714ead`**. The detailed review traced authorization, reservation, application execution, settlement, rollback and receipt persistence. [Native fee report](native-gas/native-fee-review.md).

The important invariants are present:

- The sender and payer approvals remain authenticated; a second payer cannot bypass sender approval. Chain and nonce checks precede execution.
- Native call value still requires SYS. The maximum fee reserve comes wholly from sufficient tank credit or wholly from SYS. Two insufficient balances are not combined.
- Reserving credit reduces the payer's spendable credit but retains aggregate liabilities. An application call to burn surplus therefore cannot destroy the backing of the in-flight reserve.
- Settlement rereads live post-application values and enforces **reserve = base fee + priority fee + refund**, with checked arithmetic. A payer who is also the fee recipient uses one merged slot. Refund and tip return in the selected asset; only the base fee reduces aggregate liabilities.
- Application funding or withdrawal is not overwritten with a stale pre-execution quote. Validation failure and block-resource rejection unwind nonce/reservation; fee observations are emitted only for accepted transactions.
- Protocol fee IO preserves EVM storage warmth and rollback behavior, and settlement resources are reserved before the application can consume the remaining budget.
- Server fee sidecars bind the original attempt to the included transaction, payer, hash and conservation equation before publication. Exact `frameFeePaid` retains rounding remainders; absent historical asset observations remain absent rather than being guessed.

These checks are strong evidence about the inspected paths. They are not a proof of every possible token contract, runtime configuration or aggregate ledger state. [Fee arithmetic](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/frame_context/fee_tank.rs#L330-L433), [accepted-transaction observation](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/block_flow/zk/tx_loop.rs#L232-L276), [Server pairing](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/types/src/block_output.rs#L58-L187).

### The current branches do not yet provide a public tank-funded send

This is the material qualification gap. The canonical OS caller currently supplies **no tank**; the priced estimate adapter and same-parent fee-hold work are test/rehearsal paths. Server still uses an earlier OS dependency pin. Public Frame ingress is disabled. The public wallet helper does not acquire the private 31337 custody capability, and no active public Send/provider/WalletConnect tank path was established. [Canonical caller](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/frame_validation/ordinary.rs#L181-L186), [test-only estimate](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/rpc/src/eth_call_handler.rs#L38-L55), [wallet review](wallet-sdk/REVIEW.md).

Pali #1653's zero-SYS tank test mocks runtime, credit and receipt observations and provides **zero state gas in the paying VERIFY frame**. OS #31 requires **201,960 state gas for two ledger slots**, or **302,940 for three slots when a nonzero tip goes to a distinct recipient**. Its checked subtraction rejects the zero-budget envelope before debit. An empty sender can add a separate creation charge. The public helper accepts caller-supplied budgets; no real production tank estimator is consumed there. [APPROVE budget](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/evm_interpreter/src/instructions/frame.rs#L187-L210).

This is a **cross-stack fixture and integration gap**, not a demonstrated live public transaction failure. The next useful evidence is a single actually signed, correctly estimated fixture passing wallet, Server admission, OS execution, guest replay and persisted receipt on the same pins.

The legacy tank is real: Server v0.24.4 resolves to `d22deb8a5ba6ab96296a913d34934d6af27b6909`. Its credits/aggregate layout and exact transfer checks fit the inspected reserve model. That does not establish a live 5757 address/runtime/token/role configuration. The token is upgradeable and its burner authority matters to backing assumptions, so those deployment identities must be part of the release fixture. [Legacy tank](https://github.com/syscoin/zksync-os-server/blob/d22deb8a5ba6ab96296a913d34934d6af27b6909/contracts/src/zksys/ZkSysGasTank.sol), [token](https://github.com/syscoin/zksync-os-server/blob/d22deb8a5ba6ab96296a913d34934d6af27b6909/contracts/src/zksys/SyscoinZKSYSToken.sol).

## 3. New BLAKE/prover and SHA work

### The latest Airbender push closes the two earlier selector findings

Airbender #20 is now `02a4060ea2752cdf1d82e18c4b7e48f6385546aa`. Compared with the previously reviewed `ab8fe058803bbfff0ca60b26555a343258cc4bd6`, the relevant update is one commit changing three files:

1. The production `DefaultTreeConstructor` now receives the selected round profile.
2. All five unified/unrolled transcript instantiations now receive that profile.
3. A default-tree parent test checks a full-round expected value anchored independently in Python BLAKE2s.

I independently recalculated that expected digest with Python's standard `hashlib.blake2s`; it matches. This tests the expected-value anchor, not execution of the Rust Merkle tree or a proof. The prior two code findings should therefore be marked **fixed at the new head**, rather than repeated against stale source. [Default tree and test](https://github.com/syscoin/zksync-airbender/blob/02a4060ea2752cdf1d82e18c4b7e48f6385546aa/prover/src/merkle_trees/mod.rs), [unified transcripts](https://github.com/syscoin/zksync-airbender/blob/02a4060ea2752cdf1d82e18c4b7e48f6385546aa/program_prover/src/unified.rs), [unrolled transcripts](https://github.com/syscoin/zksync-airbender/blob/02a4060ea2752cdf1d82e18c4b7e48f6385546aa/program_prover/src/unrolled.rs).

### Profile qualification remains incomplete

The new default profile requires matching setup caps, verifier/guest artifacts and proof fixtures. Those are not qualified together yet. The current macOS CPU job reaches a proof test using legacy fixtures and fails its transcript proof-of-work check; the separate formatter failure is also current. This is evidence of an unfinished profile transition, not proof that the selector fix is ineffective or that an invalid proof was accepted. CUDA, RV32 and complete proof qualification remain uncompleted in the observed checks. [CPU failure](https://github.com/syscoin/zksync-airbender/actions/runs/48596085114/job/149328994202), [formatter](https://github.com/syscoin/zksync-airbender/actions/runs/48596085114/job/149328993969).

The earlier review's 45,396 GPU-header host differential cases and 1,024 Python full-round checks are historical evidence for unchanged portions, not executions repeated here or evidence of a working CUDA prover. [Earlier BLAKE report](https://github.com/syscoin/PVUGC/blob/c52e456afa844bb87a4fd7de7966d51b9a3b0eeb/research/blake-inner/20261209/REPORT.md).

I found no outer 32-byte digest change among the inspected open Airbender work; #20 keeps its outer Keccak construction unchanged. Increasing inner BLAKE rounds does not by itself change the outer binding, digest length or complete proof-security target. Era #31's generated release-plan inputs also do not silently select Airbender #20: its Airbender pin is `ad7bdc95a9f3fd752a22a9ed73a2a23f26338e31`, one commit behind the reviewed #18 head. Keep the proposed profiles and their artifacts distinct.

The SHA delegation drafts remain experiments. OS #29 has portable/delegated backends, and Airbender #19 ports the round circuit, but runtime routing/tracing and a matched proof benchmark are still required. The earlier 1.71% replay result refers to an older OS #29 head; it is not a current end-to-end proving result. OS #30's host lanes and current Core #636 do not imply a format or signature-security change.

## 4. Settlement, publication, proof receipts and contracts

The selected Server boundaries received a second independent source pass. No additional concrete acceptance bypass was established. [Independent supplement](wallet-sdk/server-second-look/REVIEW.md).

- **Server #438:** published external-node finality is tied to completed local history. For direct V33 batches, the code checks the indexed terminal commitment before allocating replay records, then verifies canonical header/replay identity and the complete stored batch output; a correct state root alone is insufficient for this V33 path. The historical pre-V33 path uses its explicit legacy range/terminal-commitment check. Restored checkpoints bind genesis, both chains, diamond, execution anchor, stored hash and local terminal history.
- **Server #439:** a per-genesis OS lock and durable pending/signed journal serialize publication. Saved transaction bytes and ID are persisted before relay and reused on retry. Wrong identity or an ambiguous outcome does not become silent success. Every process sharing the dedicated wallet must use the same canonical journal; that is an explicit operational premise.
- **Server #441:** retries are bounded to HTTP 502–504 and preserve the same finalized block hash and full statement. Runtime/code/key identity errors are not converted into receipt absence. The warning timer preserves one pinned waiter. Reusing an exported job requires matching its complete manifest and encoded witness digest.
- **Server #422/#427 predecessors:** certified execution scans and live commit-incarnation lookup check affecting reverts, counter crossings and same-block ordering. Ordinary JSON-RPC observations remain dependent on a coherent settlement provider and the irreversibility of its required finalized certificate.
- **Server #442–444:** historical IMT hint lookup, fallback leaf scanning and path reads converge under shared worker/time budgets, with root checking on the result. A failed hint or budget does not become a valid absence proof. This pass did not establish a preemptive wall-clock bound for every underlying read.

The ordinary Core #632 funding branch has no SHRINCS/P2MR wallet signer, so the hypothetical lost-prepare-response compact-slot reuse does not apply to that reviewed head. Future PQ funding needs its own burn-before-sign composition review. The server journal does not create an external monotonic authority for unrelated wallet users.

Era #25 verifies ordered PoDA identifiers against the guest commitment and exact precompile results. #26's receipt adapter pins its wrapper address/runtime and recursion identity, and accepts the full statement only after the pinned wrapper marks it. #28's relay is restricted to the explicit private profile; wrong returned statement/recursion rolls back its callback. #31 derives and checks an **offline** 5757/L1-57 deployment/genesis plan, including creation code, deterministic addresses, size limits and optional proof receipt checks. A generated plan is not an observed registered public deployment. #32 removes a deployment-tool obstacle to real-verifier/custom-token CTM registration; it does not authorize an unknown-chain mock verifier. [DA validator](https://github.com/syscoin/era-contracts/blob/02aa69aaf4956a1d7b0874791d69e51abce98776/da-contracts/contracts/SyscoinL1DAValidatorZKsyncOS.sol), [adapter](https://github.com/syscoin/era-contracts/blob/2ceb5a65b607be9fcf7940b16f948d0bea2262d5/l1-contracts/contracts/state-transition/verifiers/ZKsyncOSGkrVerifier.sol), [qualification plan](https://github.com/syscoin/era-contracts/blob/5fdad7341379ea5f61343182f0a8b00a50aca915/tools/zksync-os-genesis-gen/qualification/plan.go).

Geth #49's proof-reference and private preparation paths bind canonical bounded references, archive identity and per-transaction proof data; #50 adds fail-closed head/import guards. None of the four Geth heads had observed check-runs or combined statuses. A matched Geth/archive/relay/prover run remains necessary. [Core/bridge report](core-bridge/REVIEW.md).

## 5. Wallet, Sentry and other stack work

Pali's reviewed journal consumes a durable compact allowance before returning signing authority, does not restore it on failure, invalidates eligibility on explicit restore and rejects backward rotation observations. Exact retry preserves signed bytes. Replacements retain the competing envelopes and protect sender, nonce, rotation and successor identity. **Cloning or rolling back the entire enrolled device/journal remains outside that local-storage guarantee.**

The active SDK repository is `sidhujag/sysweb3`. The newer derivation and reviewed-v1 compatibility branches are different builds. Pali #1653 derives from #1647; the separate translation, phrase-default, reviewed-SDK pinning and receipt-message fixes are not automatically included. Pali #1642's opt-in stateless sign-in discloses the account public key with consent. A security argument that depends on that public key remaining hidden no longer applies after such a sign-in. [Wallet report](wallet-sdk/REVIEW.md).

The new Core operator/owner/typed-collateral/relay-envelope helpers largely remain staged or dormant. They do not activate provider v3, grant relay permission, select a new script flag or complete a ChainLock signer migration. Their future caller must supply authenticated UTXOs, chain/activation context, uniqueness and atomic registry state. The #643 warm cache stores authenticated inner paths and re-verifies expansion; it is not a cached validity bit. [Core report](core-bridge/REVIEW.md).

Bridge #115's suite gate and sponsored signing retain authenticated chain/parent-input context and before/after signature checks. Sysethereum-contracts #111 appends its scheduled activation field and preserves distinct pre/post-activation paths, but no exact-head CI was observed for any of that repository's 24 PRs. The older 22 dependency updates and testnet foundation are not a batch of pre-approved changes.

Sysnode-backend #59 retains user/chain scope, signed-transaction verification and a durable compare-and-swap publication fence. Blockbook #40 clears stale capabilities and rejects contradictory suites. zkSYS-bridge #156 carries chain-scoped ERC-1271 identity through authentication, refresh, ownership and UI state; address-only legacy sessions are not silently reinterpreted as contract identities on an arbitrary chain. These inspected boundaries showed no new concrete bypass; deployment/UI compatibility remains part of their qualification.

The platform/crypto compatibility forks replace unsafe representation assumptions with public encodings/conversions and preserve explicit historical representations. This was source/patch review, not a proof of constant-time behavior or of every upstream arithmetic change. Server #440's integration checks provide useful evidence for its own head, not for older sibling branches. Legacy Era #45/#48 alter migration/default/genesis configuration and require profile-specific qualification; this pass did not recompute their historical genesis from scratch.

The 17 documentation PRs were kept separate from code qualification. Most are older generated references. Sys-docs #13 adds an unversioned third-party script to the docs origin; it requires an explicit owner/dependency/privacy decision and review of the served code before enabling it. The PR author's statement that it collects no sensitive data was not independently established.

## 6. What actually ran

| Evidence | Result | Limit |
|---|---|---|
| Current Core #636 WOTS recovery | **10,502 comparisons passed** across scalar and SHA-NI | Focused source execution, not full Core build or a repeated performance benchmark |
| Current Core #636 paired compression/D64 | **4,096 pair cases and 1,024 D64 batches / 8,688 hashes per backend passed** | Covers the tested compression paths |
| Core #643 warm cache | **4 cases, 5,338 assertions passed**, including concurrent eviction/clear and tampering | Standalone runner replaced Boost macros; full Core test runner unavailable |
| Pali #1653 Frames | **31/31 passed**, with actual pinned WASM | Test-only Ethers import shim; journal Noble hash/hex imports replaced by equivalent Node helpers in disposable harness; tank RPC observations mocked |
| Sysnode #65 capability predicate | Six positive/negative controls passed | Does not replace the failed browser flows |
| Airbender #20 expected parent digest | Independently matches standard Python BLAKE2s | Expected-value check only; no Rust Merkle/proof execution |
| Legacy Era #28 ancestry | Git graph reproduced wrong ahead/behind decisions | Local graph only; no scheduled workflow or remote push executed |
| Hosted OS #31 private conformance | Passed the listed context, receipt, wire, keeper, combined EVM and archived-block cases | Not every new standalone tank test is in that focused job; guest replay skipped |
| Hosted Server #445 recovery/wire | Five Foundry recovery cases and wire checks passed | Broader build/prover/test jobs queued; dependency audits fail |

See [wallet validation](wallet-sdk/VALIDATION.md), [Core validation](core-bridge/REVIEW.md#validation-actually-performed), [native CI scope](native-gas/native-fee-review.md), and [method](METHOD.md). No complete Rust/CUDA proof run, physical-device run, live public tank send, or 5757-to-57 settlement transaction was performed.

## 7. Recommended sequence

1. **Repair established defects and compose the intended source.** Fix OS #28's capacity; carry current Core #636 into descendants; update Core/Sysnode fixtures without weakening their guards; complete Pali's now-visible application/type cleanup while retaining its repaired SDK admission; fix formatting and the older sync workflow; include the relevant dependency repairs. The intended release heads must include these changes together.
2. **Qualify one shared native-payment fixture.** Pin wallet/SDK, Server, OS, account/tank/token runtimes and roles. Exercise correctly budgeted zero-SYS payment, native value, source fallback, sponsor separation, payer=coinbase, tip/refund, APP revert, application fund/withdraw/burn, replacement, restart and exact receipt persistence. Check host/guest agreement and actual admission/pool behavior.
3. **Qualify the chosen proof profile and release composition.** Regenerate the matching BLAKE setup/ELFs/caps/fixtures, complete a matched proof and settlement run, then execute the composed Core/Sentry/bridge paths on the exact release pins. Keep dormant authority changes and experiment profiles gated until their caller/activation contract is tested.

The remaining work is identifiable and bounded. Passing the existing micro-tests, finding no new bypass in selected paths, or having a fix on a sibling PR is not sufficient evidence to release the combined stack.
