# Native Frame payment and gas-tank review

Review date: 2026-12-10. Read-only review; no repository, release, deployment, or public-chain changes were made.

## Exact reviewed revisions

| Repository / PR | Base | Reviewed head |
| --- | --- | --- |
| syscoin/zksync-os #31 | c9a50999c4618f92cd013eabb737bf0f7cdcecab | d093bc08aab366e7dd1015229c441d8bf040ec12 |
| syscoin/zksync-os-server #445 | 706592b1027aaa3fd2d05746b0f66f3de130ecb7 | 134a28c912cc3e5a4f44571fc8324be3e9714ead |
| Historical tank/token reference, Server v0.24.4 | not a patch review | d22deb8a5ba6ab96296a913d34934d6af27b6909 |

The local source manifest records Git blob identities and SHA-256 hashes. Server AGENTS.md is a Git symlink to CLAUDE.md; its resolved content is separately verified against the target blob.

## Assessment

The reviewed gas-tank ledger and fee-sidecar changes have coherent accounting and rollback boundaries. I did not establish a new fee theft, refund inflation, authorization bypass, or replay acceptance defect in OS #31 / Server #445.

These two PRs do **not** form an operational public 5757 tank-funded payment release. The actual canonical OS caller supplies no tank, Server still uses the older OS dependency pin, public Frame ingress remains disabled, and the priced estimate / pool hold work is explicitly a controlled rehearsal. Treat them as research/integration drafts until the matched wallet, Server, guest, token/tank deployment, and settlement profile are qualified.

There is a concrete cross-stack **rehearsal incompatibility** to repair: the Pali #1653 tank-payment test discussed with the wallet reviewer uses a paying VERIFY frame with zero state gas. OS #31 requires at least 201,960 state gas for tank ledger accounting, or 302,940 when a nonzero priority fee goes to a different coinbase. Its checked subtraction rejects such a frame before nonce/debit. This is not evidence of a live public-chain fund exploit, since the public route remains disabled. The wallet reviewer owns the exact Pali source/test finding and the distinction between mock fixture and production builder.

A separate confirmed guest liveness defect was found in OS #28 during breadth review; see os28-allocator-finding.md.

## What was traced

### Fee authority, source ordering and reservation

The account's VERIFY executes its authorization policy before APPROVE. FrameContext::permits_approval binds execution approval to the sender, payment approval to the current target account, disallows repeated payer approval, and requires sender approval before a separate payer can approve. Transaction chain ID and nonce are checked before the prefix executes.

The tank is an execution-context option, not a transaction flag. The synthetic public API passes PERSIST=false; the canonical block path currently passes None. A caller cannot enable the test tank through the signed Frame wire.

For an enabled rehearsal tank, APPROVE derives the approved payer's Solidity mapping key, reads payer credit and aggregate liabilities, then applies a whole-source choice:

- An actual SYS balance must cover native call value.
- If payer credit covers the complete reserve, the tank pays the whole reserve.
- Otherwise SYS covers the whole fee as well as any payer-owned native value.
- Two insufficient balances are never added together.
- A malformed ledger (payer credit greater than aggregate) fails closed instead of silently selecting SYS.
- For a sponsor, sender SYS is checked separately; the sponsor's fee coverage does not pay sender value.

The sender nonce increments and the selected reserve debit occur inside the transaction journal. Tank credit is debited while aggregate liabilities are retained. This keeps the in-flight reserve backed and prevents an application call to burnSurplus from treating the reserve as surplus.

Sources:

- [APPROVE source selection and state budget](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/evm_interpreter/src/instructions/frame.rs#L101-L251)
- [Checked source choice](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/frame_context/fee_tank.rs#L330-L375)
- [Approval authorization](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/frame_context.rs#L119-L134)
- [Canonical execution supplies no tank](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/frame_validation/ordinary.rs#L181-L186)

### Refund, tip and application activity

Settlement uses live post-APP credits, so legitimate funding/withdrawal in the application is not overwritten with an old quote. It verifies reserve = base + tip + refund with checked arithmetic and checks that current aggregate liabilities still cover the symbolic reserve plus observed payer/coinbase credits.

Refund and tip return to the selected asset. Payer and coinbase sharing a slot are merged; zero-tip settlement does not need a separate tip slot. Only the base fee reduces totalCredits. The contract backing does not move on each fee settlement; settled base fees become surplus that can be burned later.

This permits application fundFor/withdraw/burn calls under the legacy contract's accounting rules:

- fundFor increases backing and liabilities by the same verified amount.
- withdraw decreases live credit, liabilities, and backing by the same verified amount.
- burnSurplus only destroys backing above retained liabilities, including the reserve.
- A reverting application rolls its own changes back; fee settlement then runs against the surviving journal.

The checked settlement floor is a local invariant, not a complete proof of all accounts' aggregate accounting or ERC-20 backing. It relies on an authenticated tank runtime and compatible token. Those pins remain absent from the current production profile.

Sources:

- [Reservation and settlement arithmetic](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/frame_context/fee_tank.rs#L360-L433)
- [Live settlement reads and expected-current writes](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/frame_context/fee_tank.rs#L83-L148)
- [Host/body settlement routing](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/frame_validation/body.rs#L198-L302)

### Storage warmth, state gas and native work

The new fee-ledger read/write API charges native IO work independently of EVM warmth. A bootloader read does not make a later application SLOAD warm. A precharge records one rollback-aware payer-slot EVM-original override, but preserves the committed value used for physical state allocation and data availability.

Expected-current comparison prevents overwriting an unexpected live value. The singleton rebase is reset at transaction start and rolls back with the public write. Refund accounting excludes the rebased payer slot, so later protocol fee credits cannot create a spurious EVM refund. Both flat and Ethereum storage-model adapters route through the same implementation.

APP cannot consume the fee lane's state budget: APPROVE reserves 66 × 1530 = 100,980 units per distinct fee slot. Two slots cost 201,960; a separate nonzero tip raises this to 302,940. A truly empty sender additionally costs 120 × 1530 = 183,600 for creation. The runtime also withholds a conservative native settlement budget before APP and returns unspent native resources afterward.

The exact publication schedule is intentionally a conservative fixture policy. It has not been measured and promoted as a production gas schedule.

Sources:

- [Storage accounting and rollback](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_system/src/system_implementation/caches/generic_pubdata_aware_plain_storage.rs#L124-L159)
- [Separate native/EVM warmth](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_system/src/system_implementation/caches/generic_pubdata_aware_plain_storage.rs#L164-L297)
- [Original-value rebase and physical allocation](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_system/src/system_implementation/caches/generic_pubdata_aware_plain_storage.rs#L343-L429)
- [Expected-current fee writes](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_system/src/system_implementation/caches/generic_pubdata_aware_plain_storage.rs#L432-L535)
- [Native work withheld before APP](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/frame_validation/body.rs#L32-L80)

### Rotation, revert, atomic batches and inclusion

The native account requires a separately budgeted, non-atomic rollover immediately after approval (or after the separate payment approval). Application failure can therefore leave the required rollover committed. Atomic application groups roll back their state/logs together and preserve consumed execution gas; later frames are skipped only through the end of that group.

Validation failure unwinds the full transaction, including deployment, approval, reserve and nonce. The outer block journal also unwinds a transaction rejected for block resource limits. The actual fee observation is emitted only inside the accepted-transaction branch, after these checks; a rejected attempt cannot produce an included fee sidecar.

Sources:

- [Account requires an isolated rollover](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/contracts/yul/pali/PaliFrameAccount.yul#L77-L149)
- [Body atomic journal handling](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/frame_validation/body.rs#L97-L190)
- [Authority/storage rollback](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/zk_ee/src/system/mod.rs#L273-L314)
- [Block acceptance precedes fee observation](https://github.com/syscoin/zksync-os/blob/d093bc08aab366e7dd1015229c441d8bf040ec12/basic_bootloader/src/bootloader/block_flow/zk/tx_loop.rs#L232-L276)

### Estimates and same-parent admission

The priced estimate adapter is compiled only into tests. It uses an exact numbered snapshot, checks its canonical hash and pinned runtime, rejects state overrides and pending views, and keeps EVM GASPRICE/native balance semantics. It searches the tank and native affordability intervals separately because switching the asset changes balances visible to application code. The final limit is re-executed, including the policy validator where configured.

The independent admission rehearsal binds the host VM observation to parent hash, state root, execution context, sender, nonce, payer, reserve and source. Replacement checks occur before replacing the old hold. It deliberately covers one self-paid current nonce and does not wire actual Reth pool locking, fee-bump policy, sponsors, future-nonce holds or head-change execution into production.

The pending context fix replaces the replay output fingerprint with the canonical Ethereum parent-header hash, rejects a cached pending context for a different parent, and uses the exact parent state for policy preflight.

Sources:

- [Test-only estimate gate](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/rpc/src/eth_call_handler.rs#L38-L55)
- [Pinned estimate execution](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/rpc/src/estimate_tank_fixture.rs#L57-L231)
- [Same-parent hold validation](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/multivm/src/frame_fee_admission.rs#L94-L283)
- [Canonical pending parent](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/rpc/src/pending_parent.rs#L7-L33)

### Exact receipt metadata

The EIP-8141 receipt bytes/hash remain unchanged. Amount/asset are host-only optional RPC/persistence metadata. Observations pair by original attempt index, are remapped to included transaction indices, and are checked against payer, canonical transaction hash and reserve conservation before sealing/persistence. Malformed pairing cannot partially replace the block's receipt/payment maps.

The paid amount is stored exactly, including an explicit zero. effectiveGasPrice is the integer average and can leave a remainder; frameFeePaid preserves that remainder. Historical rows without observed asset omit frameFeeAsset instead of guessing SYS. The new binary reads old trailing RLP records; this does not imply old binaries can read new records after downgrade.

Sources:

- [Atomic attempt-to-included pairing](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/types/src/block_output.rs#L58-L187)
- [Metadata conservation check](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/types/src/frame_fee.rs#L37-L63)
- [Exact paid fee persistence](https://github.com/syscoin/zksync-os-server/blob/134a28c912cc3e5a4f44571fc8324be3e9714ead/lib/storage_api/src/model.rs#L13-L73)

## Historical deployed-contract design reference

Server tag v0.24.4 resolves to d22deb8a5ba6ab96296a913d34934d6af27b6909. Its ZkSysGasTank source has the expected mapping slot 0 and total slot 1, immutable token binding, transient reentry guard, exact before/after token-balance checks, and surplus-only burning. Those semantics fit the staged ledger design.

The companion token is an upgradeable ERC20Votes implementation; its BURNER_ROLE can burn from an arbitrary address. Therefore authenticated runtime alone is insufficient to attest long-term backing: token implementation, upgrade authority, authorized burner contracts and operational backing must be covered by the actual release profile. No current 5757 deployment or role configuration was provided or verified in these PRs.

- [Historical gas tank at immutable commit](https://github.com/syscoin/zksync-os-server/blob/d22deb8a5ba6ab96296a913d34934d6af27b6909/contracts/src/zksys/ZkSysGasTank.sol)
- [Historical token at immutable commit](https://github.com/syscoin/zksync-os-server/blob/d22deb8a5ba6ab96296a913d34934d6af27b6909/contracts/src/zksys/SyscoinZKSYSToken.sol)

## Validation evidence and limits

I independently inspected exact-head patches, callers, current source and GitHub check logs. No Rust/Cargo/Foundry toolchain was available locally, so I did not run or claim a fresh local VM, guest, prover or RocksDB integration test.

OS #31's associated GitHub Private frame conformance job actually passed: 13 frame-context tests, 5 receipt tests, 8 wire tests, 1 result-keeper test, 1 combined real-EVM contract/frame test, and 3 archived canonical-block tests. These include the small fee-split invariants, zero-SYS/tank-first/fallback/insufficient state budget controls and success/revert fee observations. The new standalone tank_estimate_vm and storage-cache tests are not commands in that focused job.

The exact-head check snapshot also showed:

- OS31: host/guest Clippy and Miri passed; cargo fmt failed in the new tank_estimate_vm imports; cargo-deny failed on crypto-bigint RUSTSEC-2026-0387; guest replay skipped; other binary/prover/general jobs remained queued.
- Server445: five Foundry account/recovery cases and wire-version checks passed. The expected wrong-chain negative fixture raised the checked error. Build/test/prover/lint queues were unresolved.
- Server445 dependency audit failed on aws-smithy-json 0.62.6 (RUSTSEC-2026-0661), crypto-bigint 0.5.5 (RUSTSEC-2026-0387), curve25519-dalek 4.1.3 (RUSTSEC-2026-0620). Advisory presence is confirmed; exploitability on deployed paths was not established by this ledger review.
- Both drafts sit before separate dependency repair branches. Do not describe the combined stack as green merely because those sibling repairs exist.

Full registered public 5757 admission, Pali zero-SYS sending, a correctly budgeted signed Frame integration fixture, real token/tank runtime/role verification, durable pool holds and replacement behavior, guest/forward parity, replay and RocksDB persistence, and matched 5757-to-57 proof settlement remain release qualification work.

