# Independent second look: Server finality, publication and receipt boundaries

Reviewed 10 December 2026. This supplement used the root review's immutable patch snapshots and three full production sources, then independently rechecked their Git blob identities. All five head/base pairs were re-read from GitHub and remained unchanged. `provenance.json` records the patch JSON hashes and source blob/SHA-256 identities; `head-recheck.json` records the final refs. No Rust code was run in this subreview because the environment has no Rust/Cargo toolchain. These are source conclusions, not new runtime results.

## Conclusion

**No additional confirmed defect was established in the examined Server #438/#439/#441 acceptance boundaries or the selected #422/#427 predecessors.** Their checks address the particular counterexamples described below. This is not blanket release approval: the required finalized settlement provider remains trusted, local journal/checkpoint storage is trusted, and the direct publication wallet requires the documented shared journal configuration. Core's prepare/relay persistence implementation is reviewed separately by the Core agent.

| PR | Reviewed head | Main boundary |
|---|---|---|
| [#438](https://github.com/syscoin/zksync-os-server/pull/438) | `92e08ceb782042f5e7def215d8cf8ba72e0fe6b5` | Published external-node finality must have matching completed local replay |
| [#439](https://github.com/syscoin/zksync-os-server/pull/439) | `25c61f35c618ce063bac83d20552b4018a34fc02` | A publication retry must preserve durable signed transaction identity |
| [#441](https://github.com/syscoin/zksync-os-server/pull/441) | `234857c621643a72023de551c654079493b83cfb` | Receipt identity, same-block retry and exact job reuse |
| [#422](https://github.com/syscoin/zksync-os-server/pull/422) | `aa400ab1c5039df056c55af946a01e98f5a230cf` | Certified execution scans and persisted execution anchors |
| [#427](https://github.com/syscoin/zksync-os-server/pull/427) | `3fa1cf4446ca11fc1cb205ce421ea110bcd20512` | Live commit incarnation across revert/recommit |

## #438: the finalized RPC frontier is tied to completed local history

The external-node path first compares local genesis with the settlement registration at a required finalized canonical block. It starts with an explicitly bounded stable prefix: the minimum of the startup replay position, repository, replay store, tree and available state frontier. The new published finality storage starts at zero for finalized executed batch/block and copies only ordinary committed/executed status from the settlement watcher. The tree manager advances the separate completed-tree signal only after processing its blocks. The command source enforces exact sequential replay numbers, and the network path reserves channel capacity before atomically publishing a shared cursor increment.

The verifier rejects a discontinuous or empty batch range and compares the indexed terminal state commitment before allocating the replay record vector. For direct V33, it then binds repository parent/header history to every replay record, generates the native batch run from historical state/tree, and compares the complete `StoredBatchInfo` hash as well as terminal state. Changing a non-state stored field therefore does not pass merely because the final account root matches. The terminal commitment also contains the local block history and timestamp.

The settlement side requires the execution anchor hash to be canonical, below the required finalized head, the batch to be included in the executed counter, and the stored hash to match. It checks the counter crossing at the claimed execution block rather than accepting any old block below finality. The restored local checkpoint is bound to genesis, both chain IDs, diamond, batch/range, execution anchor, stored hash, local header and terminal commitment. A checkpoint above the startup stable prefix is not reused.

Source: [local_finality.rs](https://github.com/syscoin/zksync-os-server/blob/92e08ceb782042f5e7def215d8cf8ba72e0fe6b5/node/bin/src/local_finality.rs), plus the pinned #438 integration/storage/network patches.

Counterexamples considered: valid settlement batch with divergent local replay; correct state root but different stored batch fields; oversized false range; restart with a rewritten replay suffix; two peers simultaneously publishing the same replay height. Each has a corresponding rejection or serialization path in the inspected source. A matching fully completed history remains admissible.

Limits: restored checkpoints are trusted local artifacts whose bindings are rechecked, not independently re-proved native outputs on every restart. Historical pre-V33 batches take the explicit legacy terminal-commitment path. Once published, the loop does not continuously re-prove or retract prior finalized history; the architecture depends on the required settlement certificate's irreversibility and on stable local completed history. A hypothetical violation of those premises was not promoted to an independently reachable defect.

## #439: durable publication lifecycle

The publisher verifies Core's configured genesis, requires an existing canonical journal directory, and serializes publishers with a per-genesis OS file lock. A pending publication is durably written before preparation, and an existing pending record is completed before another chunk is prepared. Pending identity includes the configured genesis, dedicated wallet, exact data and its BLAKE2s blob ID. Prepared signed bytes, transaction ID and publication identity are persisted with file/directory sync before relay.

Retry uses the saved transaction bytes and ID. The wallet relay result must match that ID; an error is not silently accepted unless a subsequent blob observation establishes mined/finalized completion. Receipt state binds the blob ID and requires consistent height/hash fields. An unrelated unconfirmed publisher without a local saved journal produces a wait state rather than immediate new funding. A locally saved unconfirmed transaction is checked for mempool presence. Legacy empty journal recovery is distinct from a normal fresh prepare.

Source: [direct_poda.rs](https://github.com/syscoin/zksync-os-server/blob/25c61f35c618ce063bac83d20552b4018a34fc02/node/bin/src/batcher/direct_poda.rs).

Counterexamples considered: cancellation after prepare but before relay; restart between chunks; concurrent same-journal publishers; stale foreign blob-cache transaction; mismatched genesis or data; wrong relay transaction ID. The durable pending/signed state preserves the retry identity or fails closed in these paths. The source's ordered-blob-ID check also binds every payload chunk to its published opening before entering the loop.

Limits: every publisher using the dedicated wallet must share the canonical journal and obey the lock protocol. The server cannot serialize an unrelated application spending from that wallet through another path. The correctness of recovering the same prepared transaction after a crash inside Core's prepare call is a Core-side prerequisite, covered separately. Neither assumption is evidence that the new server code authorizes duplicate spending.

## #441: receipt absence remains distinct from failure

The wait path binds the configured settlement chain, batch chain, diamond, adapter address, runtime code hash, verification-key hash, full guest public-input statement and canonical finalized block. It performs the adapter verification with the complete derived statement. A false result is absence, followed by a wait for a new finalized header; an RPC or identity error is not converted into absence.

Only explicit HTTP 502–504 transport failures receive two retries. The retry closure captures the same finalized hash and statement, so advancing finality cannot change the proposition midway. The periodic warning timer holds one pinned wait future; it does not cancel and recreate the in-order consumer each minute.

The job-export change hashes the exact same witness encoder on initial write and retry. Existing job reuse checks the complete serialized manifest and encoded witness digest; the destination also includes genesis, settlement chain, diamond, batch number and statement. A reused directory with a different manifest or witness is rejected, while an identical already durable job can be returned without rewriting the witness.

Sources: [direct_receipts.rs](https://github.com/syscoin/zksync-os-server/blob/234857c621643a72023de551c654079493b83cfb/node/bin/src/prover_api/direct_receipts.rs), [direct_gkr.rs](https://github.com/syscoin/zksync-os-server/blob/234857c621643a72023de551c654079493b83cfb/node/bin/src/batcher/direct_gkr.rs).

Counterexamples considered: gateway outage misreported as receipt absence; finalized-head movement during retry; canceled wait losing the current batch; same-height reseal with different statement; changed encoded witness under a reused path. The inspected checks preserve identity or reject each case. Guest-file execution and the proof circuit itself were not re-audited in this supplement; nonzero guest configuration alone is not presented as verification of those components.

## #422/#427: reorg and commit-incarnation checks

The certified execution scan in #422 rejects missing/reordered/duplicate logs, conflicting height/hash pairs, wrong emitters and a log count inconsistent with canonical executed counters. It checks both window endpoints and per-execution-block counter transitions. Strict watchers bypass optimistic log caches and require the actual finalized tag rather than silently degrading to latest.

The #427 change specifically handles a reverted commitment whose stored hash remains present and an identical recommit with a new transaction. It searches the live committed counter, scans affecting reverts, and identifies the surviving commit by block-wide log position. Reverting only later batches leaves an earlier batch intact. Startup sweeps apply revert events to both report and commitment maps, require the two components to agree on transaction and block, and compare decoded stored data with the snapshot's live stored hash. Snapshot advancement checks for an affecting revert during the lookup before inserting each fetched group. If the settlement anchor changes or the tip repeatedly outruns the lookup, it fails closed.

Sources: [#422 util.rs](https://github.com/syscoin/zksync-os-server/blob/aa400ab1c5039df056c55af946a01e98f5a230cf/lib/l1_watcher/src/util.rs), [#427 util.rs](https://github.com/syscoin/zksync-os-server/blob/3fa1cf4446ca11fc1cb205ce421ea110bcd20512/lib/l1_watcher/src/util.rs), [committed_batch_provider.rs](https://github.com/syscoin/zksync-os-server/blob/3fa1cf4446ca11fc1cb205ce421ea110bcd20512/lib/l1_watcher/src/committed_batch_provider.rs).

These predecessor checks were reviewed from exact patch context rather than complete newly fetched repository trees. They establish useful defenses against observable canonical-history inconsistencies; they do not turn ordinary JSON-RPC data into cryptographically proven logs. No new runtime claim is made for this second look.
