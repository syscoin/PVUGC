# Review method and limits

The user requested a fresh review of the new pushes and all open PRs across the Syscoin stack, with particular attention to zkSYS native payment and the gas tank. This work is a read-only review of product code. Research reports and evidence are published separately under the user's standing authorization to checkpoint work on GitHub. No product branch, release pin, deployment, live transaction, or merge was changed.

## Identity and coverage

The inventory queried 38 named stack repositories and found 224 open PRs in 25 repositories. Head and base identities were refreshed at 2026-12-10 17:21:08 UTC (09:21:08 America/Vancouver); none changed. Exact-head check-runs for all 224 PRs were refreshed at 17:24:24 UTC. Every response was complete at the requested pagination size; no missing pages or failed requests were observed in those refreshes.

The scope comprises 205 code/application/dependency PRs, two research PRs, and 17 documentation PRs. An inventory row is not an approval. The consolidated triage records the actual coverage: metadata/file inventory, patch triage, selected source/caller review, or focused execution. Large foundations and unavailable patch fields are identified explicitly. Core #609's complete patch could not be retrieved; its 1,934-file inventory and selected descendant boundaries were available. Research PRs were inventoried as reports, not independently re-proved scientific results.

Patch snapshots are the GitHub connector's per-file patch JSON. Their SHA-256 values identify that precise serialized representation, not a complete raw git diff. A null patch field is a coverage gap unless separately fetched source fills it. The patch manifest records filenames and missing patch fields. Immutable base/head identities make later reconstruction possible without assuming a moving PR branch is unchanged.

Full source snapshots were compared with Git's blob identity, SHA-1 of `blob <length>\0<bytes>`, and also recorded with SHA-256. A fetched symlink may resolve to its target content; Server AGENTS.md is documented as such rather than claimed to hash to the symlink blob. Some tool-written source copies had an extra trailing newline; this was removed only when doing so exactly matched the upstream blob identity. These were review copies, not product edits.

## Validation and assessment

The patch-risk review workflow was used to separate applicability, impact, likelihood, existing protection, recovery cost, and confidence. Concrete boundary claims name a counterexample and a legitimate control. Known defects receive a revision recommendation; missing evidence is not used to obscure an already established defect. Security-sensitive or consensus changes are not automatic-merge candidates.

Three current structured assessments cover OS #28, Pali #1653 and the legacy Era #28 sync workflow; the original Pali 22ffaf4 assessment is retained as historical evidence. Their JSON is checked against the installed patch-risk-assessment schema. The skill's referenced `patch-risk-validation` semantic command was unavailable: it was absent from the exposed tools/plugin runtime and the shell returned command-not-found. Schema validation does not replace that missing semantic validator; no semantic-validation pass is claimed.

Execution was bounded to useful checks: current Core SHA/WOTS differentials, the warm-cache cases, current Pali Frame tests, a Sysnode capability predicate, Git ancestry controls, and an independent BLAKE2s expected-value check. Reviewed code ran in disposable environments with the isolation described in the component reports. No Rust/Cargo, Forge, full CUDA proof, or physical-device execution was available locally. Hosted check results are identified separately from local execution. A PR body reporting a benchmark is not silently treated as a benchmark repeated here.

CI counts include separate workflows and sometimes an earlier failed run alongside a later successful rerun. They are not counts of independent defects, and a skipped or queued job is not a pass. Representative failures were traced to source and logs; not every failed Core job has been explained. Geth and sysethereum-contracts had neither check-runs nor combined commit statuses at the reviewed heads.

## Reproducibility and decision boundary

The complete research deliverable consists of the main report, per-PR triage, immutable inventory, check snapshot, component reports, concise CI evidence, source/patch manifests and focused validation results. Large raw source mirrors, compiled test binaries and multi-megabyte CI logs are excluded from publication. Their original URLs and hashes remain available in the evidence manifests.

The result is a prioritized review and qualification plan. It is not a proof of cryptographic security, a complete consensus audit of every foundational PR, an attestation of live public-chain configuration, or permission to promote an unqualified candidate.
