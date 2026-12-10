# Stack review checkpoint — 2026-12-10

Review in progress. This is not a merge or release approval.

## Scope

207 open pull requests inventoried across the execution server/OS, prover, settlement contracts, Core, Geth, Pali, SDK, bridge/indexer/Sentry services, historical crypto compatibility forks and the research repository. Native payment and gas-tank boundaries receive priority. The inventory records exact base/head commits; PR heads will be refreshed before final conclusions.

## Confirmed progress

- Airbender #20 at 02a4060ea2752cdf1d82e18c4b7e48f6385546aa fixes the prior default-Merkle-tree and five bare transcript profile selections. Artifact regeneration and end-to-end CPU/CUDA/RV32/NEVM qualification are separate and remain to be checked.
- OS #31 and Server #445 are fresh staged tank-first and exact-fee drafts. Ledger and rollback traces are in progress; no fee-theft claim has been established.
- Pali #1653 exact-head CI exposes a new branch-allowlist gap: the reviewed SDK build is skipped and downstream jobs try unavailable registry versions. This is a build/qualification defect; full write-up pending independent verification.
- Several stacks branch from earlier parents and exclude sibling dependency repairs or wallet changes. Passing a branch-local check does not qualify their combined integration.

## Running work

Parallel native-fee/ledger, wallet/SDK, and Core/bridge reviews; root is reviewing prover, settlement and broad server changes. No reviewed production code, release pin, or activation flag has been modified. Reports and reproducible evidence will be added here as the review progresses.
