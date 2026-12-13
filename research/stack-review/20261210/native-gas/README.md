# Native payment and gas-tank review

- [Native fee review](native-fee-review.md): OS #31 and Server #445 accounting, storage, rollback, admission and receipt paths.
- [OS #28 allocator finding](os28-allocator-finding.md): deterministic candidate guest allocation failure, exact source chain, controls and repair guidance.
- [Allocator regression harness](os28_no_grow_regression.rs): supplied for an environment with the pinned Rust toolchain; not executed in this review.
- [Allocator source manifest](allocator-source-manifest.json): independently verified candidate and Rust-library blob identities.
- [Current native source manifest](source-manifest.json) and [legacy tank/token manifest](legacy-manifest.json).

Use the root [report](../REPORT.md), [inventory](../inventory.json), [per-PR triage](../triage.json), and [latest exact-head checks](../exact-head-checks.json) for the cross-stack decision. The synthetic/public route distinction and the wallet's zero-state-gas mock envelope are material limits on claims of end-to-end tank compatibility.
