# Yukon authentication verified

The official Yukon CLI authenticated account `sidhujag` at `https://api.yukon.org` using the repository Actions secret `YUKON_API_TOKEN`. [Successful run](https://github.com/syscoin/PVUGC/actions/runs/48608296433) checked the pinned official executables, disabled telemetry and trace collection, verified the expected account and credential source, and cleaned temporary files. The secret remains in GitHub; its value was not exported to the research workspace or included in this record.

Workflow commit: `56fc8cca1e5c95cb8250b280a6213d098640e2f0`, branch `ci/yukon-auth-20261210`. [Exact workflow](https://github.com/syscoin/PVUGC/blob/56fc8cca1e5c95cb8250b280a6213d098640e2f0/.github/workflows/yukon-auth-check.yml). [Machine-readable receipt](receipt.json).

The first run was rejected before a runner started because the runner context was used at job scope. The correction moves temporary paths into step scope. All steps of the corrected run passed, including the real authenticated request. This resolves the authentication prerequisite for supported CI submission; it does not prove or submit a competition candidate.

## Continuation

Keep the token in the repository secret and expose it only to the trusted official CLI step in a submission workflow. Do not copy it into source, artifacts, logs or local configuration. Use the successful workflow's executable pins and configuration as the working authentication reference.

R37 remains an incomplete image overlay. Finish its exact Lean Solution, allowed-axiom audit and source-policy checks, then refresh the live verified leaderboard before normal upstream submission. Existing R35 verification remains an independent diagnostic; do not duplicate or cancel it merely to repeat this authentication check.
