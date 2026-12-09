# Bootstrap preservation record

Time: 2026-12-09T05:50:15Z

## Request

Jagdeep authorized saving Yukon signature research in a dedicated Syscoin GitHub PR, with checkpoints both inside long executions and between scheduled runs.

## Actions completed before publication

- Located the exact original `Yukon-2761-preflight.zip`.
- Read the recovered README, Lean source, Python source and recorded outputs.
- Computed the archive SHA-256 and Git blob ID; preserved the ZIP and all nine original text files unchanged.
- Checked that the selected repository is accessible and writable, and found no existing Yukon PR or matching research branch.
- Created a dedicated research branch from `fcc7929e04a913eca73ae176279d0021f0d88fad`.
- Prepared the status, machine-readable checkpoint, provenance manifest and recovery protocol.

No signature experiments, Lean builds, or official Yukon verifier runs were performed during this bootstrap. The prior output files remain labeled as imported evidence.

## Corrections carried into future research

The original archive is a format/search preflight. The 0.012% figure is a modeled margin under the universal cycle limit; it does not prove the required signing compression budget. The pair-count estimate is a Poisson approximation. The integer-codec round trips do not test the actual cryptographic implementation.

## Next step

Resolve the current upstream contract and compare it with the historical PR #698 revision. Resume using checkpoint.json and RUNBOOK.md. Record each actual execution in a fresh run directory.
