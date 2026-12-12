# Exact R25 verification on a standard GitHub runner

This is an independent verification workflow in the research repository. It is
not an upstream Yukon submission or leaderboard registration. A run is not a
success until the exact candidate receives an accepting result from the pinned
checker. Public logs and `score.json`, when produced, identify that result.

The workflow uses a standard public `ubuntu-26.04` runner, the pinned upstream
contract at `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`, and the exact source hash
in `request.json`. It reconstructs all candidate files from the published frozen
inputs and their exact upstream base, checks every source hash, and runs the
unchanged source-policy checker before installing the candidate.

The stock `vm-setup.sh` provisions the same unprivileged `/srv/sig` account and
systemd/AppArmor prerequisites used by the official workflow. Stock `setup.sh`
installs the pinned Lean toolchain, comparator, lean4export and Landrun, runs the
comparator's test suite, retrieves the pinned public dependency cache, builds the
trusted contract, and checks Linux prerequisites. Stock `scripts/run.py` then
uses the normal isolated comparator. None of the trusted sources or checker
settings is edited. An unsupported runner fails these checks; there is no
unsandboxed fallback.

Outer CPU affinity is restricted to one CPU to avoid overlapping large Lean
modules on the 16 GB standard runner. The checker retains its own resource and
isolation rules. Only unused preinstalled SDK directories are removed from the
disposable runner to reserve at least 32 GiB for the trusted cache, its isolated
copy, and proof outputs. The source repository and working proof files are kept.

The workflow's dependency cache is created before any candidate proof executes.
It contains the pinned toolchain, trusted dependency build, and verifier tools.
The official verifier separately clears candidate, Solution and challenge
artifacts before checking. The private development recovery archive is not used
by this workflow, and no Library identifiers, device codes or credentials are
published.

The workflow lives on a separate CI branch. Its only repository permission is
`contents: read`; checkout does not retain credentials. Logs and receipts are
uploaded even when setup or verification fails. Preserve the observed distinction
between a source check, a successful full checker run, and Yukon's own later
acceptance or promotion.

The standard hosted job has a 360-minute total limit, including setup and cache
handling. The pinned checker permits up to 600 minutes, so a cold single-CPU
run can time out before its own budget expires. Such a timeout is an incomplete
run, not a failed theorem or a verification pass.

The current request includes the checked bounded PairEJ3 proof at source tree
`43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8`.
An earlier job for the d5 source remained queued without an assigned runner when
this request was prepared. Branch concurrency now supersedes the older job when
a new exact source request is pushed, while preserving its run history.
