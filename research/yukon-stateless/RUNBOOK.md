# Recovery and checkpoint protocol

## Durable state and authority

Use the current remote head of `syscoin/PVUGC:research/yukon-stateless-20261209` as the durable source of truth. Read the actual head each time; an old chat receipt or remembered SHA is a recovery pointer, not the current state. Work only under `research/yukon-stateless/` on this research branch. The user authorized the draft PR and ongoing research commits during and between executions.

Use the task's hourly trigger as a new opportunity to resume. It does not guarantee any particular invocation duration, uninterrupted multi-hour execution, or concurrency behavior.

## Start of an execution

1. Read the current branch head, STATUS.md, checkpoint.json, and the latest relevant run records.
2. Choose a unique UTC-based run ID with a collision-resistant suffix. Use an isolated local worktree or working directory if local computation is available.
3. Record the observed source head, contract commit, candidate ID, phase, planned partition, and next checkpoint in `runs/<run-id>/progress.json`.
4. Publish that initial plan before expensive work.
5. Resume the first incomplete mathematical or computational step; do not recreate already preserved research unless a concrete verification question requires it.

The bootstrap checkpoint has no active research owner. Future run records may carry `active`, `complete`, `interrupted`, or `blocked` status and a heartbeat timestamp.

## When to commit

Commit and publish:

- Before a long search, Lean build, official verification, context handoff, or environment change.
- After each meaningful candidate change, proof milestone, completed search batch, or rejected direction.
- Approximately every ten minutes of active work when tools are available.
- At the end of an execution, including partial work and failures.

Do not wait for success or for an interruption notice. An abrupt stop cannot perform a final save; only the latest successfully published checkpoint is recoverable. Work after that checkpoint may need to be repeated.

Prefer independently resumable search batches of roughly five minutes where feasible. Save seeds, partition ranges and completed batches as they finish; publish their checkpoint before launching the next expensive batch. For a long process, record its exact inputs and command before launch. Observe it through short tool waits so checkpoints remain possible. A local process/session ID is only a hint; later executions must verify it still exists.

## Required checkpoint content

Keep STATUS.md concise and checkpoint.json current. Include:

- Candidate ID, source revision, pinned contract commit, phase and proof status.
- Complete serialized-size accounting, modeled and measured resource costs, and remaining bounds.
- The exact next command or mathematical step, including input paths, parameters and prerequisites.
- Completed search ranges, pending ranges, next cursor/tuple, deterministic seed or saved generator state, and best candidates so far.
- Actual commands run, exit status, bounded logs, environment/toolchain versions, and failure reasons.
- Incomplete Lean source, theorem names, remaining goals, dependencies, and exact build command.
- Whether a continuation depends on a still-running process or is restartable.

Keep per-run evidence append-only where practical. Correct errors with a dated correction that identifies the superseded claim. Keep the imported baseline unchanged. Store incomplete Lean work under `proofs/work-in-progress/` or its candidate directory, visibly separate from any submission package. Do not call a proof complete if it depends on proof gaps or additional axioms.

For large datasets, save a compact deterministic reproduction recipe, content hashes, completed ranges and the relevant outputs. Do not rely on an expiring URL as the only copy of essential state.

## Publishing without losing concurrent work

For each checkpoint:

1. Read remote head H and its base tree.
2. Reconcile new work with H, preserving all existing files and other runs' evidence.
3. Create the tree and a commit whose parent is H.
4. Update the branch with expected head H and force disabled. With the GitHub connector, use `update_ref(expected_sha=H, force=false)`.
5. If the expected head no longer matches, read the new head and reconcile before another attempt. Never force-push or blindly replace a shared status file.
6. Verify that the published commit is the remote head or a reachable ancestor, and check the required paths/blobs. Record the commit SHA in the run report only after this succeeds.

If a mutation result is ambiguous, inspect the remote state before retrying. Unreferenced blobs or commits are not durable branch checkpoints until a branch points to them. An explicit write denial must not be bypassed; continue permitted local work and report the concrete blocker and unsaved boundary.

## Overlapping executions

Do not assume hourly runs are serialized. Inspect active run records and their recent heartbeat before claiming a task. A recent active run should keep its research partition; select a different useful partition and use unique per-run paths. If no independent work is useful, avoid duplicating its costly job.

A stale heartbeat is not proof that a process is dead. Inspect available execution evidence, then resume from the last durable checkpoint if necessary. Record the prior run and recovered cursor. Check current ownership/progress again before changing shared summaries.

STATUS.md and checkpoint.json are shared summaries. Update them against the current remote head and retain the newest evidence. Do not overwrite another run's progress or replace a fully verified result with a smaller unproved model. Distinguish incomparable candidates and contract revisions.

## Reporting

Report the best fully accounted size, exact proof/implementation status, new work, unresolved obligations and next step. Cite the actual PR or commit. Separate a GitHub preservation receipt from a research result. Do not claim that planned or imported checks ran in this execution.
