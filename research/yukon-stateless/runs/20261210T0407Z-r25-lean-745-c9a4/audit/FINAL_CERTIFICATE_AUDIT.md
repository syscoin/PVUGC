# Final certificate axiom audit: frozen #745 candidate

Status: **prepared, not run**. No final certificate or axiom result is claimed by
this preparation. The source and runner stay outside `submission/`.

## Exact coverage

The unchanged `verifier/comparator.json` requires one definition,
`ShrincsGolf.Challenge.submission`, and four theorems: `signature_bytes`,
`layout_offsets`, `algorithm_bytes`, and `certificate` in that same namespace.
`verifier/Challenge.lean.in` confirms those statements. The audit prints the
transitive axioms of **all five**, including the definition, and type-checks the
four statements against this candidate's claim: S=2760, A=23418, C=552000,
message=48, secretKey=0, publicKey=32, signature=80.

The complete permitted set is exactly `propext`, `Quot.sound`, and
`Classical.choice`; an export may depend on any subset, including none.

The frozen candidate tree is
`bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4`.
`Retarget745FinalAxioms.prepared.json` pins the audit source, runner, this procedure,
trusted comparator/template, selected `Solution.lean`, and the complete source
tree digest. Refresh those pins after any deliberate source change.

## Invocation by the toolchain owner

1. Finish the current dependency endpoints, then directly compile the exact
   selected `Solution.lean` in the existing shared checkout with pinned Lean
   4.33.1. The trusted Lake project has no `Solution` library, so do not request
   `lake build +Solution`, edit `lakefile.lean`, or fabricate a Lake trace.
   The direct compiler invocation, run by the toolchain owner's receipt wrapper,
   is:

   ```sh
   cd /workspace/scratch/208b9feaa22d/yukon-proof/checkout
   LEAN_NUM_THREADS=1 /workspace/scratch/208b9feaa22d/yukon-proof/toolchain/lean-4.33.1-linux/bin/lake env /workspace/scratch/208b9feaa22d/yukon-proof/toolchain/lean-4.33.1-linux/bin/lean -j1 -M 6500 -DautoImplicit=false -R . -o .lake/build/lib/lean/Solution.olean Solution.lean
   ```

   Preserve the actual compiler log and receipt. The receipt must record
   `status: "passed"`, `exit_code: 0`, `source_unchanged: true`,
   `candidate_tree_unchanged: true`, `trusted_files_unchanged: true`, the absolute
   `source` and `cwd` paths, `source_sha256`, `candidate_source_tree_sha256`,
   actual `command` array, absolute `output` path and `output_sha256`, absolute
   `log` path, and `dependency_build_receipt_sha256`. A recorded `log_sha256` is
   checked when present; the audit always computes and pins the observed log
   hash before and after execution. These values must come from the genuine run.
   The output is
   `checkout/.lake/build/lib/lean/Solution.olean`; no `.trace` is required.
   The audit does not rebuild or independently establish the freshness of every
   dependency artifact; the successful prerequisite builds remain part of the
   evidence.

2. In a coordinated compiler window, run:

   ```sh
   python3 /workspace/scratch/208b9feaa22d/yukon-proof/decoder/run_final_axiom_audit.py --memory 6500 --solution-build-receipt /workspace/scratch/208b9feaa22d/yukon-proof/toolchain/final-solution-build.json
   ```

   The runner checks every selected source against the active build overlay,
   uses the pinned toolchain and a clean Lake import path with the active
   `Solution.olean` first, and validates the actual direct-build receipt, compiler
   log hash, source/tree hashes and artifact hash before and after the audit.
   If the toolchain owner uses another receipt filename, pass that genuine file
   explicitly. The runner does not include
   older integration, transport, or decoder object directories in the import
   path. It runs only the audit module, without launching dependency builds.
   It first takes the same nonblocking exclusive
   `toolchain/shared-build.lock` used by the shared and direct-build runners.
   The Lean child inherits the locked descriptor, so a surviving compiler keeps
   ownership even if its parent process or session is interrupted. A conflicting
   live build causes exit 75 without starting Lean or Lake. Normal audit
   execution also checks host `MemAvailable` every 0.5 seconds and stops only its
   own process group if availability falls below 1536 MiB. The floor may be
   raised with `--memory-floor-mib`, but cannot be lowered below 1536.

3. Inspect `Retarget745FinalAxioms.build.log` and `.build.json`. Success requires
   both process exit 0 and `audit_passed: true`. All five unique export reports
   must be present and every reported axiom must be permitted. Preserve these
   files with the exact successful `Solution` build receipt.

For a source-only readiness check, the runner's `--preflight` flag checks hashes
and export coverage without starting Lean or Lake. Its `prepared_only` result is
not an axiom audit result.

## Failure conditions and limits

Missing or unsuccessful direct-build evidence, a mismatched `Solution.olean`,
an unfinished/stale prerequisite build, source or trusted-file hash changes, missing
exports, mismatched statement types, compiler failure/resource exhaustion,
incomplete/duplicate axiom reports, or any unpermitted axiom (including
`sorryAx` or native-evaluation axioms) block a passing audit result. A nonzero
exit or an interrupted run must not be described as a proof success.
Lock refusal and insufficient memory before startup are explicitly not audit
executions. A memory-floor stop, operator interruption, or runner failure after
startup records a failed audit and cannot produce `audit_passed: true`.

This audit is a local diagnostic on the successfully built exact certificate.
It does not replace trusted challenge-definition comparison, independent kernel
replay, archive-policy validation, or the unchanged official `scripts/run.py`
acceptance workflow. Hosted acceptance may follow upload; it is required before
claiming an accepted result, not as a circular prerequisite to opening the PR
that triggers that verification.
