# Bounded PairEJ3 proof proposal

Status: **all five proposal modules and the axiom audit passed pinned Lean 4.33.1**.
See `PROOF_REPORT.md` and `adoption-receipt.json` for exact evidence. This directory
is outside the selected candidate; whole-candidate verification and official acceptance
are separate. `prepared.json` retains the original preparation record.

The original source is PR #745 `fce6f70653e4b22ac2587a5040e8b982af950bba`,
`submission/ShrincsGolfCandidate/S2795/PairEJ3.lean`, SHA-256
`2c0b563c0b0589e2f852ab7bb2fc881efbc7f284e24b40042c0ad658f28eb837`.
The original upstream authorship and the repository license continue to apply.
The proposal copies the original `WXa`, `WXa_eq`, and `tX15` declarations textually.
The final `tX15_eq` has its original exact type and proves the original calculation.

## Stages

1. `PairEJ3Data`: original literal generation, in a separate process from the large proof.
2. `PairEJ3Bounds`: generic structural list reconstruction; materialized weight, level sums,
   280 avoided-set terms, owner contributions, projections and grouped terms.
3. `PairEJ3Mapped`: 18 independently kernel-checked owner blocks of width 16 and nine
   projection blocks of width 32; reconstruct the original `KU` and map equalities.
4. `PairEJ3FinalRows`: grouped equality, eight separate outer-row equalities (72 inner rows),
   and symbolic reconstruction using the upstream forcing-combinator equalities.
5. `PairEJ3`: the unchanged exported theorem type.
6. `Audit`: check the exact exported types and print axioms for all original exports and
   the three principal intermediate equalities.

Only ordinary Lean kernel checking is used. No `sorry`, additional axiom, or `native_decide`
is introduced. `clit` proposes literal values exactly as upstream does; all computational
relationships used by the theorem must separately pass the kernel.

## Controlled checking

The toolchain owner must first finish or stop its current guarded build. This harness
never stops another process and refuses to start while the inherited shared build lock
is held. Default invocation is a source-only preflight:

```bash
python3 /workspace/scratch/208b9feaa22d/yukon-proof/decoder/pairej3-bounded/check_shadow.py
```

Only the coordinated toolchain owner should execute:

```bash
python3 /workspace/scratch/208b9feaa22d/yukon-proof/decoder/pairej3-bounded/check_shadow.py --execute
```

The runner uses pinned Lean 4.33.1, one thread, a 6500-MiB Lean cap and the continuous
1536-MiB MemAvailable floor. It acquires the shared nonblocking flock and passes its
file descriptor to each Lean child. Each child has its own process group. The parent
retains the lock throughout the sequence; an orphaned child retains the inherited lock.
Memory stops and interrupts cannot produce passing receipts. All outputs and receipts
remain in this shadow directory. No selected source, manifest, Lake configuration,
or shared artifact is changed.

Successful modules can be reused only when source, compiler, direct import artifacts,
output and log hashes match their receipt. `--only MODULE` runs a single prepared module
with already checked prerequisites; this is not a full-proposal pass. Changing a source
requires refreshing its hash in `prepared.json` before the next run.

Acceptance requires every module and the audit to pass, all recorded source/dependency
hashes to remain stable, and all seven axiom reports to be present and contain only
`propext`, `Quot.sound`, and `Classical.choice` (or a subset). Local passage does not
constitute hosted Yukon acceptance. Adoption would change the candidate source tree,
add four candidate files, and require refreshed manifests, staging and final certificate
verification. The runtime image bytes and S/A/C claim are unchanged.

## Artifact overlay

`artifacts/ShrincsGolfCandidate` contains links to existing shared candidate objects and
the proposal's own checked outputs. The harness never writes through an artifact link.
The source proposal consists only of the Lean files listed in `prepared.json`; exclude
`artifacts/` and all build outputs from any source checkpoint or submission.
