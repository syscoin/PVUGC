# Checked bounded PairEJ3 proof

**The complete isolated proposal passed pinned Lean 4.33.1 and its axiom audit.**
Every source remained unchanged during its check; the exact original exported theorem
is now proved through bounded intermediate equalities. This is a checked component,
not a completed whole-candidate certificate or an official Yukon acceptance.

## Provenance and unchanged meaning

The original module comes from PR #745, commit `fce6f70653e4b22ac2587a5040e8b982af950bba`.
Its source SHA-256 is `2c0b563c0b0589e2f852ab7bb2fc881efbc7f284e24b40042c0ad658f28eb837`.
The selected candidate tree observed before adoption is `d5e6a19c3a192d33788f61c53cd9f8bfafbbd856a6287e0b6bd688b1b81deb90`.
The earlier `bcf5…` tree in `prepared.json` is historical preparation context;
the component receipts pin the actual original module and imported artifact hashes.

`PairEJ3Data.lean` textually preserves the original `clit WXa`, `WXa_eq`, and
`clit tX15 := exJ 8 B560 PI R01 WXa 15` declarations. The final theorem has
exactly the original type:

```lean
P512G.tX15_eq :
  P512G.exJ 8 P512G.B560 P512G.PI P512G.R01
    (P512G.wL 0 1024 1434 1024) 15 = P512G.tX15
```

The upstream computation and public names are unchanged. The proof materializes the
weight/level/choice stages, then checks 18 owner blocks of width 16 and nine projection
blocks of width 32. It checks the grouped table and eight outer output rows separately,
then reconstructs the complete equality with generic list lemmas and the upstream
forcing-combinator equalities. No earlier stage is silently assumed or replaced.

## Actual checking evidence

All six Lean processes exited 0. Total process elapsed time was
**294.342 seconds**.
The largest recorded process high-water/RSS sample was
**5,015,824 KiB (4.78 GiB)**.
The minimum observed host MemAvailable across these runs was
**6,757 MiB**, above the 1536-MiB guard.
These are compiler-run measurements, not algorithm instruction or cycle measurements.

| Module | Elapsed | Largest recorded RSS | Source SHA-256 |
|---|---:|---:|---|
| `PairEJ3Data` | 22.565 s | 4.59 GiB | `b92b668ac0f4e313a715019556a287781f46a2dd0bf4b7ce7e371777374885fb` |
| `PairEJ3Bounds` | 156.985 s | 4.78 GiB | `a20b2ce1e63490a4d754ee3f59d5ece96e4097d94fe142c581ab240feabdfd0f` |
| `PairEJ3Mapped` | 70.564 s | 4.03 GiB | `91e21ce695817ba798bc47599c8840bec0563823622473b07b8400a5deac130e` |
| `PairEJ3FinalRows` | 38.163 s | 4.54 GiB | `82fceabc041d03eadc2444d423fd9a349666ccac4a864e0eb7ad08b8dc8618c2` |
| `PairEJ3` | 3.020 s | 3.63 GiB | `62b8e63599c8cbffe8ca0bc52e7f45ac516bc7844ba1141727f8892d6bfe56e7` |
| `Audit` | 3.045 s | 3.63 GiB | `8f66f8089c305787ea4871a0d3dc461879baa117c6be40bea1a7522f4bb2e373` |

The runner used the exact pinned compiler, one thread, a 6500-MiB Lean memory cap,
immediate mimalloc page purging, and the inherited shared-build lock. It wrote all
artifacts in its own directory and checked source, compiler, direct import, output,
and log hashes. The detailed chain is in `adoption-receipt.json`, `shadow-build.json`,
and the per-module `.check.json` receipts.

## Axiom audit

The audit checks the original exported types before printing axioms.

| Declaration | Reported axioms |
|---|---|
| `P512G.WXa` | none |
| `P512G.WXa_eq` | none |
| `P512G.tX15` | none |
| `P512G.tX15_eq` | `propext`, `Classical.choice`, `Quot.sound` |
| `P512G.PairEJ3Bounded.owners15_eq` | `propext`, `Quot.sound` |
| `P512G.PairEJ3Bounded.projected15_eq` | `propext`, `Quot.sound` |
| `P512G.PairEJ3Bounded.grouped15_eq` | none |

There is no `sorry`, `admit`, `native_decide`, or additional axiom. Literal generation
uses upstream `clit`; every relationship needed by the proof is independently checked
by the kernel. The axiom parser requires all seven reports and rejects any additional
axiom or missing/duplicated report.

## Adoption

Adopt only the five `.lean` files listed in `candidate-files.sha256`:
replace `ShrincsGolfCandidate/S2795/PairEJ3.lean` and add `PairEJ3Data.lean`,
`PairEJ3Bounds.lean`, `PairEJ3Mapped.lean`, and `PairEJ3FinalRows.lean` beside it.
Preserve upstream authorship/license attribution. This adds four source entries;
it does not alter the machine images, `claim.json`, `Solution.lean`, or S/A/C.

Do not package `artifacts/`: it contains both the proposal outputs and links to shared
cached candidate objects. The external audit, runner, logs and receipts are research
evidence, not candidate source files.

After adoption, refresh reconstruction inputs, all source hashes, staging and policy
receipts, then resume the full candidate dependency graph and final certificate/axiom
checks. The original flat proof's failures remain accurately classified as resource
stops, not theorem failures. A fresh hosted verification must bind its result to the
new complete source tree; the existing d5-tree CI job does not cover this source change.
