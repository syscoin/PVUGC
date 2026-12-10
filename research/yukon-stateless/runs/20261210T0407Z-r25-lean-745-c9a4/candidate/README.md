# PR #745-based prefix dictionary: selected qualification candidate

**Selected for whole-candidate qualification; all 14 runtime prerequisite modules
passed, while the full certificate and official verification remain pending.** Root selected the prefix-dictionary candidate in the
2026-12-10 04:02 UTC direction; the current revision also contains the later
checked import repairs and bounded PairEJ3 proof. Toolchain adopted it after checking the frozen
then-current source-tree hash and byte equality of its 754 common security
modules. The current bounded-proof revision has 758 common modules. The
common security build continues. The exact selected `VfBoot` and `SignBoot`
proofs now passed, together with twelve other runtime prerequisite modules. The
earlier #732 package is preserved unchanged.

The upstream #745 source is also still pending: at 2026-12-10 04:04:52 UTC its
published discussion contained only the workflow-dispatch comment, with no
accepting result. Selection and source adoption do not certify this candidate.

The candidate applies the already checked 119-byte tail stream to both packed images
in exact pending commit `fce6f70653e4b22ac2587a5040e8b982af950bba`.
It claims S = 2760, A = 23418, C = 552000, two bytes below that pending source's
claimed A = 23420. Its adapted startup callers are now checked; its full
certificate and final axiom audit remain pending.

| Image | Pending base | Candidate | Change |
|---|---:|---:|---:|
| Keygen | 5036 | 5036 | 0 |
| Sign | 12392 | 12391 | −1 |
| Verify | 5992 | 5991 | −1 |
| Total | 23420 | 23418 | −2 |

## What is portable

The pending base's `TailLZ`, `MtExpandQ`, `RodecQ`, and `Rod` sources are
byte-identical to the corresponding original #729 modules. Its raw tables and
17-word byte decoder match the inputs of the checked prefix-dictionary proof.
Its sign and verify images both embed `bootDataQ`, so the same change removes
one byte from each image.

The exact checked `TailLZ.lean` source is reused:
`3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185`.
That component previously compiled and passed the permitted-axiom audit. Its
generic run theorem needs only the same 17-word decoder, the 119-byte stream,
and the already decoded 103-word prefix. It does not assume the decoder's
absolute code location.

All RISC-V code words and image code compositions in this candidate are unchanged
from the pending base. No branch encoding or code address changes. The
verifier data shrinks from 400 to 399 bytes and its aligned base remains
0xfffe70. The signer file shrinks from 496 to 495 bytes and its aligned base
remains 0xfffe10. The restored signer data length is 543 instead of 544.

## Caller changes

The pending verifier has three jumps around code stored in gaps. They remain
unchanged. Immediately before `TailLZ.run`, its state `s3` differs from the
103-word decoder's output `s2` only in PC. The candidate supplies the prefix
assumption by `MachineState.getMem_setPC`, then uses the new full 178-word
output directly. Its memory-frame bound is updated from 0xfffda8 to 0xfffa70.

The signer passes `rRo` through its existing pure jump into the same prefix
assumption. Its table endpoint also uses all 178 words directly. The original
12000-step/cycle theorem statement remains unchanged. Data-length statements
in `SgGen` and `RestoreSign` shrink by one; the original initialization
instructions and their proof are retained.

The tail proof now takes 3865 rather than 3861 steps. Therefore:

| Proof quantity | Pending base | Candidate |
|---|---:|---:|
| Verifier startup steps/cycles | 7286 | 7290 |
| `VerifyTopStart` step bound | 260164 | 260168 |
| `VerifyTopStart` ordinary-cycle allowance | 257163 | 257167 |
| Startup term in `VF_OWN` | 7285 | 7289 |
| Aggregate verifier cycle bound | 551375 | 551379 |
| Room below 552000 | 625 | 621 |

The aggregate arithmetic is
`130 * 2263 + 65000 + 30000 + 42400 + 110000 + 1700 + 800 + 7289 = 551379`.
For the signer, the fixed startup work totals 7332 steps/cycles. Adding the
existing generator bounds gives at most 11607 steps and 11957 cycles, leaving
43 cycles below its 12000 cap. These are source proof-bound calculations,
not accepting-run instruction or HASH measurements.

## Shared security sources and attribution

The union of the `Match.TopP` and `Match.SearchP6` closures contains 758 candidate
modules and no Machine modules. Six header-only files differ from #745, alongside the five-file bounded PairEJ3 proof:
`SearchChernoff`, `SearchProb`, `SearchNode`, `SearchAll`, `PairLaw`, and
`PairEval`. The first four narrow umbrella imports. The latter two add the
direct Mathlib imports required by concrete downstream checks after that
narrowing. All six original proof bodies remain byte-identical. The focused
consumer batch passed, and every current common source matches the shared
build. The preserved #732 package remains unchanged.

The original submission's attribution block remains unchanged. Its credited
lineage includes prasincs, bal7hazar, ty-perbole, suredesigntshirts, ercw, stepsii,
and PRabahy. The algorithm change is the known prefix-dictionary encoding with its proof
arguments, bounds, and byte counts. Additional proof engineering makes the
inherited PairEJ3 finite equality tractable without changing its public type.

## Bounded PairEJ3 proof

The original finite equality is now checked through 18 owner blocks, nine
projection blocks, and eight outer result rows. Its original literal declarations
and exported `tX15_eq` type are preserved. Five isolated module builds and the
seven-export axiom audit passed on exact source hashes at 06:00:42 UTC; only
`propext`, `Quot.sound`, and `Classical.choice` occurred. Four helper files are
added and the original PairEJ3 proof wrapper is replaced. This contributes no
image-byte or cycle change. Only source files were adopted; a genuine normal
Lake rebuild and the complete certificate remain separate pending work.

The previous d5e6 source revision is retained under `history/d5e6a19c3a192d33788f61c53cd9f8bfafbbd856a6287e0b6bd688b1b81deb90`.
The earlier runtime/cache identities remain unchanged. The seven-root consumer
batch's 20-module candidate closure is also unchanged, preserving the PairLaw
and PairEval passes without relabeling their receipts.

## Exact source and checks

- Pending base submission Git tree: `7909c4e2cc393667a4c8e348dee395268837c67e`.
- Candidate source tree SHA-256:
  `43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8`.
- The digest hashes sorted relative path, NUL, source SHA-256, newline records.
- 982 regular files, 11 directories, 993 policy entries; 958 base files unchanged.
- Twenty-four paths differ: eleven runtime/proof files, six import headers,
  the replaced PairEJ3 proof and four added helpers, `Solution.lean`, and
  `claim.json`; no deletions.
- The unchanged policy checker passes: 15,034,606 bytes and no errors.
- Fresh reconstruction matches every materialized draft file exactly.
- All 14 runtime prerequisites passed on the exact selected source hashes,
  recorded at 2026-12-10 04:16:40 UTC in `retarget745-runtime-success.json`.
  The rebuilt `TailLZ` took 84 seconds, `VfBoot` 9.3 seconds, and `SignBoot`
  14 seconds; these are compiler times, not measured verification timings.
- Every source in the preserved #732 package hash manifest was checked and still matches.
- The historical runtime receipt retains tree `bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4`.
  `runtime-source-continuity.json` verifies all 14 source hashes and their full
  52-module candidate dependency closure are unchanged in this revision. The
  402-module archived cache closure is unchanged too; it still requires normal
  Lake validation. Neither continuity check is a full certificate.
- `PairLaw` and `PairEval` passed their exact module builds after import-only
  repairs. The coherent seven-root batch completed with exit code 0 at
  2026-12-10 05:46:23 UTC. Historical receipts are preserved byte-for-byte.

`prepare_draft.py` records the guarded source transformation. `inputs/` freezes
the twenty-two changed or added helper sources; `inputs-manifest.json` records hashes and
provenance. `changed-files.json` and `all-source-hashes.json` cover the complete
candidate. Reconstruct into a new directory using the pinned Git commit:

```sh
python3 reconstruct.py --checkout ../checkout --output /absolute/new/directory/submission
```

`status.json`, `policy-result.json`, `reconstruction-result.json`,
`image-comparison.json`, `common-security-comparison.json`, and
`pending-receipts.json` preserve the distinction between checked components,
source analysis, and the still-unverified combined candidate.

## Public note and dependency drafts

`upstream-note.draft.md` is the complete public note. It remains marked
**NOT READY TO SUBMIT** until the exact `Solution.lean` certificate and its
final axiom audit pass; official acceptance remains a separate pending gate.

Yukon dependency eligibility is publication, not acceptance or promotion.
At the recorded public check, #729 was visible to the attribution service;
#745 was publicly visible on GitHub and in submission metadata, but both
attribution endpoints returned HTTP 404. `dependencies.draft.json` therefore
contains the currently available #729 target.
`dependencies.all-sources.draft.json` contains both intended direct sources,
and `dependencies.deferred.draft.json` preserves the exact #745 declaration.
Recheck #745 publication before submission and include it as soon as eligible,
even if evaluation is still pending. If it remains unavailable, retain its
public credit and submit the recorded correction after both archives are
published. No acceptance or promotion wait is required.

These JSON arrays were produced by the CLI's offline `attribution prepare`
command, including both-endpoint file hashes and inclusive LF line ranges.
No public submission or paid attribution review was requested.
