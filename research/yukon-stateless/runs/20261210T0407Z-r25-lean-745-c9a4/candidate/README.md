# PR #745-based prefix dictionary: selected qualification candidate

**Selected for the next runtime qualification; the full certificate and official
verification remain pending.** Root selected this exact package in the
2026-12-10 04:02 UTC direction. Toolchain adopted it after checking the frozen
source-tree hash and byte equality of all 754 common security modules. The
healthy common security build continues; full runtime qualification is scheduled
at its next safe module boundary. The earlier #732 package is preserved unchanged.

The upstream #745 source is also still pending: at 2026-12-10 04:04:52 UTC its
published discussion contained only the workflow-dispatch comment, with no
accepting result. Selection and source adoption do not certify this candidate.

The candidate applies the already checked 119-byte tail stream to both packed images
in exact pending commit `fce6f70653e4b22ac2587a5040e8b982af950bba`.
It claims S = 2760, A = 23418, C = 552000, two bytes below that pending source's
claimed A = 23420. Its full certificate and the adapted callers remain unchecked.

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

The union of the `Match.TopP` and `Match.SearchP6` closures contains 754 candidate
modules and no Machine modules. Before applying our header overrides, the only
four source differences from the active shared closure are `SearchChernoff`,
`SearchProb`, `SearchNode`, and `SearchAll`. Their original proof bodies are
identical. After applying the four checked precise headers, every common
security-source hash matches the active build. All remaining non-Machine
sources match the #732 candidate as well. This port requires no restart of that
common security compilation.

The original submission's attribution block remains unchanged. Its credited
lineage includes prasincs, bal7hazar, ty-perbole, suredesigntshirts, ercw, stepsii,
and PRabahy. The candidate introduces only the known prefix-dictionary encoding
and the corresponding proof arguments, bounds, and byte counts.

## Exact source and checks

- Pending base submission Git tree: `7909c4e2cc393667a4c8e348dee395268837c67e`.
- Candidate source tree SHA-256:
  `bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4`.
- The digest hashes sorted relative path, NUL, source SHA-256, newline records.
- 978 regular files, 11 directories, 989 policy entries; 961 base files unchanged.
- Seventeen paths differ: eleven runtime/proof files, four import headers,
  `Solution.lean`, and `claim.json`; no additions or deletions.
- The unchanged policy checker passes: 15,021,604 bytes and no errors.
- Fresh reconstruction matches every materialized draft file exactly.
- Every source in the preserved #732 package hash manifest was checked and still matches.

`prepare_draft.py` records the guarded source transformation. `inputs/` freezes
the fifteen changed helper sources; `inputs-manifest.json` records hashes and
provenance. `changed-files.json` and `all-source-hashes.json` cover the complete
candidate. Reconstruct into a new directory using the pinned Git commit:

```sh
python3 reconstruct.py --checkout ../checkout --output /absolute/new/directory/submission
```

`status.json`, `policy-result.json`, `reconstruction-result.json`,
`image-comparison.json`, `common-security-comparison.json`, and
`pending-receipts.json` preserve the distinction between checked components,
source analysis, and the still-unverified combined candidate.
