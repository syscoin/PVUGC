# Accepted keygen plus the checked prefix-dictionary startup

**Selected hybrid candidate: S = 2760, A = 23356, C = 552000. The complete hybrid certificate and its final axiom audit are pending.** The recorded official best is PR #738 at A = 23394. This candidate would improve that result by 38 bytes if its complete proof and the official isolated verifier pass.

The exact accepted source is jerryfane's PR #738, commit `8ff2aff450a5394148651e617c124ec061a68ff8`, submission Git tree `518957422a1fc27202535781d399a3efbaf1746b`, submission ID `fd546e0c-8d00-48e9-bfc3-8cc4bdf0f704`. Its official result is recorded at https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885. The displayed promoted PR head is a different commit; reconstruction uses the accepted commit above.

The draft takes that accepted keygen image and its four supporting proof modules exactly, while retaining the R25 signer and verifier derived from ercw's PR #745 at `fce6f70653e4b22ac2587a5040e8b982af950bba`. R25's additional encoding contribution remains exactly two bytes: one in each of the signer and verifier. The 62-byte keygen saving is inherited from #738. The older source credits remain in `Solution.lean` and in the public note.

| Image | Accepted #738 | Previous R25 | Hybrid |
|---|---:|---:|---:|
| Key generation | 4974 | 5036 | 4974 |
| Signing | 12400 | 12391 | 12391 |
| Verification | 6020 | 5991 | 5991 |
| Total A | 23394 | 23418 | 23356 |

The frozen source tree is `91796ded4b7c74e4ec844a21978e257e47809cdb6a2a51aef667bf223b5eb44c`. It contains 982 regular source files, 993 policy entries, and 15,028,486 source bytes. The unchanged source-policy checker passes. A fresh reconstruction independently reproduced all file hashes. The source-tree encoding is SHA-256 over sorted `relative_path + NUL + SHA256(file) + LF` records.

## Exact changes and proof boundaries

There are eleven differences from preserved R25 tree `43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8`:

- Five exact accepted files: `ImgKeygen`, `KgDec`, `RodInit`, `KeygenTop`, and `TreeAllAt` in `ShrincsGolfCandidate/Match/Machine`.
- Four already passing, body-preserving `Mathlib.Data.List.GetD` imports in `SrBatch`, `SrCall`, `BudCode`, and `FoldRun`.
- The `Solution.lean` claim and attribution comment, and `claim.json`, updated to A = 23356.

The shared signer/verifier instruction lists and all their stored data are byte-identical to R25. The hybrid keygen instructions and stored data are byte-identical to accepted #738. The fifteen keygen-module instruction lists consumed by the signer and six verifier-module lists consumed by keygen are declaration-identical across those sources. All raw table values agree. `hybrid-comparison.json` records image hashes, source hashes, addresses, cost arithmetic, and the precise limits of this static check.

The original 754-module common security development agrees exactly between accepted #738 and exact #745. The selected bounded PairEJ3 proof and earlier direct imports remain. The selected security closure has 758 modules; only the new, checked `BudCode` import differs from R25 within that closure. No unpassed PairEJ2 proposal is included. The final Solution import closure has 979 candidate modules; the obsolete `KgPrefix` module is no longer imported.

Previous decoder, startup, and proof-component receipts retain their original source identities. Changing the keygen image changes some imported module dependencies, so historical R25 runtime passes are not relabeled as hybrid runtime passes. Normal Lake hash checks and a complete fresh hybrid Solution/audit are still required. `source-continuity.json` lists exactly which historical runtime dependency closures changed.

## Reproduce

Use the exact pinned upstream checkout and a destination outside it:

```sh
python3 reconstruct.py --checkout /path/to/upstream --output /path/to/fresh/submission
python3 /path/to/upstream/verifier/check_submission.py /path/to/fresh/submission
```

The reconstructor starts from accepted #738 and applies 43 frozen overrides plus removal of the unused accepted `RodecNib` file. Those operations reproduce the R25-derived file set with the five accepted keygen files. It independently writes `changed-files.json` and `all-source-hashes.json` beside the reconstructed `submission` directory. It refuses an existing output directory, output inside the source checkout, unsafe paths, and mismatched hashes.

The trusted contract remains `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`; Lean remains `leanprover/lean4:v4.33.1`. Complete dependency pins are recorded in `pins.json`. The candidate changes no trusted verifier, semantics, statement, toolchain, or dependency pin.

Passing the complete local Solution build, final export/axiom audit, and source policy establishes readiness to upload for normal hosted verification. Official acceptance requires its successful isolated run and may follow that upload. The public draft remains **NOT READY TO SUBMIT** until the local completion checks pass.

The shared source overlay was adopted at 07:08:33 UTC with the exact eleven-file manifest; all 37 trusted files were unchanged and no compiled artifacts were copied. The unchanged CI preparation wrapper also passed its source-only integration check in 3.485 seconds (`ci-r25/local-preflight738-receipt.json`). That result covers reconstruction, hashes, claim and policy; it is not a compiler or comparator success.
