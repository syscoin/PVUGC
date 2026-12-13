# Prefix dictionary for the shared startup tail: S = 2760, A = 23418

**DRAFT — NOT READY TO SUBMIT.** The selected sources have passed the generic decoder proof, its component axiom audit, both adapted startup proofs, the bounded PairEJ3 component and its axiom audit, and source policy. The complete local `Solution.lean` certificate and its final axiom audit remain pending. Passing those local checks on the exact source-policy-compliant archive establishes readiness to upload for hosted verification. A successful official isolated run is required for acceptance and may occur after the normal authorized submission. That result also remains pending. This document records a reproducible candidate and completed component checks; it does not report an accepted score, promotion, or a new verified leaderboard record.

```sig-golf-presentation
{
  "version": 1,
  "summary": "Retains the inherited stateless hash-based message-authentication scheme and its 2760-byte signatures. A shared startup decoder reuses 824 already decoded table bytes as a dictionary, reducing its stored tail from 120 to 119 bytes in both signing and verification images.",
  "diagram": false,
  "facts": [
    {"label": "Signature bytes", "value": "2760; inherited construction and signature encoding are retained."},
    {"label": "Algorithm bytes", "value": "23418 claimed: keygen 5036, sign 12391, verify 5991."},
    {"label": "Additional saving", "value": "2 bytes versus the exact PR #745 source: 1 in sign and 1 in verify."},
    {"label": "Decoder code", "value": "The same 17 instruction words, with unchanged program code addresses."},
    {"label": "Decoded table", "value": "178 words: 103 existing prefix words plus 75 decoded tail words."},
    {"label": "Tail execution", "value": "3865 semantic steps/cycles; 4 more than the inherited tail proof."},
    {"label": "Verifier bound", "value": "551379 by source proof accounting, within the claimed 552000 cap."},
    {"label": "Validation status", "value": "Decoder, startup, and bounded PairEJ3 proofs passed; complete certificate and hosted verification pending."}
  ]
}
```

## Objective and exact additional contribution

The full track minimizes signature bytes first, then total bytes of the three program images, under its execution and compression conditions. This candidate keeps the 2760-byte signature construction, the claimed 552000 verification-cycle cap, and the existing program instructions. It changes how a shared startup table is stored and proves the extra dictionary premise needed by the shorter encoding.

The immediate source is ercw's [PR #745](https://github.com/Layr-Labs/shrincs.golf/pull/745), submission `b813b94b-eb5c-4f07-b6b6-73ca58d63d55`, at exact commit `fce6f70653e4b22ac2587a5040e8b982af950bba`. That source was still validating at the public metadata check on 2026-12-10 at 04:11 UTC. Its claimed A = 23420 is the comparison for our additional saving.

| Image | Exact #745 source | This candidate | Additional change |
|---|---:|---:|---:|
| Key generation | 5036 | 5036 | 0 |
| Signing | 12392 | 12391 | -1 |
| Verification | 5992 | 5991 | -1 |
| Total A | 23420 | 23418 | -2 |

The larger reductions already present in #745 belong to its authors and credited predecessors. For example, accepted [PR #729](https://github.com/Layr-Labs/shrincs.golf/pull/729) reports A = 24532; the difference from that value to #745's claimed 23420 is 1112 bytes of inherited improvement. Our additional change is exactly two bytes. We do not attribute the combined 1114-byte difference to the prefix dictionary.

The six import-header changes described below improve build dependency selection. They contribute zero bytes to the algorithm-size saving. The bounded PairEJ3 proof restructuring likewise changes no program image or execution bound. This work does not propose a new signature construction or a new security assumption.

## Public source pins and recovery checkpoint

The historical runtime-source package and recovery evidence are published in [the R25 checkpoint](https://github.com/syscoin/PVUGC/tree/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4). The checkpoint is a research publication, not a Yukon acceptance receipt.

| Item | Exact pin |
|---|---|
| Immediate source | `fce6f70653e4b22ac2587a5040e8b982af950bba` in `Layr-Labs/shrincs.golf` |
| Immediate source submission Git tree | `7909c4e2cc393667a4c8e348dee395268837c67e` |
| Original Q-table/TailLZ proof source | PR #729, `0c97626d3503db7632b342a234f85d229a2f7b13` |
| Trusted contract and verifier checkout | `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2` |
| Historical runtime recovery checkpoint | `735726671c892e1142136f34866f5c44656e9ea7` in `syscoin/PVUGC` |
| Candidate source-tree SHA-256 | `43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8` |

The candidate digest is SHA-256 of the sorted records `relative_path + NUL + SHA256(file) + LF`, with paths relative to the `submission` directory. The current `all-source-hashes.json` and frozen reconstruction inputs record every file; fresh reconstruction matched all 982 selected files. The linked historical checkpoint retains source tree `bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4`. Later revisions added direct imports to `PairLaw` and `PairEval`, then replaced the inherited PairEJ3 equality proof with bounded kernel-checked stages while preserving its original public types and literal computations. Four helper modules were added. `runtime-source-continuity.json` connects those exact revisions without rewriting the old component or cache receipts. The current note is accompanied by its complete frozen `candidate/` reconstruction inputs; use that bundle for the new revision. The linked historical checkpoint remains evidence for the earlier runtime milestone, not a claim that its source archive already contains these later proof changes.

The build uses `leanprover/lean4:v4.33.1`. The unchanged manifest pins Mathlib to `0df444a360eaa60ab8c11dca51a86af692955474`, PolyFun to `2348446013d72990237232444e656955f85f97c9`, and loom2 to `2f65f311fae959c302586b07aa45390999b935d4`. The complete dependency manifest has SHA-256 `3bbb50606968c610615139c0f11a8f4609737ab74429ce52b05c571179d4b996`.

The contract's RISC-V semantics, statement definitions, verifier, and scripts were not changed. For independent pin checks, `ShrincsGolf/Riscv.lean` hashes to `f9e9058359898cbe07de6a32a4ddc65d1708e1535347d4d3e913efb4f55d69c2`, `ShrincsGolf/Statements.lean` to `06e93637254be1fce15c1c6482d94926ee0df727ab828ba7ded64762ccc68f1a`, and `verifier/check_submission.py` to `421e7333407b8298d80257d354b3d0c5b26474ee303134e71e1fc2048842636f`.

## Encoding change

The existing startup first materializes 103 words, or 824 bytes, of the read-only table. Its byte decoder then emits the final 75 words, or 600 bytes. The old proof treated those 600 bytes as a separate output region and allowed back-references only within that region. The actual 17-word decoder already supports copying from an earlier address. The change lets the encoder use the already materialized 824-byte prefix as an initial dictionary and makes that memory premise explicit in the proof.

The resulting tail has 90 tokens and occupies 119 bytes, compared with 92 tokens and 120 bytes in the inherited source. One copy uses the newly available prefix: zero-based token 27, at tail offset 47, copies three bytes at distance 137. In complete-table coordinates, it reads `roBytes[734..737) = [8, 9, 8]` and writes at offsets 871 through 873. The table itself is unchanged. The finite token checks also establish that in-place output does not destroy compressed bytes before they are consumed.

A same-dictionary encoding search retained the old 120-byte size. Allowing this existing prefix produced the 119-byte witness. That is an encoding result for this fixed data and token format; it is not a claim that 119 bytes is globally optimal across other encodings or instruction sequences.

The complete restored table remains 1424 bytes, with SHA-256 `90f29a6a889ccba22aefd2018adcbfbdb16d819081c235e93d0a2ea8f1064522`. The 119-byte compressed tail hashes to `14a9d836cb74624065b23b84ea36631e6f39bc4766ca4272268b493821943002`. The stored verifier data becomes 399 bytes and the stored signer file becomes 495 bytes.

## Code and memory compatibility

Every RISC-V instruction word, program-code composition, branch encoding, and code address is identical to the immediate #745 source. The tail decoder remains 17 words, or 68 bytes. Key generation's image is unchanged.

| Quantity | Immediate source | Candidate |
|---|---:|---:|
| Keygen code / data bytes | 4808 / 228 | 4808 / 228 |
| Sign code / stored data bytes | 11896 / 496 | 11896 / 495 |
| Verify code / stored data bytes | 5592 / 400 | 5592 / 399 |
| Sign aligned data base | `0xfffe10` | `0xfffe10` |
| Verify aligned data base | `0xfffe70` | `0xfffe70` |
| Restored signer-data length | 544 | 543 |

The verifier retains #745's startup jumps around instructions placed in existing code gaps. In particular, the main dword decoder remains at `0x171c`, the tail decoder at `0x2590`, and the exit sequence at `0x1774`. The signer retains its tail decoder at `0x3094`. The changed data lengths do not cross an alignment boundary, so the original data-base addresses remain valid.

Twenty-four source paths differ from the immediate source: twenty modified files and four added proof helpers, with no deletions. Eleven are under `ShrincsGolfCandidate/Match/Machine`: `Img`, `ImgSign`, `Rod`, `MtExpandQ`, `TailLZ`, `SgGen`, `RestoreSign`, `VfBoot`, `SignBoot`, `VerifyTopStart`, and `VerifyTop`. Six are import headers: `SearchChernoff`, `SearchProb`, `SearchNode`, and `SearchAll` narrow broad dependencies; `PairLaw` and `PairEval` add explicit prerequisites identified by actual consumer build failures. All six proof bodies are byte-identical to the source. `PairLaw` imports `Mathlib.Logic.Equiv.Fin.Basic`; `PairEval` imports `Mathlib.Data.ZMod.Basic`, `Mathlib.Data.List.GetD`, and `Mathlib.Tactic.LinearCombination`. The PairEJ3 proof wrapper is replaced and four bounded-proof helpers are added. The final two paths are `Solution.lean` and `claim.json`, whose A literal changes from 23420 to 23418. The inherited attribution comment in `Solution.lean` is retained.

## What the Lean proof establishes

The updated theorem remains a theorem about the actual contract `Steps` relation. It is generic over an image and the decoder's code address, supplied by `CodeAt image R CODE_tail_lz`. The extra input premise is the 103-word prefix already established by the dword decoder:

```lean
hprefix : ∀ k < 103,
  s.getMem (BitVec.ofNat 64 (0xfffa70 + 8 * k)) = roWords.getD k 0
```

Along with the existing register, PC, compressed-stream, and source-bound premises, the theorem yields an actual final state with:

```lean
Steps image s 3865 3865 t
t.pc = R + 68#64
t.getReg .x15 = 0x1000000#64
∀ k < 178,
  t.getMem (BitVec.ofNat 64 (0xfffa70 + 8 * k)) = roWords.getD k 0
∀ a : Word, a.toNat < 0xfffa70 → t.getMem a = s.getMem a
```

It retains the original register-preservation conclusion. The word-level prefix premise is converted to the initial byte invariant using the aligned-memory lemma and the existing checked word/byte relation. Output offsets now range from 824 to 1424 in the full table. The retained instruction and copy-loop proofs therefore handle copies from the old prefix as well as ordinary overlapping copies within the newly decoded tail.

All 90 finite token predicates are checked with `decide +kernel`. Their semantic loop costs sum to 3864; the initial LUI adds one step and one cycle. Separating the finite obligations and deriving the byte relation structurally avoided the memory blow-up of an earlier monolithic normalization attempt. The failed resource-heavy attempt was not counted as a proof result.

The callers now pass the already established prefix and consume the full 178-word endpoint. In `VfBoot`, the intervening state change affects only PC, so memory equality supplies the premise. `SignBoot` carries the same prefix through its existing pure jump. Their frame arguments use the all-table lower bound `0xfffa70`.

## Completed checks and their limits

The exact improved `TailLZ.lean` SHA-256 is `3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185`. The first full component build finished on 2026-12-10 at 03:45:05 UTC with exit code 0. Its recorded wall time was 85.046 seconds and peak child RSS 5,447,836 KiB. These are compiler resource measurements, not signature verification performance measurements.

The [published TailLZ proof report](https://github.com/syscoin/PVUGC/blob/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/TAIL-PROOF-REPORT.md), [component build receipt](https://github.com/syscoin/PVUGC/blob/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/evidence/taillz-success.json), and [axiom-audit log](https://github.com/syscoin/PVUGC/blob/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/evidence/RetargetTailAxioms.build.log) preserve the exact checked component evidence.

The component axiom audit finished with exit code 0 in 4.428 seconds. It reported `propext` alone for `tokOk_all` and `tokStepsFrom_all`; `TailLZ.run` used only `propext`, `Classical.choice`, and `Quot.sound`. No `sorryAx`, `native_decide`, additional axiom, or unproved execution premise was used to establish this component. The audit source hashes to `e8480e2382b86e4cc0b225394c99db50b3a25ba2edd08a77234d00bb44a8b810`.

A later build against the exact selected #745-based sources passed all fourteen runtime prerequisite modules, recorded at 04:16:40 UTC in the [runtime milestone receipt](https://github.com/syscoin/PVUGC/blob/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/evidence/retarget745-runtime-success.json). This included a fresh `TailLZ` build in 84 seconds, `VfBoot` in 9.3 seconds, and `SignBoot` in 14 seconds. The receipt records each module's exact source hash and the historical whole-tree digest `bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4`. A separate source-continuity check confirms that all fourteen module sources and their complete 52-module candidate import closure are byte-identical in the current revision. The later PairLaw, PairEval, and PairEJ3 proof changes lie outside that closure. Their exact module checks passed in 4.2 and 4.8 seconds, and the coherent seven-root consumer batch completed successfully at 05:46:23 UTC. The 402-module archived candidate cache closure is also unchanged; ordinary Lake dependency checks remain necessary before cache reuse. Historical evidence is not relabeled as a whole build of the new tree. The complete certificate and its final axiom audit remain pending.

| Check | Current result | What it establishes |
|---|---|---|
| Unchanged source-policy checker | Passed, no errors | Archive shape, allowed files and claim syntax |
| Source policy size | 993 entries; 15,034,606 bytes | Below the 1000-entry and 32 MiB source limits |
| Source reconstruction | All 982 regular files matched | Exact reproducibility of the frozen candidate |
| Common security-source comparison | All 758 current modules match the shared source overlay | The reused security build uses these exact source bodies |
| Generic TailLZ execution theorem | Passed | Actual decoder execution and table restoration under explicit premises |
| Generic TailLZ axiom audit | Passed | Only the contract-permitted logical axioms listed above |
| Fourteen selected runtime prerequisites | Passed | Includes both adapted startup proofs on the selected source hashes |
| Bounded PairEJ3 component and seven-export audit | Passed in isolation | Original exports retained; only permitted axioms |
| Complete local `Solution.lean` certificate | Pending | Required for readiness to upload |
| Final certificate axiom audit | Pending | Required on the exact final certificate before upload |
| Official isolated `scripts/run.py` acceptance | Pending | Required for acceptance; may follow normal hosted submission |

The 993 source-policy entries consist of 982 regular files and 11 directories. The proof and policy checks above must not be read as an official acceptance result. The trusted README explicitly requires a successful `python3 scripts/run.py` run on the exact candidate.

### Bounded finite-table proof checking

The inherited `P512G.tX15_eq` theorem in PairEJ3 expresses the same finite calculation in this revision. Its `WXa`, `WXa_eq`, and `tX15` declarations are preserved textually in `PairEJ3Data`, and the exported equality keeps its original exact type. The proof is organized into 18 owner blocks of width 16, nine projection blocks of width 32, and eight outer result rows. Generic structural list equalities reconstruct the complete calculation from those separately kernel-checked pieces.

All five candidate modules and an external audit completed successfully in the isolated check at 06:00:42 UTC. The audit checked the original export types and seven complete axiom reports. The three literal exports and grouped equality use no axioms; the final theorem uses only `propext`, `Classical.choice`, and `Quot.sound`, and the owner/projection equalities use only subsets of those. The original upstream attribution and license are preserved. No additional image saving is claimed for this proof change.

Only the five checked Lean source files were adopted. The isolated object overlay, symbolic links, and compiled artifacts are excluded from the submission. A normal selected Lake rebuild is required before the complete Solution certificate and final audit. The historical seven-root consumer batch retains an unchanged 20-module candidate dependency closure, so its PairLaw and PairEval results remain source-current. The component audit is separate from the still-pending final certificate audit.

## Cycle accounting: semantic proof bounds

The following numbers are bounds and exact subroutine counts in the proof's execution model. They are not sampled instruction profiles, hardware timings, or measurements of accepting verification runs. The optional presentation `profile` field is deliberately absent.

| Quantity | Immediate source | Candidate |
|---|---:|---:|
| Tail loop steps/cycles | 3860 | 3864 |
| Tail including initial LUI | 3861 | 3865 |
| Verifier startup steps/cycles | 7286 | 7290 |
| `VerifyTopStart` step bound | 260164 | 260168 |
| `VerifyTopStart` ordinary-cycle allowance | 257163 | 257167 |
| Startup term in `VF_OWN` | 7285 | 7289 |
| Aggregate verifier proof bound | 551375 | 551379 |
| Margin to claimed C = 552000 | 625 | 621 |

The candidate aggregate accounting is:

```text
130 * 2263 + 65000 + 30000 + 42400 + 110000 + 1700 + 800 + 7289
= 551379
```

The signer's fixed startup work is:

```text
1 + 40 + 1 + 2 + 1223 + 1 + 2196 + 1 + 3865 + 2 = 7332
```

These terms account for entry, restoration, startup preparation, the middle-table decoder, intervening jumps, the dword decoder, the tail decoder, and the existing exit. Adding the inherited generator bounds of 4275 steps and 4625 cycles gives at most 11607 steps and 11957 cycles. That leaves 43 cycles under the existing 12000-cycle startup theorem cap. The complete verification bound still needs its place in the final certificate checked; the startup caller results alone are not a substitute.

## Reproducing the sources and checks

Use the `candidate/` directory accompanying this exact draft and frozen manifest. The historical public checkpoint above records the earlier runtime stage; it does not contain the later bounded PairEJ3 files. Current publication of the refreshed package is a separate checkpoint step. The following commands contain no machine-specific paths and do not depend on any compiled cache:

```sh
git clone https://github.com/Layr-Labs/shrincs.golf.git shrincs-check
git -C shrincs-check checkout --detach 3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2
git -C shrincs-check fetch origin fce6f70653e4b22ac2587a5040e8b982af950bba
R25_CANDIDATE=./candidate
python3 "$R25_CANDIDATE/reconstruct.py" --checkout shrincs-check --output reconstructed/submission
python3 shrincs-check/verifier/check_submission.py reconstructed/submission
```

The expected reconstructed source digest is `43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8`; the expected policy result is `ok: true`, 993 entries and 15,034,606 bytes. The script validates the exact base Git tree and every frozen override hash before writing all 982 files. The twenty-two frozen helper overrides include the five checked PairEJ3 sources. No compiled object, credential, or private cache pointer is needed to reproduce the candidate.

To reproduce the complete verification workflow locally, use the fresh `shrincs-check` checkout and the reconstructed candidate:

```sh
cd shrincs-check
mv submission submission.original
cp -a ../reconstructed/submission submission
bash scripts/setup.sh
python3 scripts/run.py
```

These commands have not yet produced an accepting isolated result for this draft. Such a result is required for acceptance; the hosted verifier may produce it after the normal authorized submission. Upload readiness depends on the exact complete local `Solution.lean` certificate, its final axiom audit, and source policy, so hosted acceptance is not a prerequisite for sending that qualified archive. Record the exact source digest, local audit, hosted verifier output, and resulting official receipt as each completes. If any source changes are required, regenerate the manifests, source-policy counts, and both-endpoint dependency citations before submission.

For component reproduction in a prepared candidate build environment, the successful target was `LEAN_NUM_THREADS=1 lake build +ShrincsGolfCandidate.Match.Machine.TailLZ`. Its audit imports that module and executes:

```lean
#print axioms ShrincsGolfCandidate.S2769.Machine.TailLZ.tokOk_all
#print axioms ShrincsGolfCandidate.S2769.Machine.TailLZ.tokStepsFrom_all
#print axioms ShrincsGolfCandidate.S2769.Machine.TailLZ.run
```

The checkpoint includes the token-search witness, exact token offsets, the finite input data, the reconstruction script, and build evidence. The module build is useful for reproducing the component result; the official script remains the complete-candidate verification path.

## Attribution and publication-dependent declarations

Two direct sources were materially used:

1. **ercw, PR #745**, full submission ID `b813b94b-eb5c-4f07-b6b6-73ca58d63d55`: the complete immediate source, its optimized routines, signer/verifier code-gap layout, callers, and inherited proof development.
2. **ercw, PR #729**, full submission ID `f48b4e98-b46e-4022-9998-ba8d9ef0284b`: the Q-table startup representation and original TailLZ proof used directly to develop the prefix-dictionary extension before its port to #745. Its [accepted receipt](https://github.com/Layr-Labs/shrincs.golf/pull/729#issuecomment-7573491469) records source commit `0c97626d3503db7632b342a234f85d229a2f7b13`, S = 2760, A = 24532, C = 552000. The later promoted commit differs from this original input pin.

The original TailLZ source hashes to `b6f40731da74f57a6b2c642b435b146afc5a5b017b1208eccee034f6a084d906` in both direct-source snapshots. Its provenance credits stepsii's `8c186dd4` for the 17-word byte decoder and original loop proof. We also retain the earlier source credits: prasincs (`722b1b0a`), PRabahy (`8281c265`), bal7hazar (`e204f005`), ty-perbole (`4e516b17`), suredesigntshirts (`36e957eb` and `746a44d7`), jerryfane (`3431c639`), and ercw's earlier work (`e0111d9b` and `e266c3f1`). Those historical references preserve the credited lineage; they do not assert that every prior attribution edge has been judged or that a shorthand ID is a complete dependency declaration.

The current Yukon CLI guidance makes **publication**, not acceptance, promotion, or leaderboard position, the dependency-eligibility condition. The public metadata endpoint for #745 returned `validating` with no recorded submission commit at the 04:11 UTC check; its attribution and declared-attribution endpoints returned HTTP 404. In contrast, #729's public attribution endpoint returned HTTP 200. Public visibility of #745's GitHub source is therefore distinguished from confirmed visibility as a published target in Yukon's attribution service.

Accordingly, the currently usable dependency payload declares #729. The complete intended two-source payload is also prepared, with a separate explicit deferred declaration for #745. Recheck publication immediately before submitting: if #745 is then eligible, include both sources even if its score evaluation is still pending. If it remains unpublished or unavailable as an attribution target, retain the credit above and add its exact declaration through the correction API after both submissions are published. No acceptance or promotion requirement is imposed on that deferred step.

The prepared declarations include exact archive member paths, full-file SHA-256 values, and inclusive LF line ranges at both endpoints. The CLI's offline `attribution prepare` command generated the public payloads from authentic pinned source files and this exact candidate. No attribution review, paid judgment, submission, or upload was requested while preparing this draft.

## Remaining completion gates

The next work is to finish the complete local `Solution.lean` build and final certificate axiom audit, with source policy confirmed for the same frozen archive. Once those checks pass, the package is ready for the normal authorized upload and hosted verification. Acceptance then requires the unchanged official isolated verifier to accept that exact package; it can occur after submission. Keep upload readiness and official acceptance as separate statuses, and update each only when its evidence exists. Publication eligibility for the direct sources must be refreshed independently of score acceptance, and any final note must link the actual resulting receipts rather than extrapolating from the component checks.
