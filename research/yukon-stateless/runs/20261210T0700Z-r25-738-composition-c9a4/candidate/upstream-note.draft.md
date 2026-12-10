# Accepted whole-stream keygen with a prefix dictionary: S = 2760, A = 23356

**DRAFT — NOT READY TO SUBMIT.** The exact source composition and source policy are checked. The inherited keygen comes from an officially accepted entry, and the prefix-dictionary decoder and its R25 startup callers have prior local kernel passes. The complete hybrid Solution, its final export/axiom audit, and its official isolated verification remain pending. Historical component passes retain their original source identities; they are not a substitute for checking this combination.

Passing the complete local Solution build, final audit and source policy establishes readiness for normal submission to hosted verification. Official acceptance requires a successful isolated run and may occur after that upload. This note does not report an accepted hybrid score or a new verified leaderboard record.

```sig-golf-presentation
{
  "version": 1,
  "summary": "Combines the accepted whole-stream key generator from PR #738 with the PR #745-derived signer and verifier, retaining a proved prefix-dictionary encoding that removes one stored byte from each startup tail. The signature construction and 2760-byte signature are inherited.",
  "diagram": false,
  "facts": [
    {"label": "Signature bytes", "value": "2760; inherited scheme, security argument and signature encoding."},
    {"label": "Algorithm bytes", "value": "23356 claimed: keygen 4974, sign 12391, verify 5991."},
    {"label": "Recorded accepted comparison", "value": "PR #738 has A23394; the proposed combination is 38 bytes smaller."},
    {"label": "Own encoding change", "value": "Exactly 2 bytes: 120 to 119 bytes in each of the sign and verify tails."},
    {"label": "Inherited keygen change", "value": "The exact accepted #738 keygen saves 62 bytes versus the previous R25 keygen."},
    {"label": "Tail proof", "value": "Same 17 instruction words; all 178 table words restored in 3865 decoder steps."},
    {"label": "Verifier bound", "value": "551379 by source proof accounting, below the claimed 552000 cap."},
    {"label": "Validation", "value": "Source composition and policy pass; whole hybrid certificate and official verification pending."}
  ]
}
```

## Contribution and comparison

The recorded officially verified full-track result is jerryfane's [PR #738](https://github.com/Layr-Labs/shrincs.golf/pull/738), submission `fd546e0c-8d00-48e9-bfc3-8cc4bdf0f704`. Its [official receipt](https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885), posted on 2026-12-10 at 06:49:14 UTC, records S = 2760, A = 23394, C = 552000, packed score `185220488034`, and `verified:true`. The receipt's accepted commit is `8ff2aff450a5394148651e617c124ec061a68ff8`; the later promoted commit is a different source reference. The official receipt and API score are used instead of the arithmetic typo in the submitter's note.

This candidate takes the accepted keygen image and its supporting proofs exactly, then combines them with the smaller signer and verifier already present in our R25 work. Those images derive from ercw's [PR #745](https://github.com/Layr-Labs/shrincs.golf/pull/745), exact source `fce6f70653e4b22ac2587a5040e8b982af950bba`, submission `b813b94b-eb5c-4f07-b6b6-73ca58d63d55`. That upstream entry was still validating in the recorded public-status check. Its source remains valid material to credit even though its official result is pending.

| Image | Accepted #738 | Previous R25 | This candidate |
|---|---:|---:|---:|
| Key generation | 4974 | 5036 | 4974 |
| Signing | 12400 | 12391 | 12391 |
| Verification | 6020 | 5991 | 5991 |
| Total A | 23394 | 23418 | 23356 |

The claimed packed score is `(2760 << 26) | 23356 = 185220487996`. The proposed improvement over the recorded accepted result is 38 bytes. It is a combination of previously published improvements plus our exact two-byte encoding change. The 62-byte keygen saving compared with R25 is jerryfane's accepted work. The code-gap, word-decoder, digest, and earlier compression savings in #745 belong to its credited authors. Our prefix-dictionary change saves one byte in each of its two images. No part of the 38-byte net comparison is presented as a newly invented signature scheme.

## Exact sources and reproducibility

| Item | Pin |
|---|---|
| Accepted keygen source | `8ff2aff450a5394148651e617c124ec061a68ff8` |
| Accepted submission Git tree | `518957422a1fc27202535781d399a3efbaf1746b` |
| Signer/verifier source | `fce6f70653e4b22ac2587a5040e8b982af950bba` |
| Direct TailLZ proof source | PR #729, `0c97626d3503db7632b342a234f85d229a2f7b13` |
| Trusted contract | `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2` |
| Frozen candidate source tree | `91796ded4b7c74e4ec844a21978e257e47809cdb6a2a51aef667bf223b5eb44c` |

The source-tree digest uses sorted `relative_path + NUL + SHA256(file) + LF` records. `all-source-hashes.json` records all 982 regular source files. The unchanged official source-policy checker reports 993 entries including directories, 15,028,486 bytes, no errors, and the expected claim. A fresh reconstruction reproduced every file hash. It starts from accepted #738, applies 43 frozen overrides, and removes the unused accepted `RodecNib` implementation. This reproduces the retained R25 file set with the accepted keygen, without importing #738's different signer/verifier startup design.

The eleven differences from frozen R25 tree `43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8` are five accepted keygen files, four checked direct-import repairs, and the Solution/claim updates. No candidate source outside that explicit set was changed. The five files copied exactly from the accepted source are `ImgKeygen.lean`, `KgDec.lean`, `RodInit.lean`, `KeygenTop.lean`, and `TreeAllAt.lean`, all under `ShrincsGolfCandidate/Match/Machine`.

Lean is `leanprover/lean4:v4.33.1`. The unchanged dependency manifest pins Mathlib to `0df444a360eaa60ab8c11dca51a86af692955474`, PolyFun to `2348446013d72990237232444e656955f85f97c9`, and loom2 to `2f65f311fae959c302586b07aa45390999b935d4`. Its SHA-256 is `3bbb50606968c610615139c0f11a8f4609737ab74429ce52b05c571179d4b996`. The trusted semantics, contract statements, verifier, and dependency pins are unchanged.

The earlier runtime evidence remains available in the [public R25 recovery checkpoint](https://github.com/syscoin/PVUGC/tree/735726671c892e1142136f34866f5c44656e9ea7/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4). That checkpoint supports the historical runtime milestone; it is not the source archive or certificate for this later hybrid. The accompanying frozen reconstruction inputs are authoritative for this candidate. Research publication and official acceptance are separate events.

## Instruction and address compatibility

The static comparison expands every literal instruction list, shared alias and concatenation used by the three images. The hybrid keygen's 1181 words and 250 data bytes exactly match accepted #738. The signer has exactly R25's 2974 words and 495 data bytes; the verifier has exactly R25's 1398 words and 399 data bytes. Code and data SHA-256 digests for all three source configurations are recorded in `hybrid-comparison.json`.

The signer imports fifteen instruction-list declarations from the keygen module. Every one is declaration-identical between the two source versions. Accepted keygen imports six instruction lists from the verifier image module, and every one agrees as well. The raw tables, packed metadata, and read-only table addresses agree. The only `TreeAllAt` proof changes are five keygen JAL witnesses; its signer half is retained. The accepted source's different `SG_ONCE` accounting is not imported: the keygen proof does not use it, and the existing signer proof envelope is preserved.

Keygen intentionally adopts the accepted entry decoder at PC `0x1000`, data base `0xffff00`, and continuation PC `0x1044`. The signer and verifier retain R25's code locations and data bases `0xfffe10` and `0xfffe70`. Their input layout remains secret key at 0, public key at 32, message at 48, and signature at 80. The static equality check justifies a narrow composition proposal; the complete combined Lean proof must still elaborate and pass the final audit.

## The two-byte prefix-dictionary change

The startup decoder already materializes the first 103 words, or 824 bytes, of the common read-only table. Its following 17-word byte decoder emits the remaining 75 words, or 600 bytes. The inherited proof allowed copying only within the tail output region. The existing instructions can also copy earlier bytes. Our change makes the already decoded prefix available to the encoder and makes that memory premise explicit in the proof.

The resulting tail occupies 119 bytes instead of 120 and has 90 tokens. Zero-based token 27 copies three bytes at distance 137: it reads `roBytes[734..737) = [8,9,8]` and writes table offsets 871 through 873. All 1424 decoded bytes agree with the inherited `roBytes`; all 178 words agree with `roWords`. The stream is used once in signing and once in verification, giving exactly two stored bytes of saving. The tail instruction words and its fixed decoder addresses are unchanged within the retained R25 images.

The direct proof source is ercw's [PR #729](https://github.com/Layr-Labs/shrincs.golf/pull/729), submission `f48b4e98-b46e-4022-9998-ba8d9ef0284b`, which credits stepsii's original 17-word byte decoder. The original `TailLZ.lean` SHA-256 is `b6f40731da74f57a6b2c642b435b146afc5a5b017b1208eccee034f6a084d906`. Our extended source SHA-256 is `3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185`. The proof uses the real RISC-V `Steps` semantics for the decoder instructions, carries its frame and preserved-register guarantees, accepts the 103-word prefix premise, and concludes the complete178-word table. It introduces no placeholder axiom, `sorry`, `admit`, or `native_decide`.

## Completed checks and their exact scope

The generic extended TailLZ source passed the pinned Lean kernel and its component axiom audit. Its exported run theorem uses only the permitted `propext`, `Classical.choice`, and `Quot.sound`; the finite token/cost facts use only `propext`. The same exact source later rebuilt in the R25 runtime milestone. Both R25 startup callers, `VfBoot` and `SignBoot`, passed there with the correct prefix-memory premise and full-table endpoint. That milestone checked fourteen runtime prerequisite modules and recorded their exact source hashes.

The retained bounded PairEJ3 proof also passed its isolated stages, component axiom audit, and normal selected Lake rebuild. It splits the same finite equality into bounded checks; it changes neither table values nor program images. The original 754-module common security development is byte-identical between exact #738 and exact #745. The selected security closure has 758 modules after the bounded PairEJ3 helpers. This hybrid includes no unpassed PairEJ2 proposal.

Four further direct imports of `Mathlib.Data.List.GetD` were required after narrowing earlier umbrella imports. The exact `SrBatch`, `SrCall`, `BudCode`, and `FoldRun` source proposals each passed isolated pinned Lean checks. Each adds only the explicit import and preserves every prior body byte. These repairs and the earlier dependency/proof restructuring contribute zero algorithm bytes. Their source and pass hashes are recorded with the frozen inputs.

These are component results. Changing an imported keygen image changes some candidate dependency closures even where a runtime file's text is unchanged. The source-continuity receipt lists those dependencies and preserves all old receipt identities. It does not claim the old fourteen-module runtime milestone is a fresh hybrid build. Full dependency checks, the exact hybrid Solution, the final five-export axiom audit, and official isolated verification remain pending.

## Cost accounting

These numbers are semantic theorem bounds from the source, not a measured complete instruction profile. The prefix-dictionary tail executes 3865 ordinary steps/cycles, compared with 3861 in the inherited tail proof. The four-cycle increase is accounted for by the R25 caller proofs. The verifier startup has 7290 steps. Its complete own-cycle bound is

```text
65000 + 30000 + 42400 + 110000 + 1700 + 800 + 7289 = 257189
```

With 2263 compression blocks charged 130 cycles each, the source bound is `2263 * 130 + 257189 = 551379`, leaving 621 cycles below 552000. The retained signer startup proof allows 12000 cycles; its composed bound is 11957, leaving 43 cycles. Its corresponding ordinary-step bound is 11607. The hybrid does not modify those signer/verifier code, data, or caller-budget definitions.

Accepted keygen's startup takes 2005 steps through PC `0x1044`, compared with 2026 for the previous R25 prefix/tail synthesis. Its initial six-instruction continuation and 50-step continuation allowance fit the unchanged 2100-step outer allowance with 39 steps remaining. Its full cost statement remains `Cost c (trCyc 3 + msCyc 3 + 2300) (trBl 3 + 1)`. The accepted keygen proof and these arithmetic facts are retained exactly; the combined certificate still needs checking in its new dependency environment.

## Reproduction and final gates

The accompanying `reconstruct.py` reads the exact accepted Git tree, validates every frozen override and removal, and creates a fresh output outside the upstream checkout. It rejects unsafe paths, unexpected hashes and existing output destinations. It independently emits the reconstructed `changed-files.json` and `all-source-hashes.json` beside the submission directory.

```sh
python3 reconstruct.py --checkout /path/to/pinned/upstream --output /path/to/fresh/submission
python3 /path/to/pinned/upstream/verifier/check_submission.py /path/to/fresh/submission
```

Build the exact candidate using the unchanged pinned environment and official configuration. The prepared external final-audit source asserts all five required export types, including A =23356, and prints the axioms of precisely the five exports in the trusted comparator configuration. Its runner requires a genuine successful exact-source Solution build receipt, unchanged trusted files, and matching artifact/log hashes; a source-only preflight never starts a compiler or claims proof success. No compiled cache is accepted as a certificate or substituted for normal source/dependency hash checks.

The local completion gates are the complete Solution, its exact export/axiom audit, and source policy. Once those pass, a normal authorized upload can request official isolated verification. The hosted result determines acceptance. Until then the claim is a candidate, including when its static image count is better than the recorded accepted entry.

## Attribution and publication-dependent declarations

The material direct sources are #738 for the exact whole-stream keygen and its proofs, #745 for the signer/verifier images and continuation proofs, and #729 for the original TailLZ proof from which the prefix extension was developed. The relevant publication rule is publication, not acceptance or promotion. At the recorded 07:05 UTC public attribution-service check, #738 and #729 returned published attribution records. Both public endpoints for #745 returned 404 with `submission not found`; its structured declaration is therefore prepared separately for correction when eligible. Its author, exact source, submission ID and material reuse are credited here now. No paid attribution review is requested.

The retained prior credits include stepsii (`8c186dd4`), prasincs (`722b1b0a` and the decoder work cited by #738 as `e1c07ca6`), PRabahy (`8281c265`), bal7hazar (`e204f005` and the earlier `980c8cc1` ancestor), ty-perbole (`4e516b17`), suredesigntshirts (`36e957eb` and `746a44d7`), jerryfane (`3431c639` and the accepted `fd546e0c` keygen), and ercw (`f48b4e98`, `b813b94b`, `e0111d9b`, `e266c3f1`). These references preserve the published lineage; they do not assert that every historical attribution edge has been judged. The submitted structured payload should contain only eligible, materially used sources and exact citations, with the prepared #745 declaration added when its published archive is available.
