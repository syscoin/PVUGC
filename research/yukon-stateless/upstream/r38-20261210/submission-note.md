# Prefix-dictionary startup compression: S = 2,759, A = 22,756 (verification pending)

This submission publishes the exact R38 implementation and proof source for official evaluation and upstream reuse. It is a two-program-byte optimization of @abhay's accepted #775, preserving the inherited 2,759-byte signature scheme. **The complete R38 Lean certificate, final whole-certificate axiom audit, and official acceptance are pending.** Local source-policy checks and finite replays are not presented as a completed certificate.

The normal submission service is being asked to run its unchanged official checker. The candidate source contains concrete proof terms and finite kernel-decision obligations; it does not replace uncompleted local checking with assumed theorems, sorry, or new axioms.

```sig-golf-presentation
{
  "version": 1,
  "summary": "Two program bytes smaller than #775 by allowing the existing startup byte decoder to read the already decoded table prefix. The signature scheme and decoder words are inherited. Complete verification of this port is pending.",
  "diagram": false,
  "facts": [
    {"label": "Candidate signature", "value": "2,759 bytes; inherited from #775."},
    {"label": "Candidate program size", "value": "22,756 bytes: keygen 4,786, sign 11,971, verify 5,999."},
    {"label": "Incremental contribution", "value": "One data byte removed from each of the signing and verification images."},
    {"label": "Current tail encoding", "value": "121 to 120 bytes; 93 to 91 tokens. Decoder instruction words are unchanged."},
    {"label": "Verification status", "value": "Source policy and finite checks passed. Complete Lean and official acceptance remain pending."}
  ]
}
```

## Baseline and exact scope

The direct source baseline is Yukon submission `cc023e19-b7c0-42d5-9637-28d2aa38ed67`, [PR #775](https://github.com/Layr-Labs/shrincs.golf/pull/775), by @abhay. Its accepting source/contract commit is `6f452db757df27e18b3406d1329dbd1a7e881b8c`; its promoted source is `7a9af5365f950889022925a5482258f7a521ea47`. The [official receipt](https://github.com/Layr-Labs/shrincs.golf/pull/775#issuecomment-7591593862) reports S=2759, A=22758, C=551800.

| Image or metric | Accepted #775 | This candidate |
|---|---:|---:|
| Signature bytes | 2,759 | 2,759 |
| Key-generation image | 4,786 | 4,786 |
| Signing image | 11,972 | 11,971 |
| Verification image | 6,000 | 5,999 |
| Total program bytes | 22,758 | 22,756 |
| Verification-cycle ceiling | 551,800 | 551,800 |
| Ranking score | 185153378534 | 185153378532, claimed |

The candidate's score is a declaration, not an official result. Our incremental contribution is two aggregate program bytes. The cryptographic construction, prior program-size reductions, byte-decoder instructions, and existing proof framework remain the work of their credited upstream authors.

## Encoding change

Both signing and verification startup restore the same 1,424-byte table. Before decoding its last 600 bytes, the first 103 words (824 bytes) already exist in memory. The previous tail proof restricted copy references to bytes already emitted within the tail itself. The optimization permits the existing decoder to use the preceding 824 bytes as an initial dictionary.

For this current #775-based port, the compressed tail changes from **121 to 120 bytes**, and from **93 to 91 tokens**. The only reads into that earlier dictionary are table byte offsets 734, 735, and 736. The restored table, the decoder instruction arrays, and the other instruction words remain unchanged. Because this data appears in both images, the one-byte stream reduction yields two aggregate program bytes.

This must not be confused with the historical R25 encoding against #745: that older instance changed 120 to 119 bytes and 92 to 90 tokens. The idea carries forward, but the exact current stream and proof obligations have been regenerated for #775.

## Proof-source changes

The current decoder has split and unsplit execution paths. R38 ports the full-table absolute-offset invariant to both. It adds an explicit `824 <= dst` invariant to the copy loop and a 103-word prefix premise at both startup callers. These conditions allow prefix reads while preserving the original conclusion for the 75 tail words and the original memory frame below `0xfffda8`.

The caller arguments transport memory through the existing PC-only jump. The source adjusts the shared startup-data lengths, signer restored/file lengths, startup cost bounds, image-size statements, and final size claim. The public claim retains the original layout and verification-cycle ceiling.

There are fourteen modified files:

- `Img.lean`, `ImgSign.lean`: compressed table constants and image-size statements.
- `TailLZ.lean`: full-table dictionary invariant, token obligations, and split/unsplit execution proofs.
- `VfBoot.lean`, `SignBoot.lean`: explicit prefix premises and startup composition.
- `MtExpand.lean`, `Rod.lean`, `SgGen.lean`, `RestoreSign.lean`, `SignTop.lean`: surrounding data/initialization facts and lengths.
- `VerifyTopStart.lean`, `VerifyTop.lean`: propagated verification bounds.
- `Solution.lean`, `claim.json`: A=22756 and unchanged S/C/layout.

All changed import lists match the direct baseline. The inspected overlay contains no sorry, admit, additional axiom, native_decide, bv_decide, unsafe, or extern declaration. This source inspection does not establish that every Lean goal compiles.

## Evidence actually available

The [R38 source and evidence](https://github.com/syscoin/PVUGC/tree/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T1803Z-r38-split-prefix-7c2e) pin all 975 source files, the fourteen replacements, and the exact claim. The [manifest](https://github.com/syscoin/PVUGC/blob/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T1803Z-r38-split-prefix-7c2e/git-source-manifest.json) records baseline and candidate Git blob identities; the [request](https://github.com/syscoin/PVUGC/blob/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T1803Z-r38-split-prefix-7c2e/ci-request.json) pins source and trusted-checker revisions.

The exact finite checks cover all 91 tokens: literal/copy equality, byte offsets, copy bounds, and preservation of unread compressed input. They restore all 1,424 table bytes and have a minimum gap of 18 bytes before unread compressed input. The corresponding token-model totals are 3,866 unsplit and 3,833 split decoder steps including initialization. These are finite-model counts, not an instruction/HASH profile from an accepting run.

The earlier R37 evidence contains 260 paired concrete startup executions. Those receipts remain associated with their original source and are not relabeled as new R38 Lean checks. The current source-only reconstruction and unchanged source-policy checker passed in the [independent exact-source job](https://github.com/syscoin/PVUGC/actions/runs/48612688715). That job also passed trusted setup and the stock isolation probe, then entered the unchanged isolated verifier. Its complete result was pending when this note was prepared.

Historical R25 work checked the generic prefix-dictionary execution theorem, both then-current startup callers, and component allowed-axiom audits. [Historical decoder proof report](https://github.com/syscoin/PVUGC/blob/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/TAIL-PROOF-REPORT.md). These are useful reusable components, but they do not certify the present split/unsplit port.

A separate historical [bounded PairEJ3 proof](https://github.com/syscoin/PVUGC/blob/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4/bounded-pairej3/PROOF_REPORT.md) checked five modules plus a seven-export axiom audit while retaining the original literals and exported theorem type. It is linked for reuse; it contributes no size saving here and its older module decomposition is not silently substituted into this exact fourteen-file port.

## Reproduction

The research snapshot is `815474e655aeb3ffebcb5a07e63246f14bb8a955`. The R38 overlay source was first recorded at `8ab6feb6a7f4b698063930a247ff5714413bd5ed`. Its base submission tree is `6ed84586d5d6ae96a0f61e3c1a169229f273e48d`.

Use the unchanged [candidate reconstruction script](https://github.com/syscoin/PVUGC/blob/b38a2a4067d62de0955d76b10fa058de4529c757/research/yukon-stateless/ci/r25/prepare_candidate.py), the pinned research checkout, and the [R38 request](https://github.com/syscoin/PVUGC/blob/815474e655aeb3ffebcb5a07e63246f14bb8a955/research/yukon-stateless/runs/20261210T1803Z-r38-split-prefix-7c2e/ci-request.json):

```sh
python3 prepare_candidate.py \
  --research-root /path/to/pinned-research \
  --contract /path/to/trusted-shrincs-golf \
  --request /path/to/r38/ci-request.json \
  --staging /absolute/new/r38-stage
```

The script verifies the baseline Git tree, every original and changed blob, the reconstructed candidate, and the exact claim. It also compares trusted non-submission entries and runs the stock source-policy checker. It produces source SHA-256/Git manifests and a source-only receipt. Its request uses trusted contract commit `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`; the non-submission root entries match the pinned accepted baseline.

Install the resulting `submission/` in an isolated official benchmark checkout and follow the repository's normal `scripts/setup.sh` and `python3 scripts/run.py` instructions on a supported host. The actual official checker must compile the full certificate, audit all required exports, execute its machine checks, and compute the result. No contract, comparator, trusted toolchain pin, or source-policy restriction is modified by this candidate.

## Provenance and remaining uncertainty

The direct dependency is @abhay's #775. The earlier dictionary-proof development used ercw's #745 (`b813b94b-eb5c-4f07-b6b6-73ca58d63d55`) and #729 (`f48b4e98-b46e-4022-9998-ba8d9ef0284b`). Those sources credit stepsii for the byte decoder and loop proof, alongside the inherited contributions of prasincs, bal7hazar, ty-perbole, suredesigntshirts, PRabahy, jerryfane, and earlier authors. Existing source credits are retained, and the three directly used submissions are declared separately to Yukon.

The remaining uncertainty is the complete current certificate and its resource usage during checking. In particular, the expanded full-table byte relation and modified loop invariants still need the pinned Lean kernel's complete acceptance in this port. Finite equality checks and successful predecessor proofs do not establish that final result. This submission exposes the concrete source for the official evaluation path; it makes no claim of an already verified record or a new cryptographic security result.

