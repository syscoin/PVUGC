# R23: full decoder proof checked; combined size target overtaken

Updated: 2026-12-10T03:48:43.229110+00:00.

The exact new prefix-dictionary decoder proof passes pinned Lean 4.33.1. Its transitive axiom audit contains only propext, Classical.choice, and Quot.sound. This is an actual instruction-level theorem: given the previously decoded prefix, the 17-word decoder completes in 3,865 ordinary steps, reconstructs all 178 words, preserves memory below the table, and makes no oracle calls. All 90 token obligations and the 3,864-cycle token-loop sum are kernel checked. Source and command hashes, exit status, resource measurements and the complete theorem scope are in TAIL-PROOF-REPORT.md and evidence/.

The proof initially exceeded local memory when checking all token obligations in one reduction. Splitting the same predicate into individual kernel-checked token facts and deriving the word-byte relation structurally reduced peak memory enough for the full proof to pass. No premise or obligation was removed.

The R23 package combines exact accepted #727 keygen/sign images with the improved #729 verifier. Images are 5,124 + 12,888 + 6,395 = 24,407 bytes, at S=2,760 and C=552,000. Shared raw tables and the verifier core match exactly. It retains #727's signer and its legacy decoder proofs. Four narrowed import headers preserve the proof bodies byte for byte. The source policy check passed with 988 entries and 14,898,248 bytes; this is not a complete certificate acceptance.

The full combined Solution is not yet checked. While it was being assembled, #732 received an official verified result of A=23,741 at the same S and C. Therefore R23 is already overtaken and must not be called or submitted as the current winning result. Receipt: https://github.com/Layr-Labs/shrincs.golf/pull/732#issuecomment-7574202016 . The live target must be refreshed again before submission.

Continue the reusable cryptographic/security dependency build while comparing #732's executable changes. Transfer the checked optimization to the latest accepted construction where compatible. The independent R22 stream optimization remains preserved in its own run, with its own unqualified status. Avoid duplicating the active expensive build.

## Reconstruction

Obtain the exact upstream repository at 76fb85aa91eaba8a74a7193580a086f97002123e. Read candidate/reconstruct.py for its command-line arguments, use that exact baseline and the adjacent frozen candidate/inputs files, and verify candidate/changed-files.json and candidate/all-source-hashes.json. The final claim and Solution are preserved in candidate/exports. Do not alter trusted contract files, checker, build pins or workflow. Build receipts identify the absolute paths used in this execution; adjust only paths when recovering elsewhere.

## Submission state

No upstream submission, complete-certificate claim, or official acceptance is asserted. The user has authorized normal publication once a candidate qualifies and beats the live verified result. This checkpoint preserves actual checked proofs and pending source, with attribution and licenses retained.
