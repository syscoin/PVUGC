# R53 — selective signing code screen

## Live status, 2026-12-11
Promoted source 721eb1ef768d7a80b1fe85584948f258de0e18c6 (#800). S2758/A25114/C551600, score185086272026; accepting receipt https://github.com/Layr-Labs/shrincs.golf/pull/800#issuecomment-7612066814. RULES.md read at master and unchanged constants reconfirmed. #813 is pending S2758/A19332, source 693bd8fcec97539f2fa7c46b76c32d0545cff41e; #809 A19816, #805 claimed score 185086268157 (A21245), neither scored at inspection. #811 and #812 failed benchmark, not accepted. R42 48658563887 and R43 48669512933 in_progress, not scores. R50 active proof ownership preserved.

## Experiment
Read four exact Lean files from pending #813 (blob IDs and file paths in results.json). Reconstruct all 2557 native sign words (10228 code bytes) in the image concatenation order, 58 blocks, 167 direct inter-block control transfers. Group selected raw instruction words by opcode, funct bits and optional register fields, optionally separate frequent full-word tokens; each group stores bitwise variation mask and fixed base (8 bytes), fixed-width tags and variable bit positions packed LSB first. Every profile decoded and matched every original word, no errors. Seven selected sets x 35 profiles = 245. The exact selection is in screen.js. Reproduce via node screen.js <four files in recorded order>. This is a lossless **data** container, not a VM or proof; all non-container runtime costs are still uncharged. No executable source changes, no Lean build, no official submission.

| Cohort | Native bytes | Best container | Gross saving | Budget for all engine costs to net 500 |
| --- | ---: | ---: | ---: | ---: |
| pack_sig, muladd_limbs32, store_le_bytes | 780 | 697 | 83 | -417 |
| pack_sig | 696 | 620 | 76 | -424 |
| ht_sign, hs_path, ht_open3, hs_coefs, hs_leaf, hs_ub, hs_again, hs_pre0 | 996 | 795 | 201 | -299 |
| bgs_sign, bgs_build_owner, restore | 1152 | 1002 | 150 | -350 |
| divmod_128_64, unrank_cw, check_hmsg, decode_hmsg_fields, build_dp0_only, unrank_wots, unrank_half | 1092 | 933 | 159 | -341 |
| pack_sig, muladd_limbs32, store_le_bytes, ht_sign, hs_path, ht_open3, hs_coefs, hs_leaf, hs_ub, hs_again, hs_pre0, bgs_sign, bgs_build_owner, restore | 2928 | 2409 | 519 | 19 |
| pack_sig, muladd_limbs32, store_le_bytes, ht_sign, hs_path, ht_open3, hs_coefs, hs_leaf, hs_ub, hs_again, hs_pre0, bgs_sign, bgs_build_owner, restore, divmod_128_64, unrank_cw, check_hmsg, decode_hmsg_fields, build_dp0_only, unrank_wots, unrank_half | 4020 | 3241 | 779 | 279 |

The 732-word selected cohort includes post-search functions and helper candidates, but coldness is not proven. Seven distinct direct inbound targets (8 edges), 14 distinct direct outbound targets (18 edges) and seven indirect transfers must be accounted for. The 1005-word cohort also includes decoder paths that may be hot; 12 distinct direct inbound targets, 12 distinct outbound targets and 13 indirect transfers. Fallthrough and dynamic transfers have not been completely classified. The maximum 779 gross savings would leave only 279 bytes for everything needed to achieve 500 net. Peer #813's keygen VM costs 932 native code bytes (3370 total, vmKgData.length = 2438 from VmBoot.lean blob f2f4fc6ad85c2aa46403d292d79af95966600c17). That is a comparison, not a lower bound for a different engine. Reusing a full engine in sign would not meet this target using this codec. No verified net saving. Do not launch a build for this data-only result.

## Next
Investigate purpose-specific native replacement of pack_sig's multiword arithmetic, or selective straight-line superinstructions with exact live-register and boundary verification, rather than repeated general dictionary tuning. Require universal cycle headroom including retry paths; preserve semantics, HASH transcript, layout and full formal certificate. Existing R50 VM proof partition not duplicated. Local container cannot resolve github.com, and Lean is absent; connector provided source and execution of this deterministic JS screen. No new heavy job.

## Checkpoint correction
Initial plan commit 693defe307024e9c7d288375699186431e747a7a inadvertently omitted base_tree_sha because normalized fetch_commit does not expose the tree. Immediately restored the exact prior tree plus the plan with fast-forward commit 7cfa5399ea62986894d0603c94ab2977b570e363. Compared 2e305a2eec010d75ba52b8b9ee75e061d5199998...7cfa5399ea62986894d0603c94ab2977b570e363: only one added progress.json, no lost files. No force push. Subsequent writes use raw Git commit API to require a nonempty tree SHA.
