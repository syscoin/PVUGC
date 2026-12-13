# R65 — full direct two-disclosure transfer, changed width

## Live baseline
#814 officially scored S2758/A19034/C551600, score185086265946 ([receipt](https://github.com/Layr-Labs/shrincs.golf/pull/814#issuecomment-7628799878)); promoted claim matches, base 1dc7bf2fd9c87297e02c7d90d61e6559fbbe7e47. #815–#822 open discussions dispatch-only at read (except our #820 also dispatch-only); #822 claims score185086265542 = S2758/A18630. #820 S2758/A19300 is now 266 program bytes behind verified #814, official benchmark run48821545734 job150111459585 still in Benchmark. Keep immutable; no duplicate upload. Rules reread, unchanged budgets.

## New computation
Extend R64 to both early rounds and terminal guard, using actual pinned CodeWBase.lean (source blob from the promoted tree: 45b46ce9f27fcc1cedbb6111bfc0c07e88999a3e; verify against actual fetched file). Distinct positive-weight books 173,167,47,131; each weighted to 255. For W256 halve initial U; group modulus W/16 before round2 and W/8 subsequently, low moduli W/256, W/128, W/64. Check 491520 concrete owner/leaf-pair transitions for class lumpability at both widths. For q2, at least one same owner is necessary at every round (the union of sibling leaves otherwise needs 7 or 15 children; final guard explicitly requires same owner). Aggregate leaf/word outcomes by chain-meet mask, opened-leaf mask, next class; enumerate weighted pairs and count exact joint coverage and next classes. Last round includes leafSent exception. The six full profiles use exact BigInt numerators/denominators. The two stationary middle-only q2 comparisons reproduce R64's six-decimal logs independently from the new transfer tables. No formal proof, no executable change, no full security conclusion.

| U original→halved | log2 direct W512 | log2 direct W256 | ratio |
|---|---:|---:|---:|
| 16→8 | -127.897569 | -125.306985 | 6.0234 |
| 32→16 | -129.747885 | -127.179968 | 5.9295 |
| 64→32 | -131.384125 | -128.845229 | 5.8114 |

This is the exact iid two-disclosure direct mean for this parameter change (not adaptive security, pair/path tables, recursive known firewall or proof of cost). The half-width funding route needs to pay ~2.5–2.6 bits in this diagnostic before changing the primitive. It has not qualified a signature reduction. Next: extend to q3..6 with early-round sparse inclusion-exclusion or subset DP; then compare against the six-load security accounting and the exact signing exponential moment. No expensive proof job launched.

## Reproduction
Run `node screen.cjs /path/to/CodeWBase.lean > results.json` using pinned promoted source. Executed the exact screen function in JS, not the Node shell. Tables and profiles in results.json; blob 954a476d8f7c260a4ff05fb843fbf2b213646903. Cross-checks: [{"W":256,"log2":-100.7434499391344,"reference":-100.74345},{"W":512,"log2":-102.94180884103599,"reference":-102.941809}]. Plan commit 7677c1aaeb588a5c963ae5a3b271d26785c56459; source commit b68c62cbcb05c0f853a5f1c7fde4681d68efe5d9; results commit 57d1c6d6e3fa72bf08747ff9f9bfdcf0ab448ae5. Individual contents API commits used to preserve other files (not an expected-head ref transaction).
