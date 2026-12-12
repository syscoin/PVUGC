# R73 — mixed-arity topology screen

## Live baseline

Master 792ecb602c327332a6419f59829eaacd19b794f4 now promotes #821 S2757/A38388/C551400, score185019176436, contract acc5ad25b1c2f51f6658cbff664661f726305ffe. Official receipt https://github.com/Layr-Labs/shrincs.golf/pull/821#issuecomment-7641136531. Re-read actual README, RULES, master claim and entrant comments #821–827. #822 and #823 scored at S2758; #824–827 dispatch only. #827 claims S2757/A18714 (credit prasincs, jackylee0424 and matejbester); #826 claims S2757/A18802. Neither is accepted at this observation. Our #820 is verified S2758/A19300, score185086266212, not promoted. Gap to #821 is 67089776 score points. Do not upload the old S2758 code.

## Changed topology, not another rank reweighting

Test replacing selected binary levels in R68's five disclosed coordinates by 3-ary and 4-ary nodes. Give each ternary merge the optimistic cost of one 64-byte compression (3*16-byte nodes plus <=16 bytes of domain/address); charge two for a quaternary merge with domain metadata. Each level of arity a discloses a-1 chain coordinates and has a route choices. This is only an abstract cost model; no actual addressed hash layout, keygen/signing implementation, or security proof. A 55-call two-round block budget is inherited from the historical R68 S2758→2742 comparison, not a new exact claim for #821. The extra doubled-leaf calls and salt change in #821 require a new global accounting.

V8 capacity.cjs enumerated 9,595,215 fixed-sum cap/total profiles, 16 multiset arity/coordinate families. For each, count words by polynomial convolution under sum(caps)+digit sum+merge compressions<=55. At five coordinates:
- Binary: 2226 words *32 routes=71232 tuples.
- One ternary: 2380 *24=57120, 19.81% fewer than binary.
- Two ternary: 2541 *18=45738.
- One quaternary: 2380 *16=38080.
- Ternary plus quaternary: 2541 *12=30492.

Thus a uniform mixed-arity topology cannot restore even R68's binary capacity within this model, let alone the old 2209*64=141376 tuples. This is a counting constraint for fixed-sum books, not a general lower bound on signatures.

Exact independent Python coverage.py implemented the mixed-arity direct-availability event. For a first divergent level, reconstruct source path child (forced available), compare chain positions for the remaining shared siblings using their actual child labels, discard deeper levels; before divergence compare all sibling coordinates. Use subset-zeta and exact integer inclusion-exclusion for iid q=1..6 disclosures, conditional on same initial owner. Target child 0 is sufficient for uniform symmetric books with equal caps within each multiway level; the cap8 in the two-ternary cases belongs to a binary level. Compare historical weighted binary two-round baseline, whose q1 numerator/denominator 20683962/270608040000 reproduces R68 exactly. All 36 tiny independent exhaustive checks passed, 379273195 ordered word-pair/route-case combinations represented. NumPy bincount accumulates small exact integer weights in float64 (all totals <2^53), then integer zeta and Python arbitrary precision powers/sums. Initial V8 coverage implementation timed out and produced no published result; replaced by Python. Local script SHA256 61fceb06b2477887156f5cb0cd2416eb84416f752dc36399f8fca2bdb642617f; published source read back against connector write. Run python coverage.py > coverage.json to obtain all exact rational outputs. Actual summary saved in coverage-summary.json.

Binary uniform five-coordinate q1/q2/q6 coverage ratios to old=10.8218/4.7763/3.5185. Best tested nonbinary by q2 and q6 is [2,2,3,2], with 13.9408/6.6648/4.9192, respectively. None of ten profiles restores old coverage. Not a bound over arbitrary weights or topology. This direct-coverage experiment does not discharge adaptive full-game charges, all-message completeness, exponential moments, canonical encoding or universal executable costs.

## Next

Avoid further mixed-arity uniform tuning at five coordinates. Capacity search found a six-coordinate binary fixed-sum block at 55 calls (caps5,5,6,6,6,6; sum15; 6612 words), three times old distinct rank count, with no direct signature-element savings. Test whether its exact q1..6 coverage can pay down full graph security while releasing 13 compression calls to finance a separate 16-byte removal (e.g. other outer-tree proof change); don't assume it can. Rebase all outer cost accounting on #821 and use current 2757-byte verified baseline. No executable candidate, Lean build, proof qualification, or submission this run. GitHub contents API additive checkpoint commits, not atomic expected-head update; no force update.

## Completed six-coordinate follow-up

Actually ran python six.py after the preceding coverage experiment. Four profiles, 978578496 further ordered word-pair/route-case combinations. No profile dominates the old two-round direct-coverage moments. The 55-call profile (6,6,6,6,5,5), sum15, has q1/q2/q6 ratios 1.49078/1.16343/1.21481. The 51-call uniform-cap5 sum15 profile has 4332 words and q1/q2/q6 ratios 2.18281/1.29473/1.23674: a 17-call modeled refund vs68 but still no signature saving by itself. These are relatively small conditional penalties compared with the five-coordinate family. Next investigate whether rank weighting and actual whole-graph margin can absorb those penalties; then allocate a proven refund to a distinct wire-field cut. No certificate, executable or submission. Exact rational outputs regenerate with the same commands; six-summary.json records actual executed ratios and exact q1. All source changes remain confined to research files.
