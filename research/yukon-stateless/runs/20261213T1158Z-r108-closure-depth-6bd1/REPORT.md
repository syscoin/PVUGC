# R108 — deterministic two-hop closure through 19 disclosures (unqualified)

## Baseline

Dec 13 UTC: live master 4992f79965d3971acf50849d86e855a100b1c84d unchanged at start/final read. README and RULES read, unchanged contract constants, 127-bit linear ROM bound and allowed axioms. #855 verified/promoted S2756/A21793/C551200, score184952050977 (https://github.com/Layr-Labs/shrincs.golf/pull/855#issuecomment-7668444342). #864 claims S2756/A20033, head b74478bc895846b1f78786b4ebca114c1770faa4, dispatch-only; #863 A20041, #859 A20045, #862 A21769 dispatch-only. #860 cancelled; #51 verified worse, #756 no receipt. Open search returned only two issues, so scan is bounded by direct known and newly numbered PR checks. Our #820 verified S2758/A19300/C551600 score185086266212, not promoted, 134215235 behind. No new verified size saving.

## Deterministic support lemma (ordinary proof, not Lean)

Use the R102 closure definition K_r = O_r union parents whose entire child block lies in K_(r+1). Let F_r be the set of full child groups at transition r, f_r its cardinality; set f_n=f_(n+1)=f_(n+2)=0 at the end of n=14 transitions. Let A_r be the arity and G_r=W_(r+1)/A_r. Child blocks B_r(g) are disjoint contiguous intervals of A_r owners; parent classes C_r(g) are congruence classes modulo G_r. In all six actual R95 geometries (U16/32/64, middle width 368/512), G_(r+1)>=A_r, so each B_r intersects each next C in at most one owner.

For each full B_r, at least max(0,A_r-f_(r+1)) of its owners are outside all next full parent classes. Such known owners MUST be directly opened. Choose one distinct disclosed path index per such owner. The selected support P_r has at least s_r=f_r*max(0,A_r-f_(r+1)) distinct indices. P_r and P_(r+1) are disjoint: a path supporting the next full block has its owner at r+1 in one of the next full parent classes, whereas P_r explicitly excludes these. Thus s_r+s_(r+1)<=q.

Define H_r as the maximum, over B_r(g) and C_(r+2)(h), of the number of owners in B_r(g) that can reach C_(r+2)(h) in one legal transition. For P_r intersect P_(r+2), its distinct representative owners must each have such a reach. Hence intersection cardinality <= min(|P_r|,|P_(r+2)|,H_r*f_r*f_(r+2)). We can trim each support to exactly s_r indices while preserving all properties, giving
s_r+s_(r+1)+s_(r+2)-min(s_r,s_(r+2),H_r*f_r*f_(r+2))<=q.
These inequalities hold for arbitrary valid disclosed paths, even chosen adaptively; no iid assumption. They are necessary, not sufficient.

Exact geometry H_r at r0,1,2..11: width368 = 6,3,2 throughout the middle; width512 = 4,2,1 throughout the middle. Verified 15,531,520 owner/next-digit/group checks and spacing for all six geometries.

## New deterministic bound

For q<=19 (368) or <=20 (512), backward induction gives f_r<=2: if b=f_(r+1),c=f_(r+2) are each <=2, f_r>=3 would require q>=3*(8-b)+b*(8-c), greater than 20 for all nine pairs (minimum 24). The first two arities 16 only strengthen it.

If any run of three or more consecutive nonempty F exists, take its last triple, with f_(r+3)=0 and a,b,c in {1,2}. Evaluate sa=a*(A_r-b), sb=b*(A_(r+1)-c), sc=c*A_(r+2). The maximum of the two adjacent bounds and the triple bound has minimum 20 (368) or 21 (512) over every possible start r and 8 count triples. Checked 192 finite cases, plus 18 induction cases. Contradiction. Thus no three consecutive full child-group layers. Recursive inference at depth >2 would require three consecutive nonempty full-group layers, since a non-direct known owner in a full child block implies a full group one layer later. Therefore the true known-owner closure equals the result of two synchronous backward inference iterations from directly opened sets, for arbitrary valid disclosed paths up to q19 (368) or q20 (512). This is a deterministic extension of R102's one-hop bound through q14; R102's q15 witness still excludes one-hop in general.

## Count-DP and validation

Backward DP enumerates relaxed full-group counts, preserving three suffix counts and maximal consecutive-run length. 102 profiles q8..24 x six geometries, 564040 transitions, 21501 accepted. All U values give the same closure depth bound: q8..14 <=1; q15..19 <=2 at 368 and q15..20 <=2 at512. At q20 (368) or21 (512), the count relaxation allows a length-12 run, NOT evidence of actual realizability; further constraints or different high-q proof needed. 3060 seeded arbitrary path sets and 3060 forced-direct-full-group path sets checked direct support, adjacent disjointness and iterative closure equality. Initially the LCG low bits were correlated at power-of-two moduli; replaced by xorshift32 and reran; all summarized counts and extrema unchanged. Ordinary proof with finite executable cross-checks, not a checked Lean theorem.

Reproduce from this directory: node closure-depth.js; node last-triple.js. Executed in V8, both files fetched from the remote commit and replayed with exact JSON match. Standalone Node not run. Initial plan 381534507a01b69274139008b3bb9637761807a1; experiment 344e4a350a3da16acae988f831070b869ee910c2; proof/checkpoint 77ecf851b0f62faab387d52db87a4755a933e30d. Local PATH has Node, no Lean/Lake/Yukon; prior workspace absent. No baseline executable reproduction, new images, full proof, allowed-axiom audit, source-policy, hosted verification or upstream upload. Existing CI authentication unchanged, no secret access.

## Next

Use deterministic two-hop closure for q15..19 (q20 at width512) to replace unrestricted recursive coverage by direct, one-hop and two-hop events. Count terminal and two-hop joint witness probabilities, integrate whole-path adaptive bound, then WOTS/carry resource gate. No submission before exact qualification. Nominal S2741 would save 15 signature bytes against #855 but remains unproved. Higher q, conditional probability recurrence, all-message completeness, canonical strong unforgeability, signing moment and verifier costs still need whole-game/executable proof.
