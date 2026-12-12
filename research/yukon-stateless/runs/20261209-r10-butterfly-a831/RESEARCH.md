# R10: variable-width cross-connected butterfly cuts

## Provenance and scope

Start head 856cb4d5f1bb614c998ba4a0aeae4b148d69f86f. Plan commit 02af61077e8e353fb51229f35cd3e837b89fffe4 and experiment checkpoint aa2040e3d8444ee9a3c6792e0d1b3f9141362c65, verified via direct ref. Official master d977b3075b7cfb47711e1afb7175c8bd8d54de95; claim S=2762, C=552400, A=25613. Read live RULES, AGENTS, Statements, Security and Match/SkelParams. Original fixed 32B message/SK, 16B PK, 2^40 requests, SUF Q/2^127 all oracle calls, all-message completeness failure <=2^-128, keygen/sign exponential moments lambda=16 at 395263/3744996, verifier 5024*N<=4121*S and C<=200*S, universal termination <2^36 cycles. Separate bounded-use deployment research and hidden-commitment security scope unchanged. No new security claim for an exposed key or proof system. Read active correlated FTS and joint-gate records and did not take over their partitions.

## Construction and exact enumerator

Test the R9 proposed escape from the fixed-width chain-cover bound. A butterfly has two split gates (one input to two outputs each), four middle chains, two cross-joins (one output from each split enters each join), and two input and two output tails. For symmetric profiles each tail has u unary gates, each middle has v, total T_module=4+4u+4v. One gate is optimistically charged one compression, including split/join; actual independent node radices, domain framing, start generation, encoding, machine work and endpoint compression are not credited as solved. Signature sends frontier edge values, rank = unexecuted gates. With source executed and sink unexecuted, a cut is an executed ideal of the gate DAG. Each frontier edge crosses from an executed node to an unexecuted node. The two outputs of a split may be dependent in a one-call realization; the independent-disclosure model is an optimistic capacity relaxation.

Let B_c(x)=1+x+...+x^c. Group the seven allowed structural split/join states into five terms. The bivariate rank/field polynomial is

P(x,y) = y^2 (1+x^(4+4v+2u)) B_u(x)^2
       + 2 y^3 (x^(3+2v+2u)+x^(1+u)) B_u(x) B_v(x)^2
       + y^4 x^(2+2u) B_v(x)^4.

Reason: a chain between an executed and an unexecuted endpoint contributes one live edge and has any suffix length 0..c. Chains with both endpoints executed are fully done; both unexecuted are fully remaining. Neither split done gives 4 structural gates remaining, all four middle and two output tails remaining. One split done gives 3 structural gates, two middle and two output tails remaining. Both splits done and neither join done gives 2 structural gates and two output tails. One join done gives 1 structural gate and one output tail remaining. Both joins done gives no forced work and the two free output tails. The five cases are disjoint and exhaustive, with multiplicities 1,2,1,2,1.

For m disjoint copies and b standalone chains with caps c_i, the count at rank V and at most W fields is sum over j<=W of [x^V y^j] P^m y^b product_i B_{c_i}. This allows width to exceed W elsewhere in the graph, and is not the R9 fixed-width hypothesis. Exact integer count recomputes the coefficients by multinomial expansion and sliding-window convolution. Numerical FFT is only used to rank candidates. The chosen accepted fixed-rank cuts would be an antichain; capacity alone is not a cryptographic reduction.

## Executed frontier

T,V,W are optimistic one-field-deletion resources from R9. b ranges max(0,W-4m)..W-2m; m=1..floor(W/2). u,v grid step six plus 0..4 and end points; when b=0 coarse uses full module allocation except remainder. Standalone caps split remaining budget as equally as possible. Refine top 30 tuples by +/-5 in u,v, counting visited tuples including infeasible skips. Exact recompute top 20 and one coarse leader for each m; FFT error on the top 20 each <4e-15 relative. This is a numerical frontier, NOT exhaustive exclusion of all unequal/asymmetric lengths.

| Case | Reference alphabet log2 | Independent chain optimistic log2 | Best butterfly log2 | Best (m,b,u,v) |
|---|---:|---:|---:|---|
| Top T950 V399 W21 | 111.349371 | 107.789144 | 107.664891 | (1,17,0,45) |
| Lower T1134 V444 W20 | 111.598350 | 107.519122 | 107.412605 | (1,16,0,56) |

The best top count is 257253761471571616239259284811805, lower 215981240260458764099423160693149. Even the optimistic variable-width scheme loses about 3.6845 and 4.1857 bits against the reference alphabet. Each is also slightly worse than independent chains at the same T,V,W. Exact tests: nine brute-force small gate graphs (u,v=0..2), four FFT/integer coefficient cross-checks, 27541 coarse evaluations, 1455 refinement visits. All passed. No random seed. No improved wire size.

## Rigorous scoped upper bound for unequal lengths

For arbitrary per-chain lengths and even different copies, still assuming disjoint butterflies with the same two-split/two-cross-join structural topology, the number of structural configurations with w=b+2m+j frontier edges is coefficient a_j of (2+4y+y^2)^m. In each configuration, free chains are independent, their total cap <=T-4m, and free suffix rank <=V because forced remaining gates are nonnegative. By cap balancing and unimodality (R9), each fixed-rank coefficient is bounded by B(T-4m,w,V), the balanced product-of-chains coefficient at min(V,floor((T-4m)/2)). By the R6 symmetric-chain antichain bound the same upper bound holds for an arbitrary accepted antichain of rank <=V within that structural configuration. Restricting an antichain of the whole gate poset to a configuration preserves the antichain condition. Summing over configurations, even allowing each to use its own independently optimized allocation and rank, gives

sum_{j: b+2m+j<=W} a_j B(T-4m,b+2m+j,V).

This bound is exact integer arithmetic, deliberately relaxes correlations in cap allocation, and is valid for all asymmetric chain lengths in this disjoint topology. It rules out 55/110 top (m,b) pairs and 53/100 lower pairs, including ALL single-butterfly cases. Largest one-butterfly bound: 109.759889 top, 109.507435 lower, versus reference 111.349371 / 111.598350. The bound is loose for many butterflies; the remaining pairs are NOT excluded. Note that this is a construction-specific alphabet constraint, not a universal Yukon security lower bound. It also assumes independent per-edge state fields and that each structural gate is charged at least one unit; sharing across independent copies is outside scope.

## Complementary disclosure is still present

For any DAG, write I,J for executed ideals. For a boundary edge (a,b) of I intersect J, a belongs to both ideals, while b is absent from at least one. Thus every edge of the intersection frontier is already exposed by at least one of the two prior signatures. An adversary can compute forward to any ideal K containing I intersect J: evaluate gates in K minus the intersection in topological order. The intermediate union-of-downstream frontier may have more than W values; this is not a restriction on the adversary. Width constraints of transmitted signatures therefore do not themselves prevent complementary disclosure. This is only a sufficient coverage event, not a full forgery characterization or a quantitative adaptive SUF bound.

Executed independently on the nine tiny graphs: 95246 ordered pair frontier-subset checks all pass; 2744 intersection frontiers have width strictly greater than both originals. Across 27 selected fixed-rank families, 6926 ordered triples covered by intersection beyond trivial repetition of a prior cut. Example u=v=2, W=3, rank14, 14 possible cuts: 1250/2744 ordered triples covered, of which 872 are nontrivial; W=4, rank10, 19 cuts gives 2413/6859, of which 1710 nontrivial. Tiny examples only; not a scaled security estimate.

## Resource and next action

No new complete size ledger because the one-field deletion did not pass the needed reference alphabet. The prior conditional 2474-byte deletion has cap floor(4121*2474/5024)=2029, versus 2042 at 2490; a one-field deletion cannot be counted as a working signature. Primary 2490 structural model remains at 2042/2042 modeled verification compressions (0 margin), 498000 cycle ceiling, model FTS build/top search 997532 vs allocation 1002680 (5148 modeled calls), still fails the prior conditional two-disclosure screen. 2499 allows 2049 compressions and 499800 cycles. No actual crypto, RV64IM cycle measurement, Lean certificate, exponential moment, all-message completeness, adaptive SUF, or official verifier executed. Lean absent. Candidate remains unqualified.

Next: rather than repeat fixed alphabet topology screens, inspect the active joint-gate proof and try a reduced carry alphabet with a rigorously chargeable joint digest event (or a new topology with shared cross-leaf gates and independently bound endpoints). For the disjoint butterfly family the precise pending partition is m>=2 pairs not excluded in regenerated bounds.json; a tighter shared-allocation bound would require proving the simultaneous free-length constraint across structural states, not just optimizing each state independently. Do not count intermediate attacker frontier width as a security defense. Preserve correlated FTS partition.

## Reproduction

Python 3.13.5, NumPy 2.3.5. Run python butterfly.py, python bound.py, python closure.py from this directory; all exit 0. First generates output.json, second bounds.json, third closure.json. Compact selected-results.json preserves primary exact counts and source/output hashes; full outputs are deterministically regenerated (FFT floating last digits may vary by environment). Corrected a line-wrapping-only difference in the remotely copied butterfly source and one transcribed per-module float in the compact summary after the intermediate checkpoint. Actual original source Git blobs expected butterfly.py fcc58bdd05e1d3cf86a4f3360a2466c014ba44a0, bound.py 4bf21985379d3d9dc3306d256085be196aec4ebb, closure.py 5d9a917c16fe7692766726d5e9be44f3f6a61d33.
