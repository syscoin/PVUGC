# Run 3 — route forgetting and localized sum constraints

## Scope and upstream

Live contract master b33997e186d905c257f88c27c3fb08a79c5605c3 unchanged; read RULES, AGENTS, Parameters, Statements. PR #698 still open at ff48d4aa0c615a2b764e5d5953c978b2abf8312e, #674 merged. Read reference Match/SkelParams, Match/SkelScheme, S2795/Shape, Cover, Security, Digest, Layers under submission/ShrincsGolfCandidate. In particular child(r,o,x)=(o*2^roundL(r)+x) mod 512; the reference coverage relation is local to owners and levels, not full paths. The 2490 model is not implemented; this analysis assumes it inherits that modulo-owner topology and balanced 29 binary path bits, 6 top-owner bits (optimistic maximum U=64), 29 cap-6 depth digits and cap-20 bottom guard. Uniform iid depth words on fixed sum, independent uniform route/label and old 138600 digest filter are planning assumptions. No change to contest Q-dependent SUF requirement. All numeric screens below are sufficient-event lower bounds in the conditional model, not global security or a deployed-key assessment.

## New obstruction: route labels must survive owner convergence

For target T and histories X,Y, take X on the exact full target route, and let Y match only final owner and final leaf. Because child is modulo 512, the last owner is determined by the preceding 9 path bits (at these round depths); the final leaf takes 3 more. The second route match therefore needs only 12 bits instead of 35. Even if extra labels authenticate the initial route, they are forgotten when later owners are shared unless the topology explicitly carries them. For the first history require T_i<=X_i on the first 26 coordinates; for the second require T_i<=Y_i on the last three edge coordinates and guard. These suffice for the corresponding local cover in the balanced model, with no reliance on sibling-branch or indirect knowledge. The sufficient event is a subset of coverage, so additional coverage could be worse.

Exact counts: let A,B be the complementary cap lists; D_A(t,u) count pairs of words with sums t,u and pointwise target <= source. W_A(t) counts words of sum t. For global sum s the triple count is
K(s)=sum_t (sum_u D_A(t,u) W_B(s-u)) (sum_v D_B(s-t,v) W_A(s-v)).
N(s)=W_(A+B)(s). Conditional probability K/N^3. This follows by assigning independent source words to both partitions; the unassigned portions are unrestricted. Prefix sum DP computes D, checked exhaustively on four small families at every sum. For label width b only at the top, the sufficient-event contribution is K/(N^3 * 2^(35+12+b) * 138600), not with 2b. If independent labels are retained at final owner, the denominator gets 2b. The latter still requires a real authenticated construction.

At previous run's proposed sum 86 / b=9:
- exact partition conditional exponent 44.179653366
- base contribution exponent 108.260221098
- top-only label exponent 117.260221098
- persistent label exponent 126.260221098
All fall short of the old 127 fixed-pair screen. Across sums 0..97, top-only needs at least 17 bits to pass this and the exact-repeat screen; best at minimum b is sum72. Persistent needs at least 9, best sum80 (117.51844 raw bits). Thus the prior same-route sum86 frontier did NOT establish a repair even under simplified screens. This is a scoped correction, not a claim of actual adaptive SUF failure.

A naive persistent nine-bit label copies all final 512 owners for each of 512 labels. Full eager last-round construction under original balanced cost formula needs (512*512)*(7*12+6+8*21)=67,633,152 compressions, even just the 8*20 guard-chain work is 41,943,040. This is a deterministic-work obstruction to that direct port (even before rest of signer; cannot fit honest sign moment if that work is incurred on every honest successful execution with required completeness). Not a lower bound on lazy authentication or new DAGs.

## Constructive change: pin the last round's depth-work sum separately

Use two fixed-sum groups: A=[6]^26 and B=[6]^3+[20], with sums a,c. A signature transmits the same abstract depth-selected values; sums are fixed params, no new wire metadata. Then the two histories covering disjoint groups must each equal the target on its assigned group (coordinatewise dominance plus equal sum), so this specific local-bottom sufficient-event probability is exactly 1/(N_A N_B). Same-full-route max coverage factors as K_A K_B/(N_A N_B)^3. Exact 3-word DP in split_cover.cpp calculates K_A,K_B. Seven small-sum brute-force checks pass. For all a in 0..97, c in 0..38 with a+c<=97, screened b=0..11:
- b9 best a=68,c=16, total84, raw bits114.0321, same-full-route exponent127.01263, local-bottom149.11264, 828 rows pass those limited comparisons and exact repeat.
- b10 best a=78,c=19, total97, raw bits115.72861, same-full-route127.59418, local-bottom150.80918.
However moving Y's local contribution to a three-edge middle round within A changes the count to K_(23,3)(a)/(N_A^3 N_B), with the same optimistic 12-bit local match; the first source must also match B. For b9 there are zero rows after adding this screen. For b10 there are 408 rows passing these four simplified comparisons, best still a=78,c=19; middle exponent127.48182. These are not all cover events or a proof. The smaller two-group code loses entropy relative to run2's 118.289 raw bits and may alter actual digest acceptance. No labels were constructed.

## Resource status

Baseline wire 2490 bytes, nine bytes margin to 2499. Two-group layout changes no depth-value count. Its sum97 charges 1737+28+174+97=2036 modeled verify compressions BEFORE any new routing, versus 2042 at 2490 bytes or 2049 at 2499 (6/13 spare). Balanced full build plus matched top previous model 660252 before label costs. Adding a conventional independent authenticated binary path of 10 full siblings would not fit nine extra bytes; matched omission or a changed topology must pay the actual wire and search costs. No new actual wire size, signer or machine bound established. No Lean installation; no formal certificate.

## Reproduce

Python 3.13.5, g++ 14.2.0, Boost headers. Executed:
python local_cover.py
c++ -O3 -std=c++20 split_cover.cpp -o split_cover
./split_cover > split-counts.txt
python split_screen.py
python split_middle.py

Generated split-counts.txt SHA256 7ae8cc33fd8481a58c5f386c75c41a924d3dff9fc8d4eeda36efa0c68305a72a. The generated intermediate can be reconstructed from source; outputs of screens recorded. No randomness used. Counts fit 256 bits (A has at most 7^78 triples; B at most (7^3*21)^3). Intermediate unsigned modular inclusion-exclusion is exact at final coefficients since their natural values are below 2^256. No Lean validation.

## Next concrete step

Do not add labels at the top and assume every downstream owner inherits their entropy. Investigate authenticated position partitioning (labels included in outer WOTS leaf/tree identity, never signing different lower root pairs with the same leaf) or a different sparse owner transition where past route bits survive long enough for all local coverage events without multiplying eager full-owner construction by 512. For alternative partitioned codes, screen local substitutions at each round, route divergence and recombination, and >2 disclosures before full security. The exact local-cover counter is a necessary regression for any repair retaining reference modulo-owner topology. A real new topology must pass the complete byte, cost and digest acceptance ledger before implementing; 2490 and 2474 remain rejected models. Nothing here modifies the hidden-commitment deployment security assessment.
