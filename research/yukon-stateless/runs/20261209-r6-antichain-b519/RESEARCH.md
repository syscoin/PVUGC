# R6: variable-rank antichains and compressed start-seed groups

## Live sources and scope

Source branch observed at eec945ed9f79d5f76b3dc51c559db597deac761b. Initial plan published at 073b3b2c657340f53f5331550b9e16cccd7d39a3; exact executed source and output published at 60bf93d844e59281e95eee2d72fff9abbe54adaf. All six files' remote Git blob IDs checked against local git hash-object. The active separate r5-correlated partition was left intact. Upstream master remains 9138eaf0734b443771eeae0084e63b0d99b9ea49, claim S=2762. Read RULES, AGENTS, Parameters, Statements and Security, plus live Match/SkelParams, SkelScheme, NumParam and S2795/Digest. Constants unchanged. The previously attempted historical unprefixed Match/SkelParams path was unavailable (404); used the live submission/ShrincsGolfCandidate/ paths.

No qualifying size, implementation, official checker, or Lean proof in this run. No new whole-signature wire layout. Original 2490/2474 models and rejected 2495 forest unchanged. This research explores a specific alternative outer primitive and extends the prior outer capacity obstruction, not a general impossibility or Yukon security violation.

## Mathematical extension: arbitrary antichains of bounded suffix cost

For chains with suffix caps c_i, let P be the product of integer intervals [0,c_i], total rank R=sum c_i, rank of vector its suffix sum. Pure independent forward chains with no other binding use an antichain as their one-disclosure non-coverage condition. Any antichain A with every rank <= V satisfies

|A| <= [x^min(V,floor(R/2))] product_i (1+x+...+x^c_i).

Proof: P has a symmetric chain decomposition (SCD). A single chain is symmetric. Induct by multiplying each existing chain by an interval [0,b]. For an existing chain indexed by [0,a], take a>=b by swapping axes if needed. For i=0..b, take the path from (0,i) horizontally to (a-i,i), then vertically to (a-i,b). These disjoint saturated chains partition the rectangle (remove its bottom row and right column, repeat), and start/end local ranks i and a+b-i. Including the rank offset of the old symmetric chain preserves symmetry around (R+b)/2. Every such chain intersecting ranks <=V crosses rank min(V,floor(R/2)); if V >= center all cross center, otherwise any chain starting by V ends at or above V. An antichain meets each at most once. Thus the bound holds, and the full rank level attains it. This is a paper combinatorial proof, not a Lean result.

Consequently changing to nonuniform rank bands alone cannot increase the outer word cardinality under the same worst-case suffix cap and same fixed independent chain coordinates. The previous R5 balanced-cap argument for maximal central coefficient and position diversity applies also to these antichains, within its other stated hypotheses. It does not exclude a scheme that adds binding beyond the independent-chain antichain model, nor a joint selection that changes the per-layer acceptance/cost hypothesis.

## Constructive alternative: derive multiple chain starts from one seed

Use disjoint groups of k>=2 chains. Key generation derives an independent per-group seed from the master with leaf/group domain; expands the group seed into k independent domain-separated chain starts, then constructs the ordinary independent forward chains. When a word calls for all k suffixes of that group at their full caps, reveal one seed instead of k starts. For other groups transmit ordinary intermediate states. The verifier reconstructs starts only for such full groups. This gives exactly the intended chain-start exposure, at a cost of at least one extra expansion hash per disclosed group (and additional group seed derivation in build); no reuse across leaves or groups is intended. A full SUF proof must separately cover seeds, truncation, canonical parser and authentication, including output framing. This is a construction sketch only, not a replacement of reference polynomial starts that preserves its proof.

Uniform cap c, g groups, s singleton chains, exactly t fully opened groups. L=kg+s independent chain coordinates, W=L-(k-1)t transmitted hash/seed fields, suffix sum v. Count exactly:

K(k,g,s,t,c,v) = binom(g,t) [x^(v-ktc)] ((1+...+x^c)^k-x^(kc))^(g-t) (1+...+x^c)^s.

The subtraction prevents the unselected groups from also being fully opened. Executable inclusion-exclusion counts match 310 small exhaustive coefficients. For a variable number of full groups, mark a required minimum t to bound all admissible words by a union of marked subsets. For each subset, the fixed t groups have all their coordinates at the caps. Remaining vectors form an antichain of fewer coordinates, so use SCD on the remaining product and sum over subsets. This relaxed bound allows additional full groups and is valid for nonfixed sums too.

The first screen tests k=2..8, g=1..W, t=1..g, singles s>=0 fitting W, all positive uniform caps c<=V/(kt), with top leaf chain work L*c<=950 (generously rounded up from 395263/416), lower layer work unrestricted. V=399 top or 444 lower. Ignore all extra seed/leaf/codec cost. Second screen grants different cap a to singleton chains: a=ceil((950-kgc)/s) on the top (grants up to s-1 extra chain work), or a=V on lower layers, effectively unbounded there. The mixed coefficients match 1008 exhaustive small comparisons. Both screens allow all ranks via the SCD bound and all marked-subset counts, not just a chosen fixed sum. For d=0 all coordinates fixed, at most binom(g,t)=1 when all groups selected and no singles, irrelevant to the threshold.

Executed total 716702+788741=1505443 profile trials across 14 screens. Integer arithmetic only for counts/thresholds; displayed logs are floats. The cheap unbounded coefficient prefilter skips a row only if it cannot improve the global best or meet the threshold. The unused per-k diagnostic in seed_groups.py is not a complete per-k frontier.

Reference word cardinalities: lower 111.598941 bits, top 111.352609 bits. Earlier optimistic necessary threshold (under unchanged fresh per-word gate <=2^-127 and all signing mean work available to one layer): KMIN=45431606191426968608694723229580, log2 105.163467. This threshold is conditional on the prior gate model, not a new general security condition.

| Layer | Removed fields | Uniform caps upper log2 K | Mixed singleton caps upper log2 K |
|---|---:|---:|---:|
| top |1|102.449624|103.759099|
| top |2|98.082461|99.394669|
| top |3|93.761490|95.173918|
| lower |1|100.987347|106.225236|
| lower |2|96.469514|101.549671|
| lower |3|91.730992|96.794784|

Even the most favorable screened top-layer one-field saving fails the very relaxed minimum; lower-layer one-field mixed case crosses that weak threshold but fails the reference cardinality, ignores build, and the optimal row is a trivial always-open cap-1 pair plus 19 singleton chains with cap 444. That is not a useful repair or whole-signer cost pass. No screened row with a required saving preserves either reference alphabet, even before charging extra hashes, actual start derivation, exact wire, canonicality and binding. These screens are restricted to equal group caps and optionally different singleton caps, not arbitrary per-group caps.

## General optimistic field/rank bound for seed-compressed antichains

For homogeneous group arity k>=2 but arbitrary positive per-chain caps and arbitrary antichain, let L be the number of coordinates, W fixed field ceiling, and t=max(0,ceil((L-W)/(k-1))). Any encodable word must fully expose at least t groups. Mark any t; at least kt>=2t rank is fixed. Remaining dimension d=L-kt<=W-t and g<=floor((W+(k-1)t)/k)<=floor((W+t)/2). Using an unrestricted weak-composition rank count for each marked subset via SCD, the union bound is at most

U(W,V) = max_{0<=t<=min(W-1,floor(V/2))} binom(floor((W+t)/2),t) binom(V-2t+W-t-1,W-t-1).

If t=W then all fields are group seeds and the single word case is irrelevant for KMIN>1. t=0 includes ordinary antichains. This envelope deliberately ignores cap limits, expansion hashes, build work, all selection/codec cost, and overlaps between marked subsets. It applies to fixed uniform group arity with disjoint start groups, not arbitrary overlapping groups or a mixed-arity topology.

Exact binary search and integer allocation DP (W up to 120, V up to 10000 with a conservative 10001 lower-bound sentinel) gives minimum suffix work for five outer layers, each requiring KMIN, with total W<=86: 3070, unchanged from R5. To fit 2049 even with all verification compressions granted to these suffixes requires at least 97 fields; at 1686 requires 103. For the stronger min(reference K) the necessary field counts are 104 and 110. These numbers are lower bounds, not achievable schemes. The three-layer optimistic envelope is slightly weaker than R5 (419 rather than 427); do not interpret the relaxation as an improvement in an actual design. More layers within 86 fields cannot pass 2049 either, since five nonempty groups of consecutive independent antichain codes give the same weaker lower bound (or simply discard extra layers and apply the same bound to any five). At least 11 additional outer fields remain necessary for the proposed five-layer direction under these assumptions, about 176 bytes at reference field widths, before additional path and codec costs. No new complete size or cycle margin.

## Reproduction and next step

Python 3.13.5, commands run twice successfully:
python seed_groups.py > uniform.txt
python mixed_seed_groups.py > mixed.txt
python outer_relax.py > dp.txt
No randomness. Local Lean/lake absent; no claims of machine proofs. All source/output checked against remote blob IDs at 60bf93d. The exact outputs are included, not abbreviated. Source-policy, official verifier and cryptographic signer not run.

Next: do not repeat fixed-sum or arbitrary antichain optimization of the same independent forward chains, nor homogeneous-arity disjoint seed grouping with the same fresh per-word gate. Try an alternative authenticated disclosure topology with less than one independently transmitted node per active coordinate, not simply a full-start seed substitution, or a new carry binding proof that reduces the necessary per-layer word count by allocating security events over actual counted oracle calls. For the latter first pin NumSec/CovLoad and derive a valid charge that accounts for honest adaptive search, transcript reuse and same-message alternative signatures. Do not raise per-word mass without a valid proof. Preserve concurrent multi-guard work as independent. All original security, completeness, moment and RV64IM obligations remain open. Hidden P2MR/zkSYS deployment commitments remain a separate security assessment; no changes made to that profile or to Yukon contract.
