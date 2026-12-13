# R11 — adaptive matched-child cost and mixed-arity top authentication

## Scope and source

Start head 965d425d8ed06c0e4a6b95601e9a9084d6467469; plan 448a056e1ff2ad4f12e409459081450485f6dbe7; intermediate publication 13186677e1d03552e5247404aeb1c69bb638cfa0. Official master d977b3075b7cfb47711e1afb7175c8bd8d54de95; accepted claim S=2762, C=552400, A=25613. Read live RULES, AGENTS, Parameters, Statements, Security and reference Match/SkelParams, SkelCodec, SkelScheme, SkelSearch. Unchanged 32-byte message and secret key, 16-byte entire public key, 2^40 lifetime, SUF Q/2^127 counting honest calls, all-message completeness failure <=2^-128, exponential moments lambda=16 at 395263/3744996, universal verifier 5024*N<=4121*S and C<=200*S, strict termination below 2^36 cycles. No claims about hidden Syscoin commitment, exposed-signature quantum security or proof-system security are changed. Active correlated-depth and joint-gate partitions were left intact.

Test a structurally different route to paying for the 2490 repair: save a full authentication field by changing the top tree to higher or mixed arity and more general matched-child relations. This is a lower-bound screen, not a working replacement or a general impossibility. Keep 416 fixed top WOTS leaves and reference leaf work; allow arbitrary fixed rooted tree shape without unary nodes and arbitrary fixed local lossless reconstruction relations. Each child candidate is a fresh distinct-domain oracle output mapped to the reference Merkle radix, with independent lazy-sampled streams per child. A local decoder sees one known child and a fixed-size local symbol, plus fixed context independent of the oracle; it reconstructs the whole tuple. The symbol alphabet and relation may differ by node and known-child index but are fixed before oracle sampling. No free oracle-dependent side information, cross-node sharing, variable topology, changed WOTS leaf generation, or cross-level adaptive compression is granted. The existing digest carries are treated separately and cannot be counted again as matching savings. This model grants free decoding and optimistic one-compression cost per fresh child query, regardless of arity.

## New lemma: expected cost for arbitrary adaptive matching

Let L=140*2^120, the reference Merkle output alphabet. The low 120 bits are uniform and independent of the high radix digit obtained by reducing a uniform 64-bit word mod 140. Thus pmax=ceil(2^64/140)/2^184. Direct exact rational checks give 2^127*L*pmax^2 <= 1 and 2^127*pmax < 1. For r>=2 children and a local symbol alphabet of cardinality <=2^w, at most L*2^w tuples can be reconstructed from any fixed child coordinate. The probability for a tuple of independent child outputs to belong to the relation is therefore <=L*2^w*pmax^r <=2^(w-127*(r-1)). Define b=127*(r-1)-w; b>=0, or relax to b=0 if the code is longer. For different child-index alphabets take the smallest cardinality; this only weakens all path cost bounds. No assumption that the matching relation is equality of low bits is needed.

Pad each child domain with an independent infinite stream of fresh oracle outputs. Lazy sampling permits fully adaptive choice of which domain and input to query next; it does not change the joint distribution of any fixed index tuple. If a matching tuple is discovered within q fresh queries across the r domains, the sum of its positive stream indices is <=q. There are exactly C(q,r) such index tuples (stars and bars); union bound gives P(success and T<=q) <= C(q,r)*2^-b. This avoids treating an adaptively selected matching tuple as an independent uniform tuple. Repeated inputs do not enlarge the fresh streams.

Completeness in the scoped construction implies a valid selected tuple exists at each fixed group with probability >=1-delta, delta=2^-128. Thus P(T>t) >= max(0,1-delta-C(t,r)*2^-b). Sum the tail up to q-1 and use the hockey-stick identity:

  E[T] >= q(1-delta) - C(q,r+1)*2^-b.

Maximize over integer q>=0; the increment is 1-delta-C(q,r)*2^-b. This gives an exact monotone lower bound with a simple integer binary search. It applies even if the group search is stopped early when a different group fails. It is a cost bound, not a forgery probability or security reduction.

If k of the r child streams are fixed one-output leaves, only s=r-k streams can vary. On success the k leaves have been queried. For s>=1 use the stronger bound

  E[T] >= (k+q)(1-delta) - C(q,s+1)*2^-b.

If s=0 and b>=1, success <=1/2, incompatible with completeness in this fixed local model. For b=0 charge at least r(1-delta). The first experiment grants even fixed leaves arbitrary candidate streams; the second enforces their fixed-output status.

## Exact whole-tree budget and DP

Reference deterministic leaf work on a successful build: 416*(22*42+2)+104*5=385736 compressions. Jensen on the unchanged keygen exponential moment implies E[N_keygen]<=395263; failure allowance costs at most 385736*delta. Child-domain group queries are disjoint across groups because each non-root node belongs to exactly one parent. Count at least one compression per fresh child query. At most 416 calls overlap the already charged WOTS leaf work; subtract this generous overlap once. Thus total expected child-group queries <=395263-385736*(1-delta)+416 <9944. This excludes root hash and other overhead and is deliberately favorable to alternative designs.

For each (r,k,b) tabulate the floor of 1024 times the cost bound. Drop b values whose single-group lower bound exceeds the entire 9944 allowance. Let w=127*(r-1)-b. A group with n descendant leaves contributes n*w to the sum of all leaf path lengths. For a nonnegative rational multiplier lambda=u/16, minimize total wire sum plus lambda times total lower-bound group cost by DP over n=1..416. For each r=2..10 and k fixed leaves, partition n-k into r-k positive subtree sizes >=2. The min-plus recurrence uses smaller subtree entries. It includes every fixed unbalanced tree of those arities. All cost and objective arithmetic is integer, scaled by 1024*16. For a feasible tree, subtract lambda*9944 from the minimized objective and divide by 416 to bound its average path wire; maximum path is no smaller than average. Floating arithmetic is used only to display and pick a tested multiplier; each selected bound is an exact rational. This is a dual bound, not a claim that the minimizing shape has a feasible keygen.

For arity >=11, even if all 9944 calls go to one group, Markov gives probability >1/2-delta of successful discovery by 2*(9944+1)<2^15 calls. A group on a path whose raw local path budget is at most 1097 bits (or 1098 after rounding a local radix) has b>=127*(r-1)-1098. The union upper bound 2^(15*r-b) is <=2^-7 for r>=11, contradiction. This excludes higher arities for an improving tree; no arbitrary cap on the search is assumed.

## Results

| Model | Exact lower bound on mean path bits | Best u | Optimistic minimizer |
| --- | ---: | ---: | --- |
| All children can vary | 6831884258/6815744 = 1002.36808454 | 18 | 415 binary groups |
| Fixed WOTS leaves | 6850944028/6815744 = 1005.16451733 | 15 | 415 binary groups |

Restricting to binary at the selected dual yields identical exact minima in each relaxation. This says higher arity does not improve this lower-bound objective; it does not rule out every higher-arity tree as a solution to a different optimization.

The reference deepest top path has nine 140*2^120-radix sibling values, matched bits 19+7+6+5+4+3+4=48, hence raw information length 1096.163547 bits, conservatively <=1097 with ceiling, before digest carries and separate nonce. Shallow path ~973.034264 bits, mean ~1067.749097. This comparison is only the raw local authentication component, NOT total signature length or its variable mixed-radix packing; retain the original carry accounting. Fixed integer local symbol widths require a maximum path >=1006 bits, so saving 128 bits uniformly is impossible in this model. Even fractional fixed radices cannot repair this conclusion: round each local log2 alphabet upward by <1 bit; every retained group has integer w>=101, hence actual log2 width >100 (or >=100 conservatively), and an improving path <=1097 has at most ten groups. The lower bound becomes >995.1645 bits for some actual path; maximum uniform raw saving is <101.836 bits. This does not exclude combining smaller savings with existing nine-byte room or changing other layers. Do not infer that a 12-byte saving is achievable. Nonce overhead and actual construction cost would tighten the bound.

The fixed-leaf dual minimizer has average integer width 1005.846, max 1032, lower-bound costs 9641.535; it is not a construction because these are lower bounds on expected work, not upper bounds, and all other moment, resource and security obligations remain. The relaxed minimizer even exceeds the optimistic group budget (10051.665). No new complete size ledger or qualifying candidate.

## Execution and limits

Python 3.13.5, stdlib. Commands:
  python arity.py > output.json
  python arity_fixed.py > fixed-output.json
Both exit 0. 73+208=281 small exact checks: direct tail sums versus maximizer and exhaustive ordered partitions versus DP. A separate exact Fraction check verified the radix inequalities. Full deterministic output can be regenerated; selected-results.json stores source/output SHA256 and the exact selected rows. No randomness, no Lean installed, no cryptographic signer, official verifier, measured RV64IM cycles, or proof of exponential moments, all-message completeness, adaptive SUF, or termination. Scope is a fixed top tree with fixed local codes and unchanged leaf work; no bound on adaptive key-dependent codebooks, shared cross-level side information, selected lower trees, variable topology, other leaf costs, or all Yukon constructions.

Primary 2490 model still requires repair: modeled verification 2042/2042, cycle ceiling 498000, modeled FTS build/top search 997532/1002680 (5148 calls of modeled margin), conditional two-disclosure term still fails. 2474 remains unqualified (2029 compression ceiling, 494800 cycles); 2499 allows 2049 and 499800. Actual machine and security margins unknown. Official accepted reference remains 2762 at the pinned head. Original 2761 preflight preserved; no imported checks rerun here.

## Next experiment

Do not simply raise arity or repeat independent alphabet screens. The remaining narrow route in this fixed top-tree model is <102 raw bits of uniformly saved path data, plus any existing nine-byte wire room. Test actual binary matched-list allocation against the fixed-leaf dual (not treating a lower bound as attainable). For a concrete candidate include fixed nonce ranges, exact match-list sizes and rejection/failure tails, all carry fields, per-path max and complete mixed-radix wire, moment budget and signing reproduction; only then test whether one extra independent authenticated route field is affordable. Adding one sibling gives at most one binary route bit absent a new authenticated topology, so does not itself repair the missing ~ten bits. In parallel preserve the existing multi-guard and joint-gate partitions. A fundamentally different code may use cross-level authenticated side information, but it must count that information, prevent adaptive reuse and prove the actual security game. No weakened lifetime or deployment substitution.
