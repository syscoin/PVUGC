# Run 2: entropy obstruction and reduced-work repair frontier

## Contract and scope

Pinned live Yukon master b33997e186d905c257f88c27c3fb08a79c5605c3; PR #698 open at ff48d4aa0c615a2b764e5d5953c978b2abf8312e; #674 merged. Re-read RULES.md, AGENTS.md, Parameters, Statements and Security, and reference SkelParams/SkelScheme/Shape. No contract changes. Prior baseline archive source is preserved in this branch; its central count is independently reproduced with an extended recurrence. This is abstract combinatorial research, not a signing implementation or whole-game bound.

## New mathematical obstruction: maximum entropy

Let X,Y,Z be independent words drawn from ANY common distribution on the balanced fixed-route depth alphabet [0,6]^29 x [0,20], with sum exactly 97. Coordinatewise disclosure power is the ordering in the existing conditional model. Let U=max(X,Y) coordinatewise. For each u, P(Z<=u)^2 >= P(U=u), since the event U=u implies X<=u and Y<=u. Hence

  P(Z<=U) >= sum_u P(U=u)^(3/2) >= 2^(-H(U)/2),

where the last step is Jensen applied to E[2^(log2 P(U)/2)]. This needs no independence among coordinates and works for arbitrary weighted or nonlinear codebooks on this same fixed-sum alphabet. It includes exact repeat words. It is a lower bound on average conditional coverage, not an adversary or a whole-game theorem. It does not cover non-iid conditional draws, non-coordinatewise authentication topologies or other alphabets/sums.

For each coordinate X_i on q symbols let F_j=P(X_i<=j), with F_-1=0, F_(q-1)=1. Max-coordinate law has probabilities F_j^2-F_(j-1)^2. E[X_i]=sum_{j=0}^{q-2}(1-F_j). By subadditivity H(U)<=sum H(U_i). Bound H(U_i)+(3/8)E[X_i] by maximizing over monotone CDFs, independently at each coordinate. Since sum E[X_i]=97, subtract (3/8)*97 at the end.

The DP entropy_bound.py encloses each non-final CDF in grid cells of width 1/2048. It maximizes over nondecreasing cell indices, allowing the CDFs in adjacent transitions to vary independently within their cells (a relaxation). For transition k to j, the probability lies in [max(0,j^2-(k+1)^2),min(1,(j+1)^2-k^2)]/2048^2 with the upper endpoint clipped at 1, and exact boundary CDFs at 0 and 1. It enlarges each probability interval onto a 1/16384 grid, bounds -p log2 p by monotonic endpoint evaluation or the global rational cap 0.531, and uses the lower CDF endpoint for the positive mean term. Entropy table values use rational atanh-series upper bounds for ln and a lower bound for ln2, then round upward to integer units 2^-32. All DP operations at these parameters fit int64. The peak bounds follow from 2.718<e<2.7188 and ln2>0.693, established by the positive exp/atanh series and geometric tail; 0.3678<1/e<0.368. No floating-point logarithms enter the inequality (only display). The numerical DP has not been verified in Lean.

Executed integer result:
- dual(q=7) <= 15782048903 / 2^32
- dual(q=21) <= 38382007431 / 2^32
- H(U) <= 339831990226 / 2^32 = 79.1233010185 < 79.5.

Under the preserved simplified independent uniform route/filter model, with 64*2^29 routes and factor 1/138600, the displayed two-disclosure contribution is at least 2^(-H(U)/2)/(2^70*138600). Since H(U)<79.5 and 138600^4<2^69, the exponent is strictly less than 127. Numerical exponent bound is 126.642218. The same average result follows with nonuniform routes if all three routes are iid and each conditional law obeys the sum-97 assumption, by sum p_r^3>=1/R^2.

Thus merely changing the depth-code distribution at sum 97 cannot pass even the original simplified fixed-pair 2^-127 screen. This strengthens the dot's projection bound (which only excluded zero coverage) to arbitrary average coverage at that sum. Important: the 2^-127 screen is a planning comparison, NOT the contract's actual Q-dependent SUF statement. No inference of a whole-game attack or an impossibility theorem follows.

## Constructive reduced-work parameter frontier

Extended the exact positive three-word coefficient recurrence from joint.cpp to return ALL common fixed sums 0..97 in a single computation. Six independent tiny brute-force checks pass for every sum. At 97 the original count and word count match exactly. For N(s) words and K(s) covering triples, the two simplified screens are 1/(N*R*138600) and K/(N^3*R^2*138600), R=2^(35+b) where b denotes hypothetical independent authenticated extra route bits.

All 98 sums with b=0 fail at least one screen; best pair exponent among repeat-pass sums is 111.295073 (s=62), versus 107.628591 at s=97. With 8 hypothetical independent route bits, 21 sums (46..66) pass both simplified comparisons, maximum raw word/route entropy 113.268675 bits at s=66; with 9 bits, s=86 gives 118.289421 bits; with 10 bits, s=97 gives 119.832859 bits. Seven or fewer bits cannot pass both at any tested sum. These are exact integer comparisons with 2^127, not calibrated global security claims. Raw code entropy excludes the six top-owner bits. The corresponding filter/acceptance probability and full security must be recomputed; the main asymmetric preflight's raw code entropy was 119.7077, so eight bits plus lower sum may have unacceptable signing/acceptance costs.

This gives a precise new frontier: at s=86, the balanced model has 11 fewer depth-step compressions than the central s=97 model. More precisely, the balanced guard model charges 29*6+s, not the entire allocated 277 steps. At s=86 the conditional verifier total is 1737+28+174+86=2025, leaving 17 of the 2042 allowed compressions at 2490 bytes (24 at 2499). At s=97 it is 2036, leaving six. Applying the original owner-build arithmetic to two 6-step guards per pair yields 554112 FTS build compressions, or 660252 including the old 106140 matched-top allowance, leaving 342428 against the modeled allocation 1002680. None of these are measured machine or exponential-moment bounds. This could leave room, but this does not allocate any actual new nodes or instructions. The old balanced code was only abstractly screened, not an implementation; its two-sided guard construction costs also need a fresh signer build calculation. Nine extra wire bytes at 2490 cannot simply accommodate even one full independent 16-byte sibling, let alone nine. Do not claim a smaller repaired signature.

## Next concrete experiment

1. Prioritize a new authenticated routing topology instead of sum-97 depth recoding. Examine merging top-owner routing with an existing outer authentication layer; explicitly check whether distinct FTS root labels force multiple WOTS disclosures under one fixed leaf. Any attempt to reuse a WOTS leaf must preserve one-time binding (no label-dependent WOTS reuse). Derive a wire and signer-build ledger before large search.
2. In parallel, evaluate heterogeneous guard alphabets and lower fixed sums with the entropy dual, keeping the exact repeat-code entropy and digest acceptance constraints. This run does not exclude nonuniform codebooks at s<97.
3. For a candidate with real new labels, rederive actual matched-tree digest/selection distribution, adaptive multi-disclosure cover terms, completeness, moments and machine proofs. Record the full Q accounting. Do not count hypothetical independent bits without an authenticated witness.
4. Formalize the entropy inequality and DP induction in Lean when toolchain is available; exact executed arithmetic and C++ crosschecks are not kernel proofs. Lean absent in this environment.

No qualifying signature yet. 2490 is still an unqualified format model; 2474 remains an unqualified alternative. No deployed-key security claim changed.
