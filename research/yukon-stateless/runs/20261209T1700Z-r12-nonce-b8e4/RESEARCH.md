# R12 — adaptive equality-match tails and finite nonce tiers

## Scope and live source

Start c97c58d66cfbba14cc328c8cb2c266c7df72ee9c. Initial plan published at 74e452f6e090c26076b12d2314a24cac10b584e7; source and numerical milestone at 0be73aa7cb1ce6983c8ab473a65ada7f8e12b4cd. Retain the original 2490 preflight, the 2474 alternative and all concurrent runs. Neither active correlated-depth nor joint-gate partition was modified.

Live official master 4d4e1d005bb823f9916a8b0e4ff76532a072825a is an acceptance commit ("Accept submission f5c4cf25-b0af-49ae-bdcc-eefe573d414b") with claim S=2761, C=552200, A=26510. Read RULES.md, AGENTS.md, Parameters, Statements and inspected the other contract modules and reference SkelParams, SkelCodec, SkelSearch and SkelScheme. Constants unchanged: 32-byte message/SK, 16-byte full PK, lambda=16 exponential moments at 395263/3744996, all-message completeness failure <=2^-128, classical single-user SUF Q/2^127 counting all calls, lifetime 2^40, C<=200*S, 5024*N<=4121*S, universal strict 2^36-cycle termination. Live accepted 2761 is not our imported 2761 preflight and is not a result of this run. No official checker run here.

Historical source ff48d4aa0c615a2b764e5d5953c978b2abf8312e (SkelParams blob def0b435fd464531530fcb2f8d6d81b9ee026d8a, SkelCodec c08dfc01e94c5722ee82c2eedbb0373b31597835, SkelSearch 6a68220a34454c6211c27c3973e56a0f030824e6) pins the actual 2490 preflight outer model. The new official 2761 uses a folded leaf of three absorbing chains rather than seven, with changed WOTS judge and codec, and KEYGEN_LEAVES=385320 rather than 385736. Grant this 416-compression saving in a separate *optimistic sensitivity* row; do not assume its security or codec transfers to the 2490 FTS. Read live SkelParams, SkelSearch, SkelCodec and SkelScheme at the accepted head. This is a fixed-top-tree, equality-match, fixed radix-envelope screen, not a general lower bound on stateless signatures.

## New adaptive lower bound

Fix a binary sibling group with low b bits required to agree, M=2^b. Child outputs lie in independent fresh domain streams; their low b bits are exactly uniform. Count every fresh output query, including examined but discarded entries in the two-phase search. The retained construction must compute the actual matched tuple, not guess unqueried values. Pad a stopped search with fresh draws for bounding success. On a path with no cross-list match before the next draw, the conditional probability of a match is at most the number of previous opposite-list draws divided by M; repeats only reduce that number. Side choice may be fully adaptive.

For q total draws, the sum of these conditional upper hazards along any history is at most L*R/M <= floor(q^2/4)/M, where L+R=q; each cross pair is counted only once. This also bounds success probability by the union bound with adaptive conditional hazards. Let delta=2^-128. A successful keygen must discover a match in every group, so E[T] >= sum_q max(0,1-delta-floor(q^2/4)/M). This improves the earlier all-index-tuples union bound in R11 for the binary equality case.

A stronger bound applies for q<M. Each hazard h_i<=q/M and sum h_i<=q^2/(4M). Concavity gives log(1-h_i) >= (M*h_i/q)*log(1-q/M) for q>0. Hence along a forced-no-match history, product of conditional miss probabilities is >= (1-q/M)^(q/4) >= (1-q/M)^ceil(q/4). To justify the adaptive product, sample from the conditional fresh-output law given no match at each step (and ordinary intervening randomness); multiplying the successive survival factors gives the original probability of the no-match history. Averaging the uniform pathwise lower bound proves the tail inequality; no independence of adaptively selected matching tuples is assumed.

Thus Pr[T>q] >= max(0,(1-q/M)^ceil(q/4)-delta,1-delta-floor(q^2/4)/M), for q<M. This is a first-match cost only; no claim that it can be achieved while generating the many distinct pairs requested by the parent, and no completeness or security proof for the overall scheme. With stopped/failing searches the subtraction of delta accounts for the possibility of no successful result.

Exact implementation: the union tail sum uses sum_{q<n} floor(q^2/4)=m(m-1)(4m+1)/6 + (m^2 if n odd), m=floor(n/2). The second bound uses 2^40 fixed-point arithmetic rounded downward after every multiplication, and lower rectangles on q with stride max(1,floor(sqrt(M))/128) (integer floor), through min(M-1,5 floor(sqrt(M))). Subtract one fixed-point unit for delta. Use the larger of the two summed bounds, then floor 1024 times that cost. All bound selection is exact integer or Fraction arithmetic; float is display only.

For example b=19, the original binary cross-pair union bound gives >=965.936779 queries; the adaptive-product bound gives >=1279.651279. For b=10 the bounds are 43.171875 and 55.557174. No physical timing is inferred.

## Fixed topology allocation

416 WOTS leaves, 320 deep and 96 shallow, grouped into 160 depth-8 nonce tips and 48 depth-7 nonce tips. The tree above these tips has 207 binary groups. For each group g let w_g count its deep WOTS descendants. Every deep path has 9 sibling values including one fixed sibling leaf, one nonce sibling, and 7 originally matched values. Old top match sum 19+7+6+5+4+3+4=48. The old codec stream is exactly 4125 low bits in each of the four (shallow1,shallow3) flags; executable check confirms. Grant arbitrary independent b_g per group, subject to the original no-match-at-tip-pair restriction initially. Count all groups, including those with zero deep descendants.

For the retained eager WOTS leaf work, 416*(22*42+2)+104*5=385736 on success. Matched-tree nonce and parent queries are in distinct domains from WOTS chain, coefficient and leaf generation, so no overlapping calls in this scoped construction. Jensen on the keygen exponential moment gives E[N]<=395263, hence expected group calls <9528 (generously round up). Even allowing 416 overlaps, <9944. Grant the new folded leaf's saving plus the 416 overlap for a still more generous bound <10360. The root hash, extra pair requests, failures, duplicate removal, signing budget and machine overhead are not charged; dropping those only makes the lower-bound screen more favorable.

Set c_b=floor(1024*lower_bound(b)). For u>=1, the integer dual upper bound for the weighted sum of b_g is

  [u*B*1024 + sum_g max_b (w_g*b*1024^2 - u*c_b)] / 1024^2.

Divide by 320 to bound the average deep-path b sum; at least one deep path has integer sum no greater than the floor of this average. Search all u=1..4096 and b=0..29, with b>=30 excluded by monotonicity of the simpler union lower bound (even b=29 exceeds the entire budget). Exact results:

| Expected group budget | Upper average deep path matched bits | Largest possible uniform integer gain over 48 |
|---:|---:|---:|
| 9528 | 3306459617/33554432 = 98.5401754677 | 50 |
| 9944 | 16680966501/167772160 = 99.4263082802 | 51 |
| 10360 | 16829634917/167772160 = 100.3124410927 | 52 |

All three duals use u=698. The minimizer/maximizer selections are not feasible allocations: the cost bound only lower-bounds each group's actual work.

## Wire accounting and finite nonce repair

The original Asym.lean model has 18743 fixed bits and radix product R=prod([623523,1,1,1,11,11,11,14,45,2128,194,164,194,164,4,512,155])*140^151, giving exact envelope N=2^18743*R. log2 N=19917.69565821979, ceil bytes=2490, packing slack 2.30434178021 bits. Adding one independent full Merkle sibling (140*2^120) needs 52.82494123673 more bits of compression to fit 2499, and a chain-like field (140*2^121) needs 53.82494123673. We give the candidate ideal exact factor 2^gain across the existing fixed wire envelope, ignoring all further changes. Even the generous 10360-call model only permits 52 uniform integer matching bits gained; exact integer comparison N*140*2^120 > 2^(2499*8+52) excludes the extra sibling in that fixed codec with unchanged nonce radix and no match at tip pairs. This is tighter than R11's general raw path saving bound.

Next permit matching at formerly unmatched nonce-tip pairs and alter the uniform nonce cap r. Each nonce tip evaluates at most r independently uniform low-bit values. If D_L is the number of distinct left values among all r draws, the probability that all r right values avoid them is E[(1-D_L/M)^r] >= (1-E[D_L]/M)^r = (1-1/M)^(r^2), by Jensen. Even adaptive lazy use of these finite streams cannot eliminate this no-match event. Completeness therefore requires (M-1)^(r^2)*2^128 <= M^(r^2) for every such group. Exact integer threshold scan:

| b | Smallest necessary r within 1..127 |
|---:|---:|
| 0 | 1 |
| 1 | 12 |
| 2 | 18 |
| 3 | 26 |
| 4 | 38 |
| 5 | 53 |
| 6 | 76 |
| 7 | 107 |
| 8+ | impossible in 1..127 |

A cap of 1 gives one possible value at every tip, and by induction at every internal node; any positive b succeeds with probability <=1/2 at that group in the independent-domain model. Thus cap1 cannot yield any matching gain. For the other caps, test each tier's minimum r (2 for b=0); charge its exact radix ratio r/14 in N. Allow all tip-pair groups any b up to the necessary cap, not just uniform depth parameters. This is an optimistic necessary condition. With original eager leaf work and no overlap, every tier requires >=2500 bytes for the extra Merkle field even under the favorable first-match cost relaxation:

| r tier starts | 2 | 12 | 18 | 26 | 38 | 53 | 76 | 107 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Max integer gain | 50 | 51 | 52 | 53 | 53 | 54 | 54 | 54 |
| Minimum modeled envelope bytes | 2500 | 2500 | 2500 | 2500 | 2500 | 2500 | 2500 | 2500 |

The cap2 exclusion is especially narrow: 0.0175863 raw bits in this fixed envelope. Do not generalize to a differently packed codec, a changed carry, per-node nonce radices, or a selected/adaptive topology. The 9944 sensitivity leaves open b=0 low cap and b=3,5 tiers (and 10360 is looser). A row whose lower bound is 2499 does not give an attainable parameter set. In particular no actual pair-list availability, exponential moment, all-message completeness, memory or cycle upper bound has been demonstrated. Reducing the number of transmitted fields or exploiting cross-level information might bypass this scope. Also an extra independent sibling gives only one binary route bit unless combined with a new topology; this does not itself repair the approximately ten-bit conditional deficit.

## Executed evidence and next experiment

Python 3.13.5, standard library; command python3 screen.py > output.txt, exit 0. Deterministic, no randomness. 200 closed-form checks, 15 direct union-tail checks, 4 exact original stream flag checks, and exact integer nonce threshold and envelope comparisons passed. Source blob 84b52366bc0b99bffcdca001de5a27b06c746d88 verified identical to local git hash-object; local SHA256 054cfd3562438c1ae3442e1406e67af68c95f2f677eacb68dc9f984b85648b40. Full output SHA256 cffd587984e2bcac922cb9a623253a86619840ca3e806959c35fd9dc6c53cb7b; selected results saved and full output reproducible by command. No Lean available here. Paper derivations and executable arithmetic are not a Lean certificate; no actual signer, RV64IM binary or official verifier run. No new complete qualified signature. Best rejected model 2474 bytes; primary 2490 modeled 2042/2042 verification compressions, no compression headroom, 498000 cycle ceiling (232540 non-HASH cycles at 2042, not a measured/proved bound); FTS build/top search 997532/1002680 modeled, 5148 margin. At 2499: 2049 compressions and 499800 cycles; no repair has established these. Separate 2761 preflight remains unchanged. Hidden full 256-bit commitment generic fixed-target quantum preimage benchmark and exposed-signature/proof security are separate; no new statement about those.

Next concrete experiment: exploit the live folded-three leaf's actual 416 top compression savings only after recomputing its WOTS acceptance/judge and complete wire. For remaining low-nonce and b=3,5 tiers, derive a throughput bound coupling parent demand to lower distinct matching-pair availability, charging duplicate examination and finite caps, instead of independently assuming one pair per group. Test whether any residual tier can meet the unchanged envelope and budget. In parallel, explore joint carry charging/changed authenticated topology, not more unbound label arithmetic. If still excluded, pivot beyond the fixed top tree. Maintain proof obligations: actual domain-separated ROM algorithm, adaptive lifetime SUF including same-message alternate encodings, all-message completeness and exponential moments with failures, exact RV64IM images and universal rejection/termination proof.
