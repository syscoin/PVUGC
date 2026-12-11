# Structural screen: remove a complete FTS middle round

Status: research hypothesis and exact finite screens only. No replacement signature, Lean certificate, official verification, or security improvement is claimed.

## Pinned source and accounting

Accepted #790: `77365c73668d2ae7288bb1b7112b69157738baad`.
- [Official contract](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/RULES.md)
- [Signature parameters and field counts](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/submission/ShrincsGolfCandidate/Match/SkelParams.lean)
- [Round codebooks and actual coverage predicate](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/submission/ShrincsGolfCandidate/Match/CodeWBase.lean)
- [Executable-level compression formula](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/submission/ShrincsGolfCandidate/Match/BudCount.lean)
- [Exact outer code-count and retry-cap inequalities](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/submission/ShrincsGolfCandidate/Match/NumSheet.lean)
- [Numeric witnesses](https://github.com/Layr-Labs/shrincs.golf/blob/77365c73668d2ae7288bb1b7112b69157738baad/submission/ShrincsGolfCandidate/Match/NumParam.lean)

Baseline S2758, A37944, 2262 verification compressions. It has46 FTS edge nodes and86 outer WOTS chain nodes, with one additional guard value. Twelve middle rounds use depth3, caps(8,8,6), digit sum9 and255 weighted ranks over47 unique words. Its full wire is already within0.1153bits of capacity. Uniform radix reduction from135 toward128 cannot provide a large change (about13bits across168 fields before considering proof and other field adjustments).

The proposed search changes the number of middle rounds, rather than repeating the old outer WOTS/antichain/2490 graph searches. Delete one of the twelve middle rounds and co-optimize the remaining codebooks, their ordering and actual owner/load distribution.

The direct removed wire component is3*(121+log2(135))=384.23044679bits, about48bytes. This is a component calculation, not a full new wire layout. With outer chains unchanged, N_CHAINS would132->129 and the FTS offset46->43. Digest/rank decoding, owner transitions, round indices, guard final-round index, all field offsets and mixed-radix products must change together. Removing a round also removes one leaf choice and one rank choice from the old digest space; those11-ish bits cannot be silently discarded or credited twice. A new256-bit digest mapping and its exact preimage counts must be specified.

BudCount.rdCost for a nonterminal depth3 middle round is sum(caps)+digitSum+(depth-1)+1=22+9+2+1=34 compressions. S2710 would permit floor(4121*2710/5024)=2222, so the48-byte objective requires40 fewer compressions. Deleting the round provides34;6more must come from elsewhere. Every rejected input must satisfy this ceiling too.

## Executed exact local coverage screen

`local_coverage.py` evaluates the existing `meets` predicate for one fixed owner, depth3, averaging over target words and random disclosed leaf/word types. Inclusion-exclusion over the three uncovered edge events gives exact rational coverage for q=1,2,4,8,16,28 independent disclosures. Fixing the target leaf to0 uses the full binary tree's XOR symmetry.

`cap_screen.py` checks123 ordered cap triples in[2,14] with cap sum22, digit sum9, and near-uniform integer multiplicities totaling255. It also checks the inclusion-exclusion evaluator against direct enumeration in8 tiny instances. All8 exact checks passed. This is a modest, clearly bounded first screen, not a global optimizer or exhaustive search over weights.

The best tested q2-local profile is caps(4,9,9), but optimizing q2 alone is misleading:
- Current weighted(8,8,6): log2(local coverage) at q1=-5.18155, q2=-2.36509.
- Tested(4,9,9): q1=-4.63611, q2=-2.41550.
- Its12->11 round independent local-product surrogate loses1.8106bits at q2 and11.1814bits at q1.
- Its chain construction work per depth3 owner is116 instead of96, before the common interior/link operations.

The local test ignores cross-owner child disclosure, actual owner-path correlations, adaptive signing, occupancy over2^40 requests, and the firewall. It cannot certify or numerically estimate the full forgery probability. It rejects the idea that a local q2 gain alone pays for deleting a round. The next optimizer must retain multiple load/q objectives and then run actual whole-graph mean, path, pair and firewall calculations. The previous2490 single-disclosure error must not be repeated.

## Executed exact six-compression companion screen

`outer_six_calls.py` reproduces all four baseline NX, NS, CT, CHI and CR witnesses exactly from the polynomial definitions and folded-code exclusion. It enumerates all84 nonnegative four-layer allocations of6 reductions in V, preserving L,w and tree sizes.

The candidate minimizing the largest relative CR increase has:

| Quantity | Baseline | Screened |
|---|---|---|
| V |444,400,444,399|443,398,443,397|
| CT |45635,53159,45635,54132|46652,55139,46652,56181|
| CHI |194,167,194,164|190,161,190,158|
| CR |605321,859126,892051,1293403|618856,891332,911998,1342694|

The largest retry-cap increase is3.81095%; each accepted-code population retains96.329%–97.813% of baseline. This reduces verify work by6 and decreases the carried high-digit information by0.166673bits. It does not show the signing exponential-moment bound survives. CR values are finite trial caps, not expected work, and matched-tree lists must supply their demand. The exact baseline caps were recovered before testing any new parameters.

A second allocation V=[439,399,444,399] minimizes total added CR in this screen (87990), but increases the most affected cap11.9219%; it may be worse for the coupled signing tail. Neither profile is a qualified construction.

## Next precisely bounded experiment

1. Pin the current accepted source and contract again; preserve#790 only as this screen's baseline.
2. Search11middle rounds with ordered cap triples, sum/rank distributions and varying code weights. Retain q1 as well as q2..28 constraints; never rank by q2 alone. Include depth-weighted owner construction cost and actual owner transition map.
3. Use V=[443,398,443,397] as a starting point for the six-call accounting companion; keep its full count data. Recompute skipped-word probabilities, matched-tree list demands, keygen/signing moments and universal machine costs.
4. Rebuild the actual14-round coverage mean, fractional path, pair and firewall tables. The root security bill (including all query charges, weak-key tails and changed digest preimage counts) must close before this becomes an implementation candidate.
5. If the full security/cost screen rejects deletion, record why and move to a different structural hypothesis; do not keep rebasing a two-byte codec change and describe it as a major attempt.
6. Only a complete exact source/policy/Lean/axiom/official check can qualify a submission. This local screen itself is not submission material.

Reproduction (Python3 stdlib, no randomness):
`python3 local_coverage.py`
`python3 cap_screen.py`
`python3 outer_six_calls.py`

All three commands exited0 in this run. Exact rational numerators/denominators are retained in JSON; floats are display/selection aids only. The record for123 candidates is available in cap_screen_results.json; selected rows and exact outer witnesses are sufficient for a compact public checkpoint.


## Closing free-weight diagnostic

A follow-up allows arbitrary real probabilities on the existing 47 middle words. Twelve seed-0 SLSQP restarts for one-disclosure minimization and a separate joint epigraph run found no local-product profile that compensates for 12 to 11 rounds. The needed local log2 values are q1 <= -5.652604 and q2 <= -2.580099. The best q1-only point found is -5.619432 with q2=-2.219927. The joint minimax ratio is 1.171399 above the allowed coverage, with q1=-5.424371 and q2=-2.351867. These are nonconvex numerical results, not a global lower bound or actual whole-game security bound.

Do not spend the next run on fixed-book weights alone. A meaningful continuation must change the actual owner-transition, disclosure topology or position/load distribution jointly and screen all relevant disclosure loads. See free_weights.py and free_weights_results.json; requirements.txt records the installed numerical dependencies.
