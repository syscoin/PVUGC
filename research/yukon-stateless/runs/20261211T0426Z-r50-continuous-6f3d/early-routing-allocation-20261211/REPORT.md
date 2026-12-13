# R50: early owner routing and joint position allocation

## Result

This bounded screen closes the tested U8 control family without selecting a new candidate. It changes the first two owner transitions and position weights together, keeping the published local books. The best of 861 tested position allocations still has a downward-rounded mean-certificate contribution of **2.2788489087192511591096179911264661082531** after allowing an optimistic signing-cost acceptance reduction. A value above one already exceeds the normalized whole security allowance for this certificate family.

This is a failed numerical sufficient-certificate route. It is not an adversarial attack, a proof that every construction of this shape is insecure, or an impossibility result.

The selected R50 program remains unchanged. This experiment does not qualify the conditional 2744-byte signature.

## Construction and exact transition screen

The U8 control halves the initial owner classes from 16/32/64 to 8/16/32 and reduces the final top-tree matching requirement from three bits to two. Its previously measured conditional wire length is 2744 bytes, including canonical/radix overhead, for a 14-byte saving. Eleven outer verifier-compression cuts are still required.

For each of the first two FTS rounds, this experiment changes the low four leaf bits through an invertible binary linear map P:

`nextOwner = (16 * owner + P(leaf)) mod 512`.

The first transition has 35 possible two-dimensional kernels and the second has 15 one-dimensional kernels. Their 525 pairs induce 24 distinct local coverage laws (six first-round laws times four second-round laws). The program checks all 512 owner differences and 16 leaves for all 50 maps: 409,600 exact transition/quotient cases. Maps remain bijective and preserve the independent leaf distribution and rank multiplicities. The low-bit kernel is accounted for in each actual four-class transition, rather than merely relabeling an unchanged recurrence.

The raw codebook and rank-slot multiplicities are unchanged. Therefore the modeled hash build and search counts are unchanged by the maps. Any additional machine instructions needed to implement a map remain unassembled; the cost screen optimistically omits them.

## All-load and class results

All 24 laws were propagated through the whole finite owner graph for q=1 through 28 and all three initial owner classes. The stored 672 rows include lower and upper fixed-point intervals. At each load and class the original routing minimizes the lower interval; no tested map improves it. The three q=1 control intervals also contain independently computed exact closed-form fractions.

For q=17 the original U8/U16/U32 means are approximately 2.0801883959006675e-32, 4.1211788986833074e-33, and 8.718445936734526e-34.

The q=15–20 contribution across all three classes is **1.6484036436980143612489921482916433179203**. At the previously computed cost-feasible acceptance ratio 3459/3998 it remains **1.4261701359558358368084701953328649916674**. The earlier 1.09818594 figure used only the weakest class; it was a valid narrower floor, not the complete three-class contribution.

## Joint position allocation and optimistic cost

The allocation grid holds the first class weight at 25, sweeps the second weight from 20 through 40 and the third from 20 through 60, all in integer steps: 861 profiles. All three fixed position counts are retained.

For an intentionally favorable relaxation, each load and class may use the pointwise smallest mean among all 24 routing laws. An actual single construction cannot generally choose a different routing after observing the disclosure count; this relaxation only lowers the screening floor.

The sum retains q=1 through 28 and only the nonnegative Y0 term. Higher loads and the remaining positive mean/path/pair/firewall charges are omitted. Exponential factors are bounded downward using a positive Taylor-series upper bound for exp(x), including a geometric tail, followed by a reciprocal. All stored arithmetic uses integer/rational or 2^-256 fixed-point intervals.

The signing-cost lower envelope removes all retry/failure branches and all eleven required outer-compression cuts, while preserving the shortened few-time construction and search costs. This makes the minimum acceptance more favorable than the previously checked complete 364-allocation cost witness. For each allocation the script solves its exact rational lower envelope before multiplying the mean floor.

| Allocation weights | q1–28/Y0 mean floor | Optimistic minimum acceptance ratio | Product |
|---|---:|---:|---:|
| Original [25,30,36] | 2.8419629166149122504319735466141137011934 | 0.8064660370918713552289627134553559809253 | 2.2919465709244847223684927868076516866849 |
| Best tested [25,31,38] | 2.8223621243442984952983409523825865843035 | 0.8074261233393931273502635356903523510223 | 2.2788489087192511591096179911264661082531 |

Every tested profile exceeds one even under this optimistic cost relaxation. Do not repeat this bounded map/allocation family as if an unexamined q2 weight adjustment remained.

## Execution and reproduction

The calculations actually ran in bounded cloud V8 stages while the local workspace was offline. EXECUTION.json records the individual stages and actual checks. The largest all-load half took 31.324 seconds and completed through the yielded execution cell. No local Node or Lean run is asserted.

The included source is a portable reproduction wrapper. Its exact input SHA-256 is pinned in the source and it requires a fresh output path:

```sh
node screen.cjs --inputs public-inputs.json --output replay-new.json
```

The complete wrapper was syntax checked but was not executed as a single Node process. RESULT.json assembles the actual staged results; ALLOCATION-GRID.json and SIX-LOAD-RESULT.json preserve the full additional rational outputs. Reproductions should compare mathematical fields, not elapsed time or observation timestamps.

## Security and implementation scope

This is an inherited mean-certificate calculation on the changed finite graph. It does not establish adaptive strong unforgeability, all q beyond the stored range, or path/pair/firewall charges. It does not prove the new 256-bit digest map, simultaneous completeness, machine cycles on all rejecting inputs, canonical wire parsing, or keygen/signing exponential moments for an executable candidate.

The actual whole security budget matters; no test requires each term to dominate its old baseline. Here a positive subset of the modeled certificate charge already exceeds the complete normalized budget, even after favorable cost simplifications. That is why this particular sufficient-certificate path is rejected.

## Next distinct question

A possible new experiment would replace the Cartesian product of two adjacent local word books with one five-field joint disclosure codebook, aiming to omit one 16-byte field while calculating multi-disclosure union coverage directly. It must begin with tiny brute-force q1/q2 checks and actual rank entropy, fields, verifier cost and adaptive coverage obligations.

This is only a proposed question. R57 already tested class-correlated pairs of the unchanged 47-word middle books and found no improvement. The proposed five-field non-product book must first be distinguished from that work and the private R49 detailed search before any implementation. The current offline workspace prevents reading the detailed R49 archive. No new search or security claim for this proposal has been made.
