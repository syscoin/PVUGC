# R67 — selective owner widths: exact direct coverage and construction ledger

## Competition, December 11
Current promoted claim S2758/A19030/C551600, score185086265942, #815 [verified receipt](https://github.com/Layr-Labs/shrincs.golf/pull/815#issuecomment-7631236104) names contract 9b239789fd90ddce6308da8ccabe72149211d764. This corrects the historical contract reference in the initial plan. Live RULES.md reconfirmed all supplied budgets, lifetime, security, source policy, and universal verification bounds. #817/#818/#820/#821/#822/#823 dispatch-only; #51 has a higher verified score, #756 unscored. Lowest pending claimed #822 A18630; #823 A18882. Existing #820 A19300 is 270 bytes behind, official run48821545734 Benchmark in progress; no acceptance. No duplicate upload or proof job.

## Computation
For the hypothetical child map (owner * radix + leaf) mod W[r+1], W[r] ∈ {256,512}, classify relative differences by divisibility thresholds W[r], W[r+1]/radix[r], W[r+2]/(radix[r]*radix[r+1]). The last two are group and low classes. The next class depends on relative leaf xor and the future width W[r+3]; multiplication by the radix absorbs modular wrap for these powers of two. Enumerated 3,932,160 concrete relative transitions for all 16 four-width windows at representative early/middle round types. Reuse the reviewed R66 grouped inclusion-exclusion kernel; its low-modulus argument is now the width three rounds ahead. For q<=6 a same-owner disclosure is still necessary (otherwise the sibling set plus target child cannot all be covered). Exact backward dynamic programming, 3,490,325 row coefficient transitions, 4,096 suffixes; all 16,384 schedules of widths for rounds1..14, six initial populations (16/32/64 and halves), 98,304 q2 profiles; exact minimum per refund, 107 Pareto rows. Evaluate 63 distinct selected schedules (q2 Pareto masks, one-round perturbations, anchors), 1,890 q2..6 profiles. All 30 exact numerator/denominator anchors agree with R66. Source blob45b46ce9f27fcc1cedbb6111bfc0c07e88999a3e. No random samples. q2 Pareto comparisons use integers; reported log ratios and thresholds are display diagnostics. This is the direct coverage model, not full adaptive security; q6 is not exhaustive over all schedules.

For unchanged initial U=16/32/64, construction ledger FS=U-2+255U+190 n1+110 sum(n2..n13)+154 n14, with n[r+1]=min(W[r+1],n[r]*radix[r]). Minimum refund and worst penalty across all three initial U:
| Halved rounds | Refund compressions | q2 penalty bits | q6 penalty bits |
|---|---:|---:|---:|
|14|39424|0.04674|0.27437|
|12–14|95744|0.15273|0.79544|
|11–14|123904|0.21032|1.05705|
|9–14|180224|0.33151|1.58130|
|8–14|208384|0.39519|1.84373|
|4–14|321024|0.69387|2.90669|
|2–14|377344|0.88066|3.45879|

**Positive budget lead:** mask15360 (rounds11–14) refunds123904 construction compressions with initial U unchanged; the earlier necessary extra cost of a two-round 658-call block at width256 was112128. Arithmetic residual11776, but actual block construction is not proved attainable; search/moment laws and changed path/pair/firewall costs remain unproved. Direct q6 coverage penalty ~2.081x, materially less than full halving's 43–47x. No wire savings from retaining U alone. The inherited five-coordinate universal two-cover-free construction would need at least128 chain calls instead of 68 total for the two old rounds. Nominal S2742 permits2249 vs2262 current verification compressions; at least 73 other calls must be removed with no initial-owner hash refund. Therefore do not implement/qualify this model before finding a cheaper verifier primitive. No security or signing moment certificate, native image, Lean run, or new upload. The next concrete screen is a different disclosure primitive with at least 73 calls of compensating cuts or a less restrictive, correctly charged multi-disclosure proof; then recalculate exact resource and whole-game bills.

## Reproduction
`node screen.cjs /path/to/CodeWBase.lean > results-local.json`; the exact JS function actually executed in V8; Node wrapper provided but not executed. Compare anchors to R66 results.json. summary.json and seven numbered result chunks hold exact numerators and diagnostics. Initial plan commit34f5391c219fdc3c883b0cb5ba6453a52a126e60, evidence commita6c36d3b255c9107336897132703b6171cf676e5, expected-head nonforce updates. No secret, private identifier, or checker change.
