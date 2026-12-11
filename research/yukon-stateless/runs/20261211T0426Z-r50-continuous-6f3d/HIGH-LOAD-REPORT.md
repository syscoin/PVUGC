# Dominant-load recurrence and an actual necessary bill obstruction

The earlier exact whole-bill analysis correctly reopened the two-field topology: its worse low-load tables alone did not violate the contract. The next experiment evaluates the loads that actually dominate the accepted certificate.

## Implemented recurrence and validation

`high_load.py` implements the published inclusion–exclusion generating law from `CodeWMeanThy.lean` (`trip`, `TA`, `Fp`, `ZZ`), using the actual owner quotient computed by backward transition refinement. In particular, the new depth-two round needs five classes; the old four-class law is not silently reused. All local polynomial coefficients are integers, including target-rank multiplicities, group sibling coverage, and the ownerless hit condition. The first whole-graph pass uses only nonnegative extended-precision arithmetic.

All24 combinations of old/new graph, initial owner count16/32/64 and load1–4 matched the previous independent exact enumeration fractions. The largest relative numerical difference was4.34e-19. The validation completed in10.282seconds. The numerical high-load batch then completed36 evaluations for loads15–20 in47.916seconds.

Under the unchanged accepted digest acceptance and position/load weights, the new graph's load15–20 direct-mean contribution is approximately2.0208667426 in units of2^-127. The corresponding published baseline tables contribute0.3322950400. Holding all other terms at their former values only as sensitivity analysis would give billA approximately2.74996. These numerical observations concern the selected best low-load topology: a two-field `(8,8)` sum8 round at the first middle position, all512 middle owners, and unchanged first-two/final-guard books.

## Exact downward rounding confirmation

`fixed_lower.py` evaluates the same finite recurrence with integer arithmetic after normalizing every state to denominator2^256. Every local transition coefficient is nonnegative, and its sum is at most1. Every rational average rounds down; the accumulated absolute error is at most`(14*(q+1)+2)/2^256`. The exact load1–4 enumerations lie within these brackets. This is a mathematical rounding argument for this finite recurrence, not a new Lean proof of the changed construction.

The bounded load15–18 run for initial owner count16 completed in12.605seconds. Its exact rational charge bounds yield:

| Load | Lower contribution, scaled by2^127 |
|---|---:|
|15|0.27790535850631271864|
|16|0.29640746421605095772|
|17|0.29105218317900177471|
|18|0.26457596104092733448|
|Total|**1.1299409669422927855482418758500656**|

The upper and lower values agree to the35 displayed significant digits. The complete exact fractions and quantization gap are preserved in`FIXED-DOMINANT.json` and`NECESSARY-BILL-FLOOR.json`.

This is now a comparison against an actual necessary condition of the inherited combined certificate, not against individual baseline tables. Write`m=acc*muLo`. For every positive`D`,

`c + (m-c+D)^2/(4D) - m = (D-(m-c))^2/(4D) >= 0`.

The pair, path, tail and remaining charges are nonnegative. Therefore the certificate's total is at least`m`. The four loads in this single position class already exceed1; merely retuning`c`, `D` or the hash-range floor cannot make this inherited formula fit while retaining the same digest/load measure. The exact rational check uses the published load majorants and all actual fixed-point lower fractions.

## Limits and next co-design

This result is **not** a lower bound on an adversary's actual success probability. The accepted Poisson/load majorants can themselves be loose. It excludes this direct-recurrence graph with those inherited load/digest weights from this certificate route. Different position probabilities, owner transitions, codebooks, digest acceptance, lifetime charging or a different security argument remain outside the obstruction. The known-but-unopened four-disclosure witness still requires changed firewall reasoning; it is not independently called a forgery.

All loads1–28 have now completed numerically for both graphs and all three initial owner classes:168 graph evaluations across the saved batches. The accepted graph's aggregate low-load mean is0.5758609705654593, close to its published upper0.5758609708529197. The two-field graph gives3.508893353957342. Holding every other former term fixed only for sensitivity analysis would give billA6.11356534; this is not a candidate bound.

A further11-start position-probability optimization per graph uses independent Poisson loads and the deliberately optimistic continuation`m_q=m_28` for allq>=29. For the new graph it improves the observed objective from3.51578630 to3.50050833, about0.435%. This is a numerical local optimization, not a global impossibility certificate or a verified adaptive load bound. The actual new digest mapping and resulting search/resource proofs remain open.

The exact fixed-point extension through loads19 and20 completes a six-load, owner-class16 floor1.5304496069335146298283370208024725. Under the **existing** completeness witness`2^26*(13/16)*acc>=340`, the minimum acceptance ratio is0.6747925552635453330 and the floor remains1.0327360009647549035. This is specific to that trial cap. A separate cycle-only calculation permits a larger trial cap if its other costs are held fixed, so this fuel comparison must not be generalized to every possible implementation. The root's separate fixed-cost moment envelope is also a sufficient proof route, not a security impossibility theorem.

The next bounded experiment jointly changes the two-field topology and the eleven remaining three-field codebooks under explicit build/verifier budgets, selecting by the actual load17 whole-graph recurrence. The original exact low-load negatives, arithmetic bill reproduction and all scope corrections remain preserved. No selected S2758/A19300 image or admitted source has changed, no Lean job was launched, and no complete security certificate or contest submission is claimed.
