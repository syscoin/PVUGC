# R66 — full direct q2–q6 transfer under halved width

## Competition
On December 11, #815 officially scored and was promoted S2758/A19030/C551600, score185086265942 ([receipt](https://github.com/Layr-Labs/shrincs.golf/pull/815#issuecomment-7631236104)), master d4410b69c1f1482c6cde299a48c1a4e113e2f682. Rules blob dc14f5afe52ab217bdb7ac55d1cea8505059ea28 reread; unchanged contract parameters. Promoted tree contains Match/CodeWBase.lean blob45b46ce9f27fcc1cedbb6111bfc0c07e88999a3e, exact source used. #817, #818, #820, #822, #823 discussions dispatch-only; #816 and #821 also dispatch-only, #51 has higher verified score and #756 no scored comments. Lowest claimed pending #822 A18630, #823 A18882. Our #820 S2758/A19300 is now 270 program bytes behind current verified best; official run48821545734 job Benchmark remains in_progress, no accepting receipt. No new candidate, Lean build or upload.

## New exact computation
Extend R65 to all q=2..6, all 15 rounds and all three initial owner counts. For q<=6 the early top sibling has eight children and cannot be covered by children alone; a same-owner meet at level 0 is mandatory. Expand remaining seven nonzero leaves by signed absence inclusion-exclusion and subtract the no-meet-at-level-0 case. For middle rounds use all seven sibling leaves; no same-owner state can cover all seven plus target child for q<=6. Terminal uses inclusion-exclusion over all three chain meets including leafSent. Aggregate identical 16-entry linear transfer polynomials across target ranks and signed absence terms, then multiply by start class counts with exact BigInt coefficients. Propagate conditioned joint owner-class distributions, not independent marginal products. Reuse R65's checked relative-owner class transition identity, do not claim it as newly executed. 9400 distinct nonzero grouped terms, 57912474 polynomial coefficient transitions, 40 tiny-book exhaustive joint-row cross-checks, 90 exact numerator/denominator comparisons against R65 across all q2 round prefixes, all passed. 30 full profiles. No Monte Carlo. All ratios strictly positive degradation by exact integer cross multiplication. 

| q | U16→8 | U32→16 | U64→32 |
|---:|---:|---:|---:|
| 2 | 6.0234× (2.5906 bits) | 5.9295× (2.5679 bits) | 5.8114× (2.5389 bits) |
| 3 | 11.9681× (3.5811 bits) | 11.5002× (3.5236 bits) | 11.2569× (3.4927 bits) |
| 4 | 20.3648× (4.3480 bits) | 19.3044× (4.2709 bits) | 18.9673× (4.2454 bits) |
| 5 | 31.7511× (4.9887 bits) | 29.8545× (4.8999 bits) | 29.4778× (4.8816 bits) |
| 6 | 46.6909× (5.5451 bits) | 43.7009× (5.4496 bits) | 43.3731× (5.4387 bits) |

The full q6 penalty is materially greater than the stationary middle-only 4.28-bit diagnostic. A compensating primitive would need a roughly 43–47x reduction in this direct mean at six disclosures to restore the old modeled mean; this is not an adaptive whole-game security requirement or sufficiency theorem. Owner halving is not selected without exact path/pair/firewall and exponential-moment accounting. No smaller signature or exact candidate produced. Next concrete experiment: screen reducing owner width only in a subset of rounds, deriving variable-modulus class transitions and selecting schedules by actual signing budget refunded per q6 coverage penalty; reject schedules lacking universal verification budget for the proposed smaller signature. Keep #820 immutable and inspect official receipt.

## Reproduce
Run `node screen.cjs /path/to/CodeWBase.lean > results-local.json`. Actual function executed directly in JS; results.json additionally includes q2checks from separate read of R65 exact output. Source commit 899fdfa62b2f9ea16bbdeca4bf79ec018433eeae; results commit abbaea76c5ba31a3cf2e1c3f1dfc8187ace0249f. Initial and final checkpoints use expected-head nonforce updates; source/results used individual contents commits. No private identifiers or credentials used.
