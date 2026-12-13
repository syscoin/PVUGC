# R101 — exact endpoint-conditioned digit bridge, homogeneous modulo geometry

Read live branch, R95/R98/R100, RUNBOOK, STATUS, checkpoint, live README and RULES. #850 remains promoted S2756/A40912/C551200, official score184952070096 (https://github.com/Layr-Labs/shrincs.golf/pull/850#issuecomment-7663908346). All open solver entries returned by the REST listing (858,857,856,855,853,756,51) inspected for actual receipts. #855 S2756/A21793 is lowest pending; 51 is worse verified, 756 no receipt. #820 verified not promoted; no qualifying new submission.

## Exact local bridge
For the homogeneous middle width W=368=16*23, radix8, after t>=2 steps the endpoint is 8^t o + sum_i 8^i d_i mod368. The last two octal digits fix the low4 endpoint bits (last digit and penultimate parity); early digits contribute only to the quotient mod23. For any fixed subset of individual digit values, all fixed contributions are additive translations. Conditional on the endpoint's low4 bits, each free early digit contributes an independent eight-point progression mod23, and a free penultimate digit contributes a four-point progression. The uniform starting owner reference gives uniform quotient mod23 since gcd(8^t,368)=16 and each residue has sixteen preimages. Thus for fixed starting owner the pointwise likelihood relative to the reference is 23*v[y]/sum(v). For an arbitrary prior on starting owners, the law is a mixture of translations, hence is bounded by the same extrema (provided future free digits are independent of the prior). Comparing two arbitrary such priors gives upper/lower, when lower positive. With start and endpoint fixed, the conditional probability of early digit j=d relative to 1/8 is 8*v_without_j[y-8^j*d]/v[y]. For arbitrary priors this conditional probability is a mixture with posterior weights, so the same min/max apply. This remains true for any observed fixed digit values, NOT for general path-coverage conditioning which correlates remaining digits.

Exact table (all masks over at most ten early digits, t=2..12, penultimate free/fixed):
```json
[
  {
    "k": 0,
    "upper": 23,
    "lower": 0,
    "arbitraryStartRatio": null,
    "bridgeUpper": 0,
    "bridgeLower": 1,
    "bridgeRelativeArbitrary": 0
  },
  {
    "k": 1,
    "upper": 2.875,
    "lower": 0,
    "arbitraryStartRatio": null,
    "bridgeUpper": 8,
    "bridgeLower": 0,
    "bridgeRelativeArbitrary": null
  },
  {
    "k": 2,
    "upper": 1.4375,
    "lower": 0,
    "arbitraryStartRatio": null,
    "bridgeUpper": 8,
    "bridgeLower": 0,
    "bridgeRelativeArbitrary": null
  },
  {
    "k": 3,
    "upper": 1.16796875,
    "lower": 0.853515625,
    "arbitraryStartRatio": 1.368421052631579,
    "bridgeUpper": 1.6842105263157894,
    "bridgeLower": 0,
    "bridgeRelativeArbitrary": null
  },
  {
    "k": 4,
    "upper": 1.02197265625,
    "lower": 0.97705078125,
    "arbitraryStartRatio": 1.0459770114942528,
    "bridgeUpper": 1.1954022988505748,
    "bridgeLower": 0.8351648351648352,
    "bridgeRelativeArbitrary": 1.4313369630973987
  },
  {
    "k": 5,
    "upper": 1.003021240234375,
    "lower": 0.9967041015625,
    "arbitraryStartRatio": 1.0063380281690142,
    "bridgeUpper": 1.0253521126760563,
    "bridgeLower": 0.9741077676696991,
    "bridgeRelativeArbitrary": 1.0526064432572446
  },
  {
    "k": 6,
    "upper": 1.0003890991210938,
    "lower": 0.9995994567871094,
    "arbitraryStartRatio": 1.0007899587465987,
    "bridgeUpper": 1.0034231545685948,
    "bridgeLower": 0.9964038242259451,
    "bridgeRelativeArbitrary": 1.0070446641933581
  },
  {
    "k": 7,
    "upper": 1.0000381469726562,
    "lower": 0.9999613761901855,
    "arbitraryStartRatio": 1.0000767737477654,
    "bridgeUpper": 1.0004277394518355,
    "bridgeLower": 0.9995613265485173,
    "bridgeRelativeArbitrary": 1.0008667931424577
  },
  {
    "k": 8,
    "upper": 1.0000025033950806,
    "lower": 0.9999983906745911,
    "arbitraryStartRatio": 1.0000041127271082,
    "bridgeUpper": 1.000039756362046,
    "bridgeLower": 0.9999588728980624,
    "bridgeRelativeArbitrary": 1.0000808867906228
  },
  {
    "k": 9,
    "upper": 1.000000275671482,
    "lower": 0.9999999329447746,
    "arbitraryStartRatio": 1.0000003427267306,
    "bridgeUpper": 1.0000025704504782,
    "bridgeLower": 0.9999981150036286,
    "bridgeRelativeArbitrary": 1.0000044554552483
  },
  {
    "k": 10,
    "upper": 1.0000000186264515,
    "lower": 0.9999999972060323,
    "arbitraryStartRatio": 1.0000000214204192,
    "bridgeUpper": 1.0000002784654507,
    "bridgeLower": 0.9999999143183247,
    "bridgeRelativeArbitrary": 1.0000003641471573
  }
]
```
4094 profiles, 18434 digit-bridge profiles, 567 exhaustive raw-transition comparisons. All counts are exact safe integers; final extrema comparisons use BigInt cross multiplication. Initial published version used floating-point cross multiplication, which could round on large denominators; corrected version changes 0 numerical extrema values. Original preserved in preceding commit. No claim of exact reset: with zero free early digits max endpoint likelihood 23, so an unconditioned mixing coefficient cannot be blindly used after fixing a route. Four unrestricted early digits suffice for relative endpoint density <=1.021973 vs uniform-start and <=1.045974 between arbitrary start priors (rounding see table), while fixing a digit after both endpoints can inflate its probability by ~1.195403; six give <=1.000390 and ~1.003424 respectively. These bounds are local and include all fixed-value choices by translation.

## Next step
Use digit-bridge bounds only where the inherited proof actually conditions on cylinder events; for coverage-conditioned histories replace each cylinder by its local weighted mask and calculate a joint transfer, not a product of marginal ratios. Need identify whether at least four free early digits remain in relevant source events; otherwise exact weighted kernel necessary. Preserve R95's conditional moment and R98's source-term pass. No actual changed wire size, images, Lean certificate or official upload. Full adaptive SUF, completeness, WOTS carry, actual resources unresolved. No expensive CI launched or secret accessed.
