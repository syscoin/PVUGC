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
4094 profiles, 18434 digit-bridge profiles, 567 exhaustive raw-transition comparisons. All counts are exact safe integers; final extrema comparisons use BigInt cross multiplication. Initial published version used floating-point cross multiplication, which could round on large denominators; corrected version changes 0 numerical extrema values. Original preserved in preceding commit. No claim of exact reset: with zero free early digits max endpoint likelihood 23, so an unconditioned mixing coefficient cannot be blindly used after fixing a route. Four unrestricted early digits suffice for relative endpoint density <=1.021973 vs uniform-start and <=1.045978 between arbitrary start priors (rounding see table), while fixing a digit after both endpoints can inflate its probability by ~1.195403; six give <=1.000390 and ~1.003424 respectively. These bounds are local and include all fixed-value choices by translation.

## Next step
Use digit-bridge bounds only where the inherited proof actually conditions on cylinder events; for coverage-conditioned histories replace each cylinder by its local weighted mask and calculate a joint transfer, not a product of marginal ratios. Need identify whether at least four free early digits remain in relevant source events; otherwise exact weighted kernel necessary. Preserve R95's conditional moment and R98's source-term pass. No actual changed wire size, images, Lean certificate or official upload. Full adaptive SUF, completeness, WOTS carry, actual resources unresolved. No expensive CI launched or secret accessed.

## Mapping to the actual proof and readback
At promoted source 4d7204e642e52ab207ec1601e44939835233e217, inspected S2795/FireF4.lean (blob 6bd185720aeaeb297f6951632d9f31fd8a8f7636), FireR0.lean (cdecde75c865d06ff2e5b38f8abdaee602f0bd9f), FireR1.lean (380fd52a671fb88d13e421d112eaa883962c78b9), FireR1s.lean (8f22925d768ecaa6a859ec459df6265a9f6bb22c) and FireSt.lean (76959d710fd115d7542ebbfab56d874cca262660). FireF4.owners_le uses read_off and an XOR injection; its unconditioned iid disjoint-slot bound can instead be derived by union over injective assignments and individual owner probabilities as R98 proposed. FireR0.kpT and FireR1.kpA/kpI require exact preservation of later owners AND leaves; FireSt.Cv.keep uses preservation of opened and recursively known owners. The new approximate mixing lemma cannot substitute for these deterministic transformations. Also FireSt.Zt assumes target owner/leaf all zero; no target normalization justified for modulus368. PathMid.MOK relies on LawOK for fixed middle tables; not transported. This identifies the proof-level next gap: direct weighted counting of Cv events for arbitrary fixed targets, including recursive known owners, rather than a weakened deterministic Kp. Exact cylinder results are only a building block. R101 scripts/results read back from 00490ea4726d74aa6d06551fc3e7db089c1c5ede and reexecuted identically. Node present locally, standalone replay not performed; lean/lake/yukon not on PATH and historical workspace absent. No whole certificate or candidate qualification. All ref updates non-forced with expected head.
