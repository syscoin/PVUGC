# Joint five-field books and a universal two-cover-free bound

## Admission result

Two distinct questions were completed before changing any candidate:

1. A new five-coordinate fixed-sum book across two rounds reproduces the old complementary-disclosure failure. Its q2/q3/q4 conditional coverage is worse than the two existing weighted books. An explicit same-route pair covers a fresh target in a port of the full opened/known/covered definitions.
2. Requiring a universally two-cover-free book avoids that mechanism but limits its cardinality. Under the unchanged two-round construction allowance, an elementary projection bound permits at most **239 distinct words**, versus the old **47² = 2209** pairs. Keeping 2209 words would require at least **658 modeled construction compressions per owner**, versus220, or at least224256 additional calls across512 owners.

These are scoped admission results. Universal two-cover-freeness is stronger than the contest's probabilistic full-game requirement. The658-versus220 comparison fixes the two-round resource allowance; it does not rule out co-design that funds a more expensive block by reducing owners or other structure. That whole-budget funding question remains open.

## Regression first: fixed sum does not stop complementary disclosures

The old2490 balanced reference has29 cap6 coordinates, one cap20 guard and fixed sum97. This screen reproduces the six exact tiny q2 cases from its preserved tiny_check.py: covered ordered triples1,17,252,1240,11253,219516. It also constructs a valid length30 target with ten4s, nineteen3s and a zero guard. Incrementing its first coordinate and decrementing its second gives one disclosure; reversing the exchange gives a second. Each has sum97. Neither covers the target alone, but their coordinatewise maximum does.

The new joint book consists of all3156 words with caps[8,8,6,8,8] and sum18. It changes the local disclosure book, unlike R57's class correlations between unchanged47-word books. Yet it has the same concrete mechanism:

- Target:[0,0,3,7,8].
- First disclosure:[0,0,4,6,8].
- Second disclosure:[0,0,2,8,8].

All three are permitted words of sum18. The target is dominated coordinatewise by the maximum of the two disclosures; neither disclosure dominates it alone.

The convention here follows CodeWBase.meets: at the same leaf, target digit t is supplied when t<=disclosed digit. Thus an uncovered target needs a coordinate greater than both disclosures. Reversing each finite chain produces the equivalent less-than-both formulation.

## The actual graph predicate, not only a vector test

The five coordinates were split into a three-field round and a two-field round in an otherwise unchanged fifteen-round model. All three choices use owner0 and leaf0 at every round; all other words are supported old words.

The executable semantic port implements opened, recursively known owners, coveredAt, coveredLast, covered and coveredD from the pinned CodeWBase.lean. The complementary pair satisfies both direct and true coverage. Either disclosure alone satisfies neither. Known owners equal opened owners in this witness, so the failure does not depend on an optimistic omission of the closure operation. This is a finite semantic check, not a Lean theorem or a quantified cryptographic attack.

## Exact conditional multi-disclosure comparison

The old two-round reference uses the actual47-word multiplicities, each summing to255. The new book is uniform on3156 words. Counts use target-weighted inclusion-exclusion over coordinate subsets and integer powers. The six tiny q2 cases are independently checked by direct triple enumeration.

| Disclosures q | Old two-book conditional coverage | New joint-book conditional coverage | New / old | Ratio for the equal-route contribution after losing one route bit |
|---|---:|---:|---:|---:|
|1|0.0004924611109|0.0003168567807|0.6434148275|1.2868296550|
|2|0.0563328366|0.0862001560|1.5301937783|6.1207751131|
|3|0.1719839938|0.2341500673|1.3614642977|10.8917143815|
|4|0.2905968680|0.3666631405|1.2617587486|20.1881399773|

The last column assumes all q disclosures must match a fixed independently uniform route, so one removed route bit multiplies that particular event by2^q. It is one conditional contribution, not the total adaptive security advantage. Neither q1 entropy gains nor word counts establish security.

The model's paired construction cost falls from220 to164 calls per owner for this chosen book, but that alone does not repair the disclosure mechanism or establish signing moments. No weight-tuning continuation of this failed fixed-sum premise is selected.

## Universal two-cover-free words: a simple cardinality proof

Let C be any finite family of five-coordinate words. Suppose no target t in C is coordinatewise dominated by the maximum of two other words. Repeating the same other word is allowed; this includes the single-disclosure antichain condition.

Partition the coordinates into I of size3 and J of size2. For any target t, either:

- no other word dominates its I projection, or
- no other word dominates its J projection.

Otherwise choose one word dominating I and one dominating J; together they cover t, contradicting the property.

Place words with the first property in A and the rest in B. The I projections of A form an antichain: if one dominated another it would contradict that other's defining property. The J projections of B also form an antichain. Equal projections are likewise impossible.

Deleting any one coordinate from an antichain in a product of chains is injective. If two remaining projections were equal, their deleted coordinates would be comparable, making the original words comparable. Consequently an antichain of three capped coordinates has size at most the product of the two smallest chain cardinalities, while a two-coordinate antichain has size at most the smaller cardinality.

Writing w3 and w2 for those bounds gives:

`|C| <= w3(c0,c1,c2) + w2(c3,c4).`

This proof requires no fixed sum, uniformity, multiplicities or special codebook ordering. It applies to any universal two-cover-free family in those chains, including a family obtained from suitable permutations.

For caps[8,8,6,8,8], it gives9*7+9=72. Exhaustive enumeration of69888 tiny finite families independently checks the projection classification and cardinality inequality:256 families on[1,1,1],4096 on[2,1,1], and65536 on[1,1,1,1]. This is not a formal Lean check of the general proof.

## Exact budget screen

The pinned accepted construction definition is:

`tr9(c,n) = sum_j c[j]*2^(j+1) + 2*n - 2.`

The old two depth3 rounds cost2*110=220 per owner. A depth3 plus depth2 block has20 fixed calls and weighted caps:

`2*c0 + 4*c1 + 8*c2 + 2*c3 + 4*c4 <= 200.`

The screen enumerates23426 admissible first-three cap triples. For each residual budget B, the largest possible two-chain width is floor(B/6)+1, attained in this relaxed width calculation by equal caps. The maximum sum of projection bounds is239, attained as an upper bound at caps[16,16,13] and[0,0]. No existence of a239-word universal family is inferred.

A monotone boundary search shows that weighted cap budget637 still allows at most2201 words by this bound, while638 permits an upper bound2215. Therefore2209 words necessarily need at least638+20=658 construction calls per owner. A corresponding code at that boundary has not been constructed. Any true maximum could be lower, and any actual minimum cost could be higher.

At239 words, even ideal uniform weighting has collision probability at least1/239. This is8.4963062579 times the old two-book conditional q1 collision probability; including one lost independent route bit gives16.9926125158. Full-game security might trade this term against reduced higher-disclosure contributions, so this is a cost/entropy tradeoff, not an automatic contest rejection.

## Actual execution and remaining scope

The full portable compute core actually ran in cloud V8 in8.074seconds, reproducing the previously completed stages and all assertions. The Node command-line wrapper was syntax checked, but was not run under Node while the local workspace was offline.

```sh
node screen.cjs --inputs public-inputs.json --output replay-new.json
```

The wrapper pins its input hash and requires a fresh output path. Exact rational numerators, graph choices, tiny families and budget endpoints are stored in RESULT.json and the auxiliary stage outputs.

There is no new executable, complete256-bit digest map, canonical encoding, all-message completeness proof, keygen/signing exponential-moment certificate, adaptive mean/path/pair/firewall bound or Lean scheme certificate. The selected R50 images remain unchanged. Next, a bounded funding screen may ask whether actual owner/top-tree cost reductions can pay for a longer cover-free block and whether high-load q15–20 coverage still fits;658-versus220 alone does not answer it.
