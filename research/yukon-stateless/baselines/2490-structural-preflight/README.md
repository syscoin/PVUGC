# Structural preflight: a 2,490-byte layout and its rejection tests

**Do not submit this.** These are format and cost experiments for a new few-time signature construction. They are not a working cryptographic signature implementation, a certification, or a proof that no qualifying design can get under 2,500 bytes.

## What changed

Starting from [the open 2,762-byte Yukon design](https://github.com/Layr-Labs/shrincs.golf/tree/ff48d4aa0c615a2b764e5d5953c978b2abf8312e), keep its four outer layers and its 36 transmitted Merkle path values. Replace 46 few-time edge disclosures with 29. Retain a separate bottom guard. On the main asymmetric design, each pair has a chain on just one child. Following the other child lets the verifier spend the budget on the disclosed sibling's depth rather than always computing a full chain on the path child. Use one global fixed-work depth code instead of many local fixed sums. No signature lifetime or public-key size reduction is assumed.

At the primary modeled point, the new few-time owner-tree heights are 4,4,3,3,3,3,3,3,3. There are 29 binary decisions, of which exactly four take the guarded child, two classes of selected-or-sibling verification work, a 20-step guard budget and a 277-step total work constraint. Aside from changed few-time hash calls and encoding, reuse the shape of the old outer verifier. The short-envelope alternative with 28 disclosed edges packs to 2,474 bytes and was also screened, without a security pass.

| Quantity | Open reference | 2,490-byte asymmetric layout |
|---|---:|---:|
| Few-time edge values excluding separate bottom guard | 46 | 29 |
| Modeled fixed wire length | 2,762 B | 2,490 B |
| Universal verifier compressions in arithmetic model | 2,265 | 2,042 |
| Allowed verifier compressions at size | 2,265 | 2,042 |
| Worst-shaped few-time build plus top matched search, model | allocated 1,002,680 | 997,532 |

Lean checks the fixed size and the hash-count arithmetic. This does not prove any RISC-V cycle bound, the probability-of-failure requirement, signing or key-generation exponential moments, exact cryptographic encoding, or security. The latter must meet the [official contest game](https://github.com/Layr-Labs/shrincs.golf/blob/master/RULES.md), not merely a model target.

## Why the candidate was rejected

A global fixed sum gives an antichain for a **single earlier disclosure on one path**. Lean proves that elementary property. It does not prevent two earlier disclosures from providing complementary coordinates. The few-time design relies too heavily on variable disclosure depth and not enough on independent routes.

1. For the main asymmetric parameters, the fixed-route code has 45,700,035,312,058,085,334,989,955,750,251 depth words; there are 23,751 route masks. The exact disjoint-subset dominance count is already larger than a 2^-103 probability contribution in the fixed-target, ideal forward-disclosure model after the 64 top choices, two route matches and a 1/138,600 filter.
2. I screened **159,624** abstract profiles mixing one-sided, two-sided and unguarded edges under the same hash-count envelope. These are numeric screens, not optimized instantiations or tested programs. Even restoring all 29 route bits by making both sides guarded did not fix the problem.
3. For the balanced 29-route-bit point, 29 guarded depth coordinates of width seven and a 21-choice bottom guard have a fixed remaining-work sum of 97. The exact one-path two-disclosure count from the positive polynomial recurrence in joint.cpp was checked against brute force on six smaller cases. It gives about **2^-20.55** conditional coverage. After requiring two matching routes out of 64·2^29 and including the 1/138,600 filter, that single modeled contribution is still about **2^-107.63**. This calculation conditions on a shared bottom key and independent uniform depth words; it is not a claim about whole-game advantage or a complete adaptive reduction. It is enough reason not to advance this layout as a candidate.
4. Adding uniform independent route labels would divide this particular model contribution by the square of the number of labels. For the fully balanced point, nine additional bits still do not suffice for this one term; ten do. Lean checks the integer comparisons. This does not fix other coverage terms, make the new labels authentic at zero wire cost, or prove that ten is sufficient for a real scheme.

## Next design requirement

Find roughly ten extra bits of **independently authenticated route diversity** without adding ten independent sibling values. More unauthenticated route bits, more chain-depth positions, or an ordinary linear aggregation of siblings do not accomplish this. A two-disclosure-resistant topology is worth testing separately in the combinatorial model before building an encoder or signer. This is a concrete rejection gate for the next architecture, not an impossibility claim.

## Reproduce

```sh
lean Asym.lean  # checked with Lean 4.33.1
python3 screen.py
python3 hybrid.py
python3 certify.py
python3 tiny_check.py
c++ -O3 -std=c++20 joint.cpp -o joint && ./joint
```

Lean uses only its standard library. The joint counter requires a C++20 compiler with unsigned __int128; it uses fixed 256-bit arithmetic. No key, signature or network operation is implemented. The exact joint and subset counts supplied to Lean are numeric premises from the counters; Lean checks their arithmetic consequences, not the C++ or Python implementation.
