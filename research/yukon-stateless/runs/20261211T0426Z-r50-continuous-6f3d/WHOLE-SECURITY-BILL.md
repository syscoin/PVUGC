# Whole-security arithmetic: accepted bill reproduced, structural screen reopened

The exact accepted `NumSec` arithmetic was reproduced with Python `Fraction` values, including its ceiling operations and the current fractional path tables. This is an independent arithmetic reproduction of published tables; it is not a new Lean certificate. The selected S2758/A19300 executable and its qualification work are unchanged.

The two accepted final bounds, in units of the contract's `Q / 2^127`, are:

| Quantity | Reproduced value |
|---|---:|
| bill A | 0.99998498378711089110046876901389298 |
| bill B | 0.99982223801463821224989285115844946 |
| Remaining capacity under 1, bill A | 0.000015016212889108899531230986107020787 |
| Published arithmetic witness ceiling | 0.99999 |

The witness ceiling is an existing proof choice. The actual admission condition is the complete contract bound, not termwise domination of the accepted construction and not an invented requirement to preserve every existing witness constant.

## Where the accepted bill is spent

These are the components before the small final multiplicative/additive corrections. They are all scaled by `2^127`.

| Component | Value |
|---|---:|
| Hash-site floor `c` | 0.94814814814814837019275307317945623 |
| Quadratic shift and pair contribution | 0.021189794595810854491783611444619701 |
| Path contribution | 0.027615417162020283811544197124409908 |
| Mean contribution from loads 29 and above | 0.0027044247480016054235268755750439731 |
| Reserved firewall allowance | 0.0001 |
| Half-known-root term | 0.000064155361050661737468674980240401182 |
| Second moment and extra terms in regime A | 0.00016274574339748035136384650947757744 |

Loads 1 through 28 enter a nonlinear expression through the accumulated mean and its shift; their tabulated means are not separate additive bill terms. Loads 15 through 20 dominate that accumulated mean. In particular, load 17 contributes approximately 0.0616074 after digest acceptance and scaling, whereas loads 1 and 2 contribute only about `3.77e-12` and `9.83e-9`.

The program also independently checks the original firewall allowance, cross bound, strong and weak second-moment bounds, nonnegative shift, and both final bill inequalities. All passed. Exact fractions, every per-load contribution, and SHA-256 hashes of the nine source files are in `BASELINE-BILL.json`.

## Correction to the earlier structural stopping rationale

The new two-field round's approximately +3.324-bit load-1 mean and +2.927-bit load-2 mean are worse than the accepted baseline. That comparison alone does **not** show failure of the full security bound. Likewise, an explicit four-disclosure known-but-unopened owner witness invalidates an inherited structural shortcut but is not by itself a whole-game break: its probability and the relevant firewall/load charges must be evaluated.

Replacing only the already computed load-1 through load-4 means for the best two-field topology, while deliberately holding every uncomputed term at its old value, increases bill A by approximately `0.00000165596250744` to `0.99998663974961833039`. This incomplete sensitivity calculation remains below 1. It is neither a candidate upper bound nor a candidate lower bound, because loads 5 and above, path, pair, firewall, second moments, and associated witness conditions still require new calculations.

The research lane is therefore reopened for the actual complete bill. The earlier exact baseline-domination negatives and the explicit disclosure witness remain valid within their stated scopes. They must not be described as a security impossibility result.

## Next executable work and remaining construction obligations

The next step is to adapt the published mean recurrence to the depth-two round and evaluate loads 15–20 first, followed by all loads 1–28 and the certified tail ranges. Any promising full mean must then be combined with new path, pair, firewall, second-moment, and load bounds for the actual owner transitions. The existing first-two and final-guard codebooks remain pinned during this experiment.

The conditional signature objective is 2742 bytes. A complete 256-bit digest mapping, all-message completeness, stateless adaptive reuse, canonical strong unforgeability, signing and keygen exponential tails, and universal executable verifier costs remain open. No candidate proof, official submission, or accepted result is claimed by this arithmetic analysis.

Reproduce the recorded arithmetic with `python3 baseline_bill.py` from this directory in the recovered workspace. The script reads the exact source paths listed in its header and records their hashes. Its measured run took about 0.16 seconds; this is diagnostic runtime, not contest execution cost.

## Independent replay and durable reproduction

The parent independently replayed v1 at13:18:30UTC, with identical arithmetic and all assertions passing. Its actual receipt is `ROOT-REPLAY-BILL.json`, SHA256 `4a5e7c8d96c1dfb075e9ffc3e9a982d68dc715ea8bb5c29845a85f1bb1a52216`. Version2 accepts `--output` and refuses to overwrite an existing receipt. Its complete arithmetic output matches the parent replay, apart from time fields. Set `YUKON_BILL_SOURCE` to the `submission/ShrincsGolfCandidate` directory of public source54398711633e6cc4ed9c821c6c32f5474100f076, then run `python3 baseline_bill.py --output fresh-replay.json`; the9 exact source hashes must match the recorded list. The small exact two-field means input is included. No private VM implementation is needed.
