# Changed U8 topology: exact cost-envelope screen

Observed computation: 2026-12-11 15:13:43 UTC. The selected S2758/A19300 candidate is unchanged by this experiment.

## Result

Halving the few-time owners and changing the bottom match from three bits to two does reduce the actual construction and search costs. It does **not** close the combined gap for the unchanged-book control under the recomputed sufficient witnesses.

The previous exact six-load mean-floor calculation requires acceptance at most 0.7878288735231747927422107730115016810527 of the original. The new cost calculation requires at least 3459/3998 = 0.8651825912956478239119559779889944972486 on the existing integer acceptance grid. At that cost-feasible boundary, the same six-load floor is still 1.0981859390689082079975632193618275497253.

All 364 allocations of the required eleven verifier-compression cuts were evaluated with exact integer and rational arithmetic. Every one fails the recomputed moment certificate at the mean-floor acceptance ceiling and at K3458. At least one passes at K3459. The best allocation at the needed acceptance is V=[441,397,441,397]. Its moment upper bound is 69550.8272366344704681127628571433624136653435, above the allowed 65536.

This is a failure of these sufficient certificate witnesses, not an actual attack or an impossibility theorem. The mean floor bounds a contribution to the inherited certificate formula; it is not a proved adversary's winning probability. A tighter signing-cost argument or a genuinely changed owner/position topology could change the conclusion.

## What was recomputed

The original accepted public #809 sources are pinned by commit 54398711633e6cc4ed9c821c6c32f5474100f076 and fourteen exact source SHA256 values in public-inputs.json.

The implementation ports the integer CostEval recurrence, its fixed-point scales S=2^64 and W=2^32, exact pair-law rows, finite root witness, and affine/level moment recurrence. It preserves each upward/downward rounding operation. It reconstructs the actual accepted word counts, folds, carry factors, counter retry caps and counter moments before changing any parameter.

The unchanged book trees cost FS8=781054, FS16=807422, FS32=860158, FS64=868350 compressions. Replacing the old owner classes16/32/64 with8/16/32 saves26368/52736/8192 construction calls respectively. The middle and final constructions remain present; no uncharged deletion is assumed.

New bottom and intermediate search tables were generated for the two-bit tip and the shorter owner trees. Their hard search caps are41272/59416/66232, reducing the shared few-time hard cap from74680 to66232. At the original outer parameters, the new few-time search X bounds are7367/13261/14813 instead of13620/15111/16685. These are actual outputs of the numerical integer recurrence, not inherited guesses.

The conditional2744-byte wire format requires eleven fewer outer verifier compressions after the removed authentication node. Each of the364 nonnegative allocations of those cuts recomputes NX, NS, CT, CR, q and Sr, as well as the joint-root search X values for every affected tree. The best allocation has:

| Quantity | Exact value |
| --- | --- |
| V | 441,397,441,397 |
| CT | 48784,56181,48784,56181 |
| CR | 647241,908293,953829,1342694 |
| X, outer0/1/2, top, few-time8/16/32 | 33071,35924,30620,12478,7572,13517,15074 |
| Shared few-time hard cap | 66232 |
| Moment at original acceptance K3998 | 60710.4010654344483123 |
| Moment at K3150 | 69546.8850450021274559 |
| Moment at K3149 | 69562.0437905885814313 |
| Moment at K3458 | 65540.9672387549603743 |
| Moment at K3459 | 65529.8070272340688330 |

The ten relevant original finite cost tables pass the ported checker. The original root witness and X13620 reproduce exactly, as do the three original outer X values32834/35662/30476. All26 original moment inequalities hold, and the accepted moment65364.608650236987068212779919051705 is reproduced exactly. The new26 inequalities are checked for every profile.

The keygen tree and its matched-search inputs are unaffected by this particular owner change or V reallocation. Its retained cost count is382026+12511=394537, leaving726 of the395263 budget. This is a parameter/count comparison, not a new exact-image keygen proof.

## Execution and reproducibility

The complete deterministic computation actually ran in the functions V8 environment in 9.134 seconds while the local workspace was offline. RESULT.json contains the entire result, including all364 profiles, generated finite cells and joint-root witnesses. EXECUTION.json records the real environment and timing.

The pure computation was executed. The Node command-line wrapper was syntax-checked but was not executed locally during the outage. To repeat after saving the adjacent files:

```sh
node screen.cjs --inputs public-inputs.json --output fresh-replay.json
```

The wrapper verifies the input SHA256 and refuses to overwrite an existing receipt. Its optional timestamp/runtime fields will differ between executions; the mathematical result is deterministic.

PREPARATION-NOTES.json preserves an early rejected decimal-only parser attempt: the upstream pair-law table uses hexadecimal literals. The final parser takes complete literals and asserts all three exact table lengths41/61/91. No result from that rejected parser is used.

## Remaining obligations and next bounded experiment

No new Lean finite-table certificate, source image, all-message digest/encoding proof or complete security theorem was built for this2744-byte hypothesis. The new two-bit tip's previously computed scalar tail witness is still an arithmetic observation until genuinely checked and composed. Actual adaptive path, pair, firewall and all-disclosure bounds remain open. Source-policy and full proof gates for the selected VM2 candidate are separate.

Further work on this U8 family must change owner transitions jointly with position/load allocation. Repeating fixed-book weight tuning is not the next step. The immediate quantitative objective is to remove the remaining9.8186% mean-floor excess at the cost-feasible acceptance boundary, while preserving canonical all-message encoding and recomputing every affected resource bound. A mean-only improvement would remain an unqualified structural screen.
