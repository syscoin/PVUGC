# R107 — non-target third-layer continuation and gap-two exception (unqualified)

## Live baseline and scope

Observed Dec 13 UTC master 4992f79965d3971acf50849d86e855a100b1c84d, read README/RULES with unchanged security/resource/admission terms. Verified/promoted #855 S2756/A21793/C551200 score184952050977, receipt https://github.com/Layr-Labs/shrincs.golf/pull/855#issuecomment-7668444342. Open #863 A20041, #859 A20045, #862 A21769, #860 A21785 dispatch-only; #51 worse verified, #756 no receipt, #25/26 nonentries. Our #820 remains verified not promoted S2758/A19300/C551600 score185086266212, gap134215235. No new signature/program improvement, no new upstream submission.

## Non-target inference v!=x: conditional uniform envelope

Fix the target and inferred child v distinct from x, r=2..10, all q<=14 disclosed paths drawn independently under the weighted path model. As in R104, condition on the current correction and next direct success, the set of k>=8 eligible paths and fixed initial data for noneligible paths. The full adjacent block requires all eight next digits (coupons) among the eligible paths. Since v!=x, eligible paths cannot supply any next-target mask, so conditioning on the first two predicates does not bias their coupon identities beyond requiring surjection. Their third owners form a consecutive block distinct from the target's third owner. At most one eligible coupon hits the third target group; at width512 none can hit it, since x and v differ by 1..7 and the modulus is64. Width368 has overlap in 1656 of 20608 geometry profiles (not a conditional probability). Exact enumeration confirms no eligible path reaches the exact target third owner. At most m=q-k other paths are available; upper-bound each by an own-mask draw (same fresh digit/word, monotonically adding owner and word bits). This relaxation is not the actual distribution. If one coupon hits, its multiplicity h conditional on all coupons is binom(k,h)*onto(k-h,7)/onto(k,8). Its third masks are leaf-only. In width368 conservatively always allow one such coupon. Compute joint OR success by subset zeta and superset Mobius as in R106, averaging over h; maximize over k, third target digit and all 47 words. m>=1 is required for the current predicate. 394240 geometry checks, 585984 spacing checks, 7756128 coefficient terms, 7896 monotonicity checks and 120 independent OR convolutions.

Conditional DIRECT third-success envelope:
q | width512 | width368
---|---:|---:
9 | .004411764706 | .021017156863
10 | .118705065359 | .133153384516
11 | .254418519861 | .279795414916
12 | .369428918622 | .400405530408
13 | .462337148426 | .495441020632
14 | .537765184564 | .570939453026

## q=14 modular gap-two exception

Condition further on all earlier coupon identities and path owner data through r+2 (NOT fresh third or fourth digits). This conditioning includes the local and second predicates. Pick one deterministic path representative for each of the eight coupons in the earlier full block at r+1. For a fixed later full group at r+3, at most two selected representatives have any possible third digit reaching that group (gap-two spacing), and at most one digit per path can hit it. Six remaining paths exist. If fewer than two representatives can hit, a later full group is impossible. Otherwise those two plus all six remaining paths must hit and all eight must supply distinct fourth digits. Thus conditional probability at most 8^-8 * 8!/8^8 per group. The third target has eight possible children; only those eight later groups can add a relevant inferred leaf under R102 one-hop closure. Union bound 8*8!/8^16 = 322560/281474976710656 = 1.145963324e-9. Verified actual uniform geometry G46/L46 (max2), G46/L64 cross-boundary (max2), G64/L64 (max1). Applies equally to v=x and v!=x; not terminal, q>=15 or adaptive choices. For q<=13 or width512 q14 the exception is impossible by spacing. This fixes the gap-two exception in the stated three-layer iid bound, not the entire adaptive proof.

## Combined sampled bound

Combine R104 exact two-layer masses per inferred v, R105 exact third-direct target term, R107 non-target envelope, and exceptional conditional charge times the total two-layer mass. Distinct earlier full blocks mutually exclusive, so no need to sum duplicate v events. 224 exact rational anchors comparing R104 target term with R105 local term, 192 positive matched profiles at r2/7. Three-layer true-coverage upper bound retains .1965155%–.6025067% of the two-layer mass, about166–509x smaller. Non-target contribution can account for up to43.786% of this combined upper bound, so it should not be dropped. These are fixed sampled target profiles (uniform conditional envelope for the non-target component, exact target component), not a bound over arbitrary complete target paths or an adaptive theorem. No unconditional local factors multiplied.

## Evidence and next step

Initial plan 531f5f110e71224fc74c60626f5d23a660386257, experiment 4bb29a7cac0ee53ecbc80667987d2f974cd300d1, combined checkpoint bb568af00ec772ffd8ee9fa0298dfceb91b27826. Both experiments retrieved from remote and reexecuted identically in V8. Reproduce: node nontarget.js; node combine.js (from run directory, previous sibling run JSON files retained). Standalone Node not used for computations; local PATH check found Node22.16.0, no lean/lake/yukon; historical workspace not mounted. No baseline executable reproduction, new images, Lean kernel build, axiom audit, source-policy or official checker run. Auth remains resolved through protected CI; no new auth attempt. No expensive compiler job. Nominal S2741 would be 15 bytes below verified leader but is not a proven candidate.

Next: incorporate three-layer conditional transfer into complete fixed-target path recurrence rather than multiplying independently averaged probabilities. Handle terminal r11+ successor and q>=15 recursive closure (not solved); rebuild adaptive SUF charge and verify 85-chain WOTS/carry resource feasibility. No qualification or upload without the required full gates.
