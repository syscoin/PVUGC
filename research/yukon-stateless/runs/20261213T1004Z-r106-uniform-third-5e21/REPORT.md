# R106 — uniform third-layer conditional envelope (unqualified)

Live master 4992f79965d3971acf50849d86e855a100b1c84d. Read README and RULES, unchanged constants. All scored open entries checked: #51 much worse, #756 no receipt; #863 S2756/A20041, #859 A20045, #862 A21769, #860 A21785 have dispatch-only receipts; #25/26 nonentries. #855 is verified/promoted S2756/A21793/C551200 score184952050977, https://github.com/Layr-Labs/shrincs.golf/pull/855#issuecomment-7668444342. Our #820 remains verified but not promoted S2758/A19300/C551600 score185086266212 (delta +134215235), https://github.com/Layr-Labs/shrincs.golf/pull/820#issuecomment-7637952599. Nominal S2741 is 15 bytes below leader, not qualified.

## Conditional uniform proof (mathematical argument, not Lean)

Use R105's iid weighted path model and target-leaf correction v=x. Condition on the eligible path set, size k>=8, full coupon coverage at r+1, and initial owner/digit/word information for noneligible paths. The local correction depends only on those noneligible initial data, not eligible coupon identities (eligible paths are outside current group). For each eligible path the next digit is uniform, conditioned on all eight coupons being present. The target coupon multiplicity h has probability binom(k,h)*onto(k-h,7)/onto(k,8), h=1..k-7. Exactly these h paths have the exact third target owner, while other eligible paths cannot hit the third group. Each of the m=q-k noneligible paths has at most one of eight fresh second digits reaching the third group (J>=8), and cannot reach the exact third owner. Conditional on the fixed initial data, the third word/digit is fresh. Thus each such mask is stochastically dominated for increasing OR-success by an independent mixture of empty mask with probability 7/8 and uniform leaf-only mask with probability 1/8. Couple each actual hit to a hit under the dominating distribution, using the same fresh leaf. The local correction event does not depend on those fresh variables. This is a conditional argument, not a product of unconditional local ratios.

Refinement: because x is absent directly, word bit 2 can only come from a path with y=x xor 1, or from the sibling leaf (same required y). The third target path cannot meet that sibling path's third group when H=J in {46,64}: modulo J their child indices differ by +/-1, hence the group-residue difference is 8*(+/-1)+(z-x2), nonzero and of magnitude at most 15 < J. Select one such sibling path by its fixed initial data. Its third mask is always empty. Thus use m-1 mixture draws, not m. m>=1 is necessary since eligible paths supply no current mask.

Compute exact OR success by subset zeta and superset Mobius inversion, with own-mask mass 2040 and mixture mass 16320. Average over h using the onto weights; maximize over all 8 digits and 47 target words, and k for each q. Integer cross multiplication used for maxima and all comparisons. The uniform envelope for DIRECT third success is:

|q|basic|forced sibling|
|---:|---:|---:|
|9|0.005629595588|0.004411764706|
|10|0.018113252434|0.017840584150|
|11|0.033142585302|0.032658590985|
|12|0.048409661604|0.047722664059|
|13|0.063801106545|0.062919641618|
|14|0.079235303387|0.078167915303|

For r2..10, R104 spacing makes direct predicate exact in true closure for q<=13, and q14 at width512. For q14 at width368 and terminal r11 it is only direct success, NOT an upper bound on true-known success. This is a uniform local conditional bound over the stated iid path law, not a bound for arbitrary adaptive adversarial path choices or full path conditioning. It is weaker than sampled R105 maxima because it covers all words and digits.

## Reproduction and evidence

Two experiments each evaluated 376 profiles, 7,896 exact monotonicity checks, 16,086,784 coefficient terms and 120 independent actual-mask OR convolution comparisons. Forced-sibling variant additionally checked 141,376 word-mask combinations and 56,320 geometry tuples. R105 numerators/denominators cross-compared for 288 nonzero profiles (basic) and 192 nonterminal nonzero profiles (refined), all within envelope. Both scripts and JSON retrieved from remote and V8 replay identical (comparison count is a separate postprocessing field). Commands: node uniform-third.js; node forced-sibling.js. Actual execution V8, not standalone Node. No Lean/Lake/Yukon on PATH; previous workspace missing. No fresh baseline reproduction, candidate images, full Solution, source-policy or axiom audit, official verification, or upload. Initial plan c44ee5460b59ccec9bffa08af045c072712d5b60; experiment checkpoints 2fa465a7a3d8ed90bd51e9622ceea370c376a17f and 052f669038d80ff86be634827baa05c470c9fa75. No signature or program byte improvement claimed.

Next integrate the conditional envelope into full fixed-target transfer, not by multiplying unconditional probabilities. Compute v!=x, terminal and q14 modular exceptions and complete adaptive reduction; check WOTS/carry before a full executable implementation. Authentication is resolved via protected Actions workflow and no new request is needed. No unqualified candidate submitted.
