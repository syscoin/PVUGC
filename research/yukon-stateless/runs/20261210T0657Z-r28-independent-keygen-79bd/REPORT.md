# R28 — accepted #738 keygen implicit-zero stream

**Concrete six program-byte reduction, not Lean-qualified or officially verified.** Independent from the active R25 transfer and security compilation. Accepted #738 at 8ff2aff450a5394148651e617c124ec061a68ff8, promoted 1e5f5e8f3eac62d4918bf671e7ca9849e4ca808e: S2760/A23394/C552000, score185220488034 ([official receipt](https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885)). Open submissions #755/#756 claim A22982 and #749/#751 claim S2759; no better accepting comment in refreshed open set. The selected R25 A23418 is overtaken.

## Actual work

R28 uses the original 16-word keygen decoder and its exit, but changes five instruction words: subtract signed digits, continue on negative byte, add bias 29, right shift five, left shift eight. The original ANDI mask 15 is unchanged. A nonnegative final byte terminates a word; zero is now a valid zero-valued quotient terminal. Omit the final nine zero bytes from the embedded file; initial memory provides them. The 253-byte logical stream has 244 physical bytes, versus 250 originally. The data base remains 0xffff00 (length 241..256), all other code words and code addresses stay fixed. Full 768-byte table is restored, including the final eight zero words. No additional hash calls. This is our byte-only contribution atop jerryfane's accepted #738 and the inherited upstream keygen encoder and scheme; all source attribution and licenses remain intact.

The deterministic screen tested 5208 profiles (both signed accumulator polarities, right shifts 1..5, left shifts r..min(10,r+5), seven contiguous low-bit masks, biases 0..2^r-1). 1332 profiles encoded every word; 29 had physical length 241..249 and logical length <=256, and all 29 passed exact subset RV64 instruction replay. For each word, inverse construction uses bijective base-128 negative continuation digits and nonnegative terminal, chooses a shortest direct or quotient representation within the enumerated profile. This is not a global optimality claim; it does not enumerate all equal-length assignments or noncontiguous masks. The old decoder was independently replayed from exact code words and embedded bytes, 2005 steps, 250 loads, 96 stores. New: 2020 steps, 253 loads, 96 stores; full table, code endpoint 0x1044, stack and a5 0xfffd00, preserved registers, strict per-word continuation/exit, no unread-byte overwrite, all access >=0xfffd00. The unchanged keygen budget has 2100 startup term: 2020+6+50=2076 <=2100, pending actual caller proof. These are scoped machine-replay counts, not complete signer/security or official verification measurements.

| | #738 | R28 |
|---|---:|---:|
| S |2760|2760|
| keygen |4974|4968|
| sign |12400|12400|
| verify |6020|6020|
| A |23394|23388|
| score |185220488034|185220488028|

## Reproduce

From the run directory, use an upstream checkout containing the pinned accepted SHA:

```sh
git -C /path/to/shrincs.golf show 8ff2aff450a5394148651e617c124ec061a68ff8:submission/ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean > /tmp/R28-ImgKeygen.lean
node screen.mjs /tmp/R28-ImgKeygen.lean > /tmp/R28-decoder-screen.json
```

The exact script was executed in the connector JS runtime with the pinned source; Node CLI wrapper is provided for reproducibility, not separately executed in this environment. The proof-source overlay is under wip/; its ImgKeygen contains the exact tested code and physical data, KgDec adapts finite stream facts and sign/shift/branch proof statements, RodInit adds a finite initial-zero-tail lemma, and Solution/claim change A only. These are **unchecked Lean drafts**. Check the exact finite facts, generic symbolic ALU/branch proof, RodInit implicit-tail lemma, KeygenTop caller arithmetic, and complete Solution/five-export axiom audit. Do not upload until qualified. No source policy pass or whole program run claimed. The isolated shell has no Lean/Lake/Yukon, cannot access the other active workspace, and GitHub DNS is unavailable; no duplicate compiler launched. The active owner has fresh remote heartbeat and must retain build lock. 

Portability comparison (not tested beyond source identity): 
- #755: 6ec089b3aebd9aee73b252709df6d12b4571f1f4, keygen blob ffa138796ca885d672b9145ad4275777d6cbf5b9, identical to #738: false, keygen byte size 4910.
- #756: 981cb9ed0a5085ac8c0a5cf2a335c338e979a8b6, keygen blob 6e42233423735df2831d28833acce7b01abe13a7, identical to #738: false, keygen byte size 4922.
- #749: 943c543bac225a5e1a8f6c472a5406c487f87271, keygen blob 92bf021f1d89684d133c6b5eff1d430f85116199, identical to #738: false, keygen byte size 5176.
- #751: 75d1ad5f7c1189541c68a53e76bd88da4ad885ae, keygen blob 92bf021f1d89684d133c6b5eff1d430f85116199, identical to #738: false, keygen byte size 5176.

Next: transfer to accepted source only if still competitive, or combine with trace owner's independently checked decoder work. If pending lower S/A wins, recheck keygen table and code identity and retarget. Normal Yukon authentication remains absent; prior connected upstream write returned HTTP403. R28 is not a submission. No other repo or source changed.

## Portability follow-up (exact source read)

Pending #755 has identical 96 target words, the identical 250-byte data stream, and identical first 17 instructions to #738. Its overall keygen file differs because of other code changes. The R28 decoder patch is directly applicable at the image/constant level, pending full caller qualification. If #755 is accepted, the same six-byte saving would make A22976 (not qualified). #756 has identical words/data but a relocated entry; #749 and #751 have a changed 96-word table and relocated decoder, requiring fresh encoding and proof work. The #755 keygen proof file comparison is:
- KgDec.lean: identical (de65b5c146fb419c88f2e2d56ed3ffa5d6686561 / de65b5c146fb419c88f2e2d56ed3ffa5d6686561)
- RodInit.lean: identical (40e33942b6523d253cb3432c7cac0c9a3f80ee93 / 40e33942b6523d253cb3432c7cac0c9a3f80ee93)
- KeygenTop.lean: different (69fd6142ef9fccd369db8c45a96c1b84274d464b / 6ffdd534d0c63a71c1f9440a69682ec311a1941b)
This is source-identity evidence only, not a Lean run or proof of a new exact candidate. Do not divert the active build to another pending-source variant.
