# Yukon SHRINCS Golf: 2,761-byte preflight

**Decision:** No demonstrated qualifying design below 2,500 or 2,800 bytes came out of this pass. The promoted benchmark is [2,802 bytes](https://github.com/Layr-Labs/shrincs.golf/pull/674); the independently proposed [2,762-byte PR](https://github.com/Layr-Labs/shrincs.golf/pull/698) was still open at the pinned review point. This packet is a **new 2,761-byte format and a search model**, not a working signature implementation, certification, or release proposal. Do not submit it as a candidate yet.

## Fixed comparison

The [Yukon rules](https://github.com/Layr-Labs/shrincs.golf/blob/master/RULES.md) require 16-byte public keys, deterministic signing and keygen, a classical ideal-oracle strong-unforgeability theorem up to 2^40 adaptive signing requests, and separate limits on exponential moments and universal machine execution. One oracle call costs one compression per 64-byte input block. The signing and keygen exponential-moment parameters are 3,744,996 and 395,263 respectively; using only the mean is a necessary screen, not a sufficient guarantee. No multi-user or quantum claim translates directly from this game. The source for the main structural work is PR #698 head [ff48d4a](https://github.com/Layr-Labs/shrincs.golf/tree/ff48d4aa0c615a2b764e5d5953c978b2abf8312e). In that tree, see Match/SkelParams.lean, Match/SkelCodec.lean, Match/SkelScheme.lean, Match/SkelSearch.lean and Match/Machine/IfaceSign.lean.

## Ten directions actually screened

| # | Direction | Result and reason |
|---|---|---|
| 1 | Exact integer packing and smaller remainder ranges | At 2,762 bytes, the mixed-radix tail has just **0.1065 bits** of space. Tightening five straightforward remainder bounds recovers only ~0.018 bits. |
| 2 | Decode base-140 fields four at a time | An independent quartet decoder matched the old decoder and canonical rejection; the planned shrinking-limb schedule uses **825 vs 2,296** wide-limb loop steps on the base-140 segment. It does not save a wire byte or hash call and is not measured RISC-V cycles. The idea is useful verifier headroom. |
| 3 | Re-optimize ring widths and unequal top-layer heights | The [published 2,497-byte ring](https://github.com/bramcohen/layered-ring-hash-signatures/tree/f879f214997e0a8a33397d1c5a510745e28b4f25/results) exceeded both signing and verification under this model. The 2,561-byte case was ~13.44M mean compressions including its outer tree. A mixed-width, shallow-root ring had a **2,997-byte** paper-model point (345,855 KeyGen, 1,846 verify compressions, sign log2 MGF ~15.989), but no qualifying public-key encoding, security theorem, or cycle certificate. |
| 4 | Add a guard to a ring cover proof | Rejected a shortcut: the shared bottom-key occupancy means marginal cover-failure probabilities cannot simply be multiplied. Independent AND adds the witness cost; OR does not improve the weaker proof on its own. No practical joint bound emerged. |
| 5 | Remove entire WOTS chain values | Computed fixed-sum code counts and screened fewer chains at comparable work. On the top layer, going from 22 to 21 chains while retaining the original raw code count at sum <=399 needs width **66** and **1,365 vs 924** chain compressions per leaf. On 416 top leaves that alone costs 567,840, beyond the whole KeyGen budget. Unequal digits with the same total width do not increase the raw fixed-sum count by spreading widths out: the pair-smoothing inequality is checked in Lean. |
| 6 | Fold WOTS endpoints into three rather than seven absorbing chains | The final leaf compression can go from two blocks to one (16-byte header, three 16-byte ends). Every ordinary endpoint pair must still be used by the union of suffix computations. Enumerating improved orderings yields **0.53915%** total middle/lower-code rejection vs **0.04098%** originally, including the maximum-start filter. This saves a verifier compression, not a signature field; it requires redoing the refusal and binding analysis. |
| 7 | Use CUTS-style ultra-small bottom signatures | [CUTS](https://opencryptology.org/2026/2455) is attractive for a two-use premise. A conservative collision-tail calculation that assigns all 3+ uses to failure needs 82 routing bits for 2^40 adaptive signings. A flat binary path alone then costs 1,312 bytes, putting 1,424+1,312 = **2,736 bytes** before new certification fields. This is not a lower bound against a better >2-use construction. |
| 8 | Shard the smaller q24 BGS design | Independently keyed, secret routing into 2^17 shards gives a tempting **2,228 + 272 = 2,500** arithmetic result. A flat authentication tree cannot initialize enough independent keys within KeyGen; deferring them reintroduces certificate costs and requires an adaptive multi-key proof. Separately, re-filtering [121,410 published q40 BGS-CC rows](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/main/docs/bgs_cc.md#the-search) against 486 favorable homogeneous WOTS+C outer shapes left **zero** <=2,500 even at the mean signing screen. This is scoped, not a general lower bound. |
| 9 | Remove the remaining transmitted counter entirely | At 19 match bits the format is 2,760 bytes, but offers far too few useful pairs. The 2,760-byte layout can afford at most three extra sibling bits, so it still needs at least 16 matched bits; even that needs about **202,147 entries per balanced list** just to match the existing 623,523 nominal trials. At 8 match bits this fits 2,761 bytes, but replacing cheap explicit-counter trials directly with the current pair engine blows through the padded hard-cycle budget under direct reuse. |
| 10 | Keep a short counter and amortize expensive pair selection | **Preferred 2,761-byte branch.** Select an authenticated FTS top pair with 17 equal bits, then try up to 512 counters for that pair. Use the one-block fold only at hypertree layer zero, so the modeled universal verifier hash ceiling falls to **2,264**, the limit at this size. A grid scan found 65 rows passing the explicitly optimistic cycle and idealized no-hit model. |

An additional small idea worth noting: joint enumeration of two BGS middle rounds can preserve code count at one less digit-sum unit (3,948 candidates across the (8,9) and (9,8) splits vs 2,209 prior pairs). It still needs a new joint disclosure table and provides no big wire cut on its own.

## Leading model: counter bundles

The old counter consumes log2(623,523) ≈ 19.250 bits. Instead, encode nine counter bits and two new sibling bits: ~8.250 bits saved. The modeled pair cap does not come from modifying the public root or reducing the prescribed signing-query bound. It comes from keeping each selected top pair for up to 512 cheap counter tests before paying to select another pair. The verifier receives one pair via the existing reconstructed path and checks the one selected counter; it does not repeat the search.

- Example screen point: list cap **12,960** per side, match width **17**, counter radix **512**, total judge cap **627,150**, roughly **1,225** pair bundles at cap. The simple search-cost model has **8,347,224** cycles left out of 2^36; that is only **0.012%**. The result assumes the baseline 62 own cycles per counter trial, an allowance of 140 per enumerated pair, and an allowance of 130+206 per additional list entry. Those allowances have **not** been proven for the new machine code.
- The no-hit number for the screen uses a **Poisson approximation** for the count of matching pairs among two full independent lists, with independent fresh judge responses. It is not a bound on actual pair availability, the exponentially weighted signing tail, the effect of refusal on selection, or the security of the new search.
- In Lean: exact packed size, verifier compression arithmetic, padded-cycle sum given those allowances, the ratio for the illustrative refusal tail conditional on enumerated code counts, and a general pair-smoothing inequality. The script tests round trips for abstract format fields, not the cryptographic codec, candidate signer or verifier.

**Required next before making a submission:** implement a bounded pair-bundle search and verify its actual RISC-V cycles on every path; lift the search completeness, refusal and signing-moment bounds to the actual matched-tree process; update binding and real-vs-ideal strong unforgeability for the joint pair/counter transcript; verify the full entry in the official Lean checker. A positive residual in the planning equation is not a cycle proof.

Reaching exactly 2,500 from 2,762 still takes **262 wire bytes** and **215** universal verifier compressions. Strictly below 2,500 needs another byte and compression. That's roughly 17 16-byte values of wire budget. I'd pursue a new few-time/outer-tree composition for that goal rather than spend weeks on bit packing. For custody, keep the proven fast path and stateless recovery policy separate from this contest work.

## Reproduce the local preflight

With Lean 4.33.1 and Python 3:
```
lean Envelope.lean
python3 codec_preflight.py
python3 screen.py
python3 bundled_screen.py
```
The included text files are the runs from this preflight. The integer codec is a reference layout for abstract fields only; it is **not** a compatible implementation of PR #698's actual wire parser.
