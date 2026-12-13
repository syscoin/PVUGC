# Bounded-use stateless signatures: 32, 64 and 256 exposures

Date: 2026-12-09. Run: `20261209-low-q-3264256-c7a9`.

**Result:** model-screened candidates of **2,229 / 2,261 / 2,425 bytes**, including one proposed profile byte, for 32 / 64 / 256 signing exposures. Faster candidates fit in **2,485 / 2,485 / 2,489 bytes**. Exact integer checks confirm the finite-query coverage screen and the finalists' pruning, size and work arithmetic. This is parameter research, not an implemented signature, a complete concrete-security certificate or a Yukon submission.

The search reduces signing lifetime while retaining the pinned model's 128-bit classical coverage target, n=16 SHA-256-based components and the separately specified full 256-bit hidden commitment. It does not establish literal 128-bit quantum security after relevant verification-key/signature material is exposed. Hidden commitment and exposed signature have different security games; their strengths cannot be added. The original Yukon 2^40-signing contract is unchanged.

## Small signatures within current modeled spend work

Work is in SHA-256 compressions, using one pinned convention. Signing includes expected grinding. Rotation means signing the current authorization plus generating its successor key. Verification is the maximum modeled work for an accepted signature at its proof-size cutoff, not processor cycles or proof-system gas.

| Signing budget q | Primitive bytes | With proposed profile byte | Expected signing | Successor keygen | Expected signing + successor | Maximum verification |
|---:|---:|---:|---:|---:|---:|---:|
| 32 | 2,228 | **2,229** | 1,440,402 | 262,527 | 1,702,929 | 2,181 |
| 64 | 2,260 | **2,261** | 1,415,103 | 525,055 | 1,940,158 | 2,183 |
| 256 | 2,424 | **2,425** | 1,584,324 | 262,527 | 1,846,851 | 2,727 |
| Current SHRINCS comparison | 5,776 | **5,777** | 1,707,229 | 292,351 | 1,999,580 | 2,792 |

These are `verify_margin64` in `tuned_results.json`: verification limit 2,728, at least 64 calls below the comparison's maximum. All have signing and signing-plus-successor below the comparison. Its mean verification is 1,578, so this table does not claim lower average verification. The 256-use point has higher verification work than that mean.

Size savings against 5,777 are approximately 61.4%, 60.9% and 58.0%. Reducing 256 to 32 uses saves 196 bytes; reducing 64 to 32 saves 32. The 64-use minimum has a larger single top tree, explaining its higher successor-generation cost.

At the same sizes, q=32 and q=64 can meet a 1,578 verification ceiling by increasing the fixed WOTS+C sum to 2,643 and 2,645. Rotation becomes 1,708,628 and 1,945,942. These checked alternatives are `baseline_average_verify`. For q=256 that tighter ceiling gives 2,437 bytes including the tag, 1,992,585 rotation calls and 851 verification calls.

## Faster profiles below 2,500 signature bytes

| q | Primitive bytes | With profile byte | Expected signing | Successor keygen | Expected signing + successor | Maximum verification | Baseline rotation / candidate |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 32 | 2,484 | **2,485** | 256,644 | 90,559 | 347,203 | 854 | 5.76x |
| 64 | 2,484 | **2,485** | 359,117 | 181,119 | 540,236 | 854 | 3.70x |
| 256 | 2,488 | **2,489** | 801,339 | 262,527 | 1,063,866 | 2,727 | 1.88x |

These are `fast_margin64`. The ratios compare modeled compression work, not measured latency. They include successor generation but exclude P2MR processing, commitment construction, zkSYS proving, storage, networking and wallet overhead.

The 256-use fast point costs only four extra bytes compared with q=32/64 and provides more restoration/replacement headroom. The 64-use fast point needs roughly half its rotation work and has much cheaper verification. The 32-use fast point is faster still but has half the exposure allowance of q=64 at the same size.

Cold recovery may also require regenerating the current public root. Without reusing that work, add one current-keygen: the fast totals become 437,762 / 721,355 / 1,326,393. The size-focused totals become 1,965,456 / 2,465,213 / 2,109,378. Baseline cold recovery is 2,291,931 in the same accounting scenario, so the smallest q=64 point is about 7.6% worse on that measure. Caching/reuse and actual devices need benchmarking.

## Smaller signatures with expensive signing

| q | Bytes incl. tag under 10M rotation limit | Actual rotation | Bytes incl. tag under 100M limit | Actual rotation |
|---:|---:|---:|---:|---:|
| 32 | 2,037 | 8,485,554 | **1,893** | 92,665,392 |
| 64 | 2,069 | 8,458,939 | **1,941** | 85,123,974 |
| 256 | 2,197 | 9,845,715 | **2,021** | 71,107,978 |

The last column is about 46.3x / 42.6x / 35.6x the baseline rotation work. These pass the same coverage screen but purchase size with full-tree construction and stronger pruning; they are poor starting points for a fast wallet. Their categories allow 6,000 verification calls, although these three finalists use only 2,159 / 2,163 / 2,166. All minima are best found in the stated search, not global optima or impossibility bounds.

## Construction and exact byte accounting

The chosen family is WOTS+C plus PORS with forced pruning under a SPHINCS-style hypertree. These are custom research parameters, not standard FIPS 205 sets. The improvements use smaller lifetime, joint pruning/tree optimization and the published fixed-sum WOTS+C tradeoff; hashes and necessary counters remain present.

h is total height; d is layers; k is PORS openings; t=k*2^a is its tree size; w is WOTS base; S is the fixed accepted digit sum; mmax is the maximum PORS proof size.

| Purpose | q | h | d | k | a | w | S | mmax | Raw coverage exponent |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Smaller | 32 | 6 | 1 | 10 | 14 | 256 | 2040 | 106 | 129.602377 |
| Smaller | 64 | 7 | 1 | 10 | 14 | 256 | 2040 | 107 | 129.410303 |
| Smaller | 256 | 12 | 2 | 10 | 13 | 256 | 2788 | 96 | 130.427183 |
| Faster | 32 | 6 | 1 | 12 | 12 | 64 | 686 | 114 | 129.298822 |
| Faster | 64 | 7 | 1 | 12 | 12 | 64 | 686 | 113 | 129.043140 |
| Faster | 256 | 12 | 2 | 12 | 11 | 256 | 2791 | 98 | 129.511130 |

For n=16, l=ceil(128/log2(w)), maximum primitive size is:

`16 * (1 + h + d*l + k + mmax) + 4*d`.

It includes a 16-byte randomizer, WOTS chain values, hypertree paths, PORS secret openings and multiproof nodes, and **four-byte WOTS+C counters per layer**. Proofs may be shorter than mmax; the figure is a maximum or padded size. The profile byte is proposed framing, not an implemented format. It must be authenticated or fixed by verification context; a signature must not freely downgrade the parameters bound to an authority.

For the 2,425-byte point: 16 randomizer + 512 WOTS values + 192 hypertree path + 160 PORS openings + 1,536 PORS proof + 8 counters + 1 profile = 2,425.

The full public key is 32 bytes, public seed plus root, excluded here. Script/control proofs, blinds, successor commitments and transaction framing are also excluded. If all 32 public-key bytes travel with the signature, smaller points become 2,261 / 2,293 / 2,457 and faster points 2,517 / 2,517 / 2,521 before other overhead. Which seed/root is authenticated elsewhere must be checked against the actual P2MR/zkSYS encoding. This is not a complete sub-2,500-byte witness claim.

## Security screen and executed validation

For N=2^h, t=k*2^a and q signing exposures, the pinned PORS coverage term is bounded by A/B:

`A = sum(comb(q,r) * (N-1)^(q-r) * comb(min(r*k,t),k), r=1..q)`

`B = N^q * comb(t,k)`.

Every finalist passes the exact integer comparison `A * 2^128 <= B`. The exponent log2(B/A) is a coverage term, not overall 129- or 130-bit signature security. Floating prescreening uses the full finite-q binomial distribution; exact final numerators and denominators are preserved. This is one part of security, not an independent certificate for the full chosen-message game, quantum oracle bounds, multi-user losses, strong unforgeability or commitment/proof-system composition.

The argument requires uniform distinct k-subsets, uniform independent instance addresses, the intended complete left-filled tree and canonical proof acceptance. Fixed S must be bound by the profile and checked. Published WOTS+C permits increasing fixed S to exchange additional signing work for reduced verification work.

A stateless implementation must reproduce the same WOTS+C signature on the same fixed child root under the same one-time key, using a deterministic search order. Retries must not randomize that fixed-root signature and expose different chain positions. The message-dependent few-time component is where the bounded lifetime is accounted for.

Executed checks:

- Reproduced the pinned current baseline: 5,776 primitive bytes, signing 1,707,229, keygen 292,351, mean verification 1,578, worst 2,792.
- Central search: 91,872 security tuples, 307,677 eligible PORS contexts, 9,223,671 category evaluations, 2,591,241 admissions, 407 pruning distributions. These are arithmetic evaluations, not implemented schemes.
- Separate fixed-S tuning, including a 64-compression verification reserve for the six headline points.
- Independent exact complete-tree subset counting for 25 tuned finalists; cross-checked against 54 exhaustive small cases. Recomputed proof acceptance, expected trials, sizes, costs and exact coverage (`validation.json`).
- Checked finite 2^32-trial counter exhaustion across q signatures and d layers using a conservative ideal-independent-trial lifetime bound, below 2^-128 for all validated finalists. Four-byte counters remain included. This is not deterministic all-message completion or a worst-case execution certificate.
- Independent integer digit-sum convolution checked all 133 result rows, all 25 validation rows, selected limits and six recommended profiles: no discrepancies. See `independent_review.json`, which fingerprints the reviewed inputs.

No cryptographic signer, device benchmark, new round-trip suite or Lean proof was executed. Results from other runs are not evidence for these new profiles.

### Verification accounting correction

The pinned Python model uses `k + mmax` for PORS leaf/tree verification. A k-leaf proof with m authentication nodes requires k leaf hashes plus k+m-1 internal hashes: **2k+m-1**. The paper gives 2k+m including its index hash. This run adds the missing k-1; message/index work is already counted separately. Every reported PORS verifier limit uses the corrected count.

## Restoration and next work

Normal operation is one accepted spend per key, with an allowance for retries and competing authorizations. q covers all relevant transcripts under that key across devices, restores, abandoned transactions, fee replacements, reorgs and every live UTXO sharing it. Identical saved-byte rebroadcast adds no transcript. Restoring the seed does not replenish q; chain state cannot reveal forgotten off-chain signing history.

The scheme removes a next-one-time-leaf allocator dependency. A finite lifetime still needs an operating bound or durable coordination to enforce a strict aggregate cap. Use fresh successor keys. Doubling q makes the selected profiles' coverage exponents fall below 128 (exact values in `validation.json`); the limit is substantive.

Next qualify q=64 fast and q=256 fast/size: specify exact authenticated wire formats; build reference signer/verifier; verify full published security composition and deterministic retry behavior; account for the complete witness; benchmark warm signing, successor generation, cold restore and high-percentile times on phone/WASM. No production wallet path is replaced by this arithmetic run. Keep the independent Yukon research and its lifetime unchanged.

## Reproduction and provenance

From this directory:

```sh
python3 -m pip install -r requirements.txt
python3 fetch_sources.py
python3 screen.py
python3 tuned_screen.py
python3 validate.py
python3 independent_review.py
```

The helper retrieves the five pinned files in `source-manifest.json`, verifies SHA-256 before writing `vendor/`, and reuses existing copies only if their hashes match. The retrieved third-party Octopus code retains its attribution and MIT license. The central screen regenerates the omitted deterministic PMF cache.

Observed toolchain: Python 3.12.16, NumPy 2.3.5, SciPy 1.17.0. Central optimizer runtime was about 204 seconds, tuning six seconds, exact finalist checks one second. These are optimizer times, not signing times.

Search ranges: h=4..32, d=1..8 dividing h, k=3..32, a=4..24, w in {16,32,64,128,256}; cost lower bounds prune infeasible combinations. Families: ordinary SPHINCS+, WOTS+C/FORS, WOTS+C/FORS+C, WOTS+C/PORS+FP. Tuning scans relevant feasible pruning cutoffs with S at/above the digit-distribution midpoint. Below-midpoint sums can save a few dozen calls in some cases without changing bytes; no global speed optimum is claimed. A floating prescreen can exclude a near-boundary point; retained finalists are independently checked exactly.

The central cutoff heuristic alone is not an exhaustive Pareto certificate; the tuned stage scans feasible cutoffs for the final PORS categories. `baseline.json` evaluates historical article parameters using the current pinned model; changes in randomizer/cost conventions prevent treating it as byte-for-byte reproduction of an older article.

### Primary sources

- [Pinned Blockstream model](https://github.com/BlockstreamResearch/SPHINCS-Parameters/tree/b84af7a921639217e6f5e3368294bca5facd735a), [documentation](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/docs/model.md), [Python arithmetic](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/model/model.py).
- Abri and Katz, [Shorter Hash-Based Signatures Using Forced Pruning](https://opencryptology.org/2025/2069/versions/20260911T112858Z.pdf): PORS coverage, pruning and verifier cost.
- Kudinov and Nick, [Hash-based Signature Schemes for Bitcoin](https://opencryptology.org/2025/2203/versions/20260428T172000Z.pdf): fixed WOTS+C target-sum tradeoff.
- [SPHINCS+C](https://eprint.iacr.org/2022/778): underlying counter construction.
- [SHRIMPS article](https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices): motivation and historical small-query parameters; wrapper accounting is separate.
