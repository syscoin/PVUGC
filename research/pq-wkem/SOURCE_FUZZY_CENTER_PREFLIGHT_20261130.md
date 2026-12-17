# Original-source fuzzy-center release preflight — 2026-11-30

Nonqualifying static construction/repair iteration. No completed WKEM, new consensus claim or deployment result.

## Selection and provenance

Actual syscoin/PVUGC PR #1: open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 7f2ebd01a14c5b9d4ffd4b86124e57917db8022a. Read PR metadata and recent substantive discussion R176/R177/R225. Read exact start-version SOURCE_MERKLE_FRONTIER_NORMALIZATION_PREFLIGHT_20261130.md (blob a31f45b693060082fc8697439dd9404bd1cef7b4), SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md and SOURCE_PROOF_ENSEMBLE_CLASSIFIER_PREFLIGHT_20261129.md. Rechecked unchanged head and this path returned NOT_FOUND/404. No web, external literature, other repository, new Core source claims, executed cryptographic tests or subagents. Static derivation only.

Missing operation: serialized offline classical-PPT Build(x,sigma_cancel) and public Open(C,w)=sigma_cancel for EVERY qualifying ORIGINAL certificate, with arbitrary QPT full-public recovery/forgery security. V(x,w) denotes the unchanged full original three-ground OR verifier with all required admission, scope, relevance and maturity rules.

Mathematical change: try a **code-offset fuzzy commitment on whole-certificate features**, where different accepted certificates need not share an identical secret or hash input. A single decoding ball would normalize varying inputs to a common hidden codeword. This is not a coefficient evaluator (R327) or a local-label/occurrence composition (R289); the decoder consumes the entire feature vector at once and needs no garbled labels. It also does not demand an identical Merkle frontier across future roots. It is a candidate for the actual common-value release, not a coding or parameter optimization. Before any implementation, test its center-sampling and unauthorized-decoding equations. A publicly computable source reference is already known to fail as a secret; reject that case without a fixture.

## 1. Explicit candidate

Fix a public deterministic PPT feature map F_x from the complete canonical evidence encoding to {0,1}^n. It can use the full original verifier, but that verifier is NOT a trusted execution boundary. Let Enc be an injective binary code for ell-bit seeds, and Dec a deterministic bounded-distance decoder of radius t that returns the seed for words within t of its codeword, and fails outside all such balls. Assume unique decoding, i.e. minimum code distance >2t. These are conditional diagnostic interfaces, not asserted parameters for the original source.

    Build(x,ctx,sigma):
        a <- Center(x,ctx)          # MUST be executable before future witnesses
        k <- uniform {0,1}^ell
        D = a XOR Enc(k)
        E = sigma XOR XOF(ctx,k)
        return (x,ctx,D,E,code and feature descriptions)

    Open(C,w):
        optionally reject unless V(x,w)
        k' = Dec(F_x(w) XOR D)
        if decoding fails: reject
        return E XOR XOF(ctx,k')

For every w, d_H(F_x(w) XOR D,Enc(k)) = d_H(F_x(w),a). Consequently every qualifying certificate within the setup ball recovers exactly the SAME frozen capability. Neither the decoder nor the encrypted payload depends on knowing a canonical source witness. The optional V check is not the cryptographic gate.

For arbitrary public q in {0,1}^n, the raw algorithm Dec(q XOR D) returns the genuine k whenever d_H(q,a)<=t, even if q is not the feature of any actual evidence. No hash inversion, native forgery or representation extraction is required for such recovery. Exact native signature recovery succeeds upon getting the genuine k. A native checking key does not make this attack harder.

Thus correctness needs Pr_a[d_H(F_x(w),a)<=t] >= 1-negl for every fixed qualifying w. Security needs a genuine reduction for arbitrary unauthorized q or direct recovery from the full public C, not just inability to produce a valid-looking w. A decoder does not know whether q arose from original evidence.

## 2. Center repair: independent secret center instead of a public baseline

A baseline feature known from public source bytes is a known attack, so no run devoted to that variant. Try sampling a uniformly random independent secret a, erased after Build. It is not a retained source secret, and D is the only offset helper data. Can error tolerance make this repair work for arbitrary distinct future witnesses?

Let B(n,t)=sum_{i=0}^t binom(n,i). For any fixed actual qualifying certificate w, F_x(w) is a fixed n-bit vector. With independent uniform a,

    Pr_a[Dec(F_x(w) XOR D)=k] = B(n,t)/2^n.

Equality uses the decoder's exact radius convention. This does not involve a random-oracle assumption. It also holds conditional on any fixed x,ctx and k when a is sampled independently as specified. For a fixed true x, completeness must hold for a fixed qualifying w, not only for a witness selected after seeing the center.

The decoding balls for the 2^ell codewords are disjoint. Counting their volume gives

    2^ell B(n,t) <= 2^n
    Pr[honest exact seed recovery] <= 2^-ell.

Hence even the honest fixed-witness recovery requirement is incompatible with independently uniform center and a high-entropy seed in this literal construction. No choice of unique-decoding code or increased blocklength repairs the independence premise. This is not a concrete-SHA claim or a lower bound on all possible hash-only release mechanisms.

Independently of that counting bound, for *any* center distribution and a uniform q sampled independently by the attacker, the probability of recovering the actual seed from q is B(n,t)/2^n. Therefore if a modified decoder accepts essentially the whole vector space to obtain high completeness for independent a, the same raw decoding procedure is available without source evidence, including on false statements. More precisely, for a general decoder the corresponding measure is the acceptance region for Enc(k), averaged over k; a decoder that assigns almost all words to some seed does not necessarily assign them to the genuine seed. Allowing list decoding requires an actual list containing the genuine seed. If the list is polynomial and contains that seed with high probability on uniform inputs, the public native verification check can identify valid resulting capabilities; it is not a protection against this attack. No claim is made that every list-decoding variant has such a list.

## 3. Source-correlated center repair and simulator boundary

The mathematically distinct repair would correlate a with the original accepting language rather than with a common public frontier. Need Center(x,ctx) to sample before any future certificate exists, while F_x maps all genuine accepted certificates close to that sampled center. The code-offset formula itself can then normalize different witnesses. It remains necessary to show a full-public adversary cannot recover the seed, even by submitting an arbitrary vector rather than a certificate.

If F_x(w) depends only on V(x,w), every accepting feature is a publicly known constant: directly decode that constant without constructing w. More generally, if a known public authentic-but-nonqualifying feature or known public vector q lies in the same ball, the raw decoder exposes k. Any feature transformation that maps the accepting class into a publicly constructible near-center vector has this exact problem, even when the accepting class is defined by complicated proof-of-work, tag and burn rules. This is not a claim about the actual geometry of all original evidence; it is the concrete attack condition for this scheme.

Conversely, taking a secret center from a genuine future certificate would not be an executable offline Center unless Build already knows it; no such knowledge or hidden authenticated source data is assumed. Public baseline data can be used in Center, but its ordinary feature vector cannot also be a useful decoding point under full-public security. Randomly selecting a secret center conditioned on the entire accepting language would be an algorithm only if that conditional sampler is specified and PPT without enumerating future certificates. It is not enough to postulate such a sampler.

In the independent-uniform-center diagnostic, D is uniform independently of k. With fixed native VK/message and fixed sigma, it is possible to model an independent XOF-mask argument for an unknown uniform k, but that does not salvage the failing completeness. In the proposed source-correlated repair, D is instead a translated sample of the correlated center distribution. Independent D/k marginals and the independent-label QROM argument no longer follow. A simulator must jointly account for D, feature descriptions, public source data, auxiliary information, retained source coins, native verification context and sibling capsules. Statistical hiding of a helper string in a different enrollment experiment with an unknown high-entropy enrolled biometric/secret is not a theorem for public blockchain evidence. Even proving that the genuine seed cannot be recovered through a specific bounded-distance query is not a reduction for arbitrary QPT recovery.

## 4. Handoff

The code-offset identity is an explicit normalization for nearby input vectors and does not require independent garbled labels or equal source hashes. The independent secret-center repair fails exact honest completeness by the disjoint-ball bound; the public reference variant fails by the already-known direct public-input attack. The source-correlated repair is uninstantiated: need an actual joint Center/F construction and full-public proof mapping arbitrary unauthorized recovery to an original qualifying certificate or independent justified hash/native break. Do not assume a fuzzy extractor with this source-specific enrollment as a primitive, vary code/radius, or build fixtures for the failed cases. No generic impossibility claim. No qualifying missing advance. Three original grounds, R316 coverage-only correction, R225 endpoint scope, setup correctness, native same-message forgery and network/deadline assumptions remain unchanged. No ordinary PR comment.
