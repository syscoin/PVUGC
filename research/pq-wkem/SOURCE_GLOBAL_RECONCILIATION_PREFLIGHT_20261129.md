# Whole-original-witness reconciliation preflight — 2026-11-29

Nonqualifying construction/repair iteration. No completed WKEM, security claim, or deployment recommendation.

## Selection and provenance

PVUGC PR #1 metadata read: open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 9636d52e63b05b505e3db73b73291398d046779d. Read recent substantive comments R153/R176/R177/R225 and exact files at start: SOURCE_RANGE_PULLBACK_PREFLIGHT_20261129.md (blob ae849782f17cfa4fd6b268da7464abc3ba94ebf7), SOURCE_STREAMING_REACHABILITY_TRANSPORT_PREFLIGHT_20261129.md (827f76df32904ff3e30933af7fba80d8d310081b), SOURCE_FIXED_IMAGE_CLAW_PREFLIGHT_20261129.md (17aac59bca2e14ff280958b74ef67cb208361c0d), SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md (6dd3072a2cefe8d15f5a8a663faf56ded39dfc8c). Head rechecked unchanged; proposed new path returned NOT_FOUND/404. No web, external literature, new Core claims, other repositories, subagents or executed cryptographic tests.

Missing operation: offline classical-PPT Build of one frozen cancellation capability for the complete original relation V(x,w), and public Open from EVERY qualifying original witness, with arbitrary QPT recovery/forgery security in the full view. V includes the three independent OR grounds and all claim, authentication, relevance, maturity, graph and native-message conditions. It is not replaced by a distance test.

Mathematical change selected: use a **single whole-witness reconciliation decoder**, not a set of independently accessible labels, accepted intervals, or local correction entries. Seek a reference string t sampled at setup and a public secure-sketch-type helper such that all qualified original witnesses reconcile to the same hidden key. A single complete witness feature is passed to one unique decoder, so mixing wire labels cannot produce a new decoder input by combining separately released label values: there are no such labels in this candidate. That does not prove authenticity of the feature or security of the full public helper. This is a preflight for secret release itself, not a coding, packing or bandwidth optimization. Test the necessary reference-correlation equation before any implementation.

## 1. Explicit candidate algorithms

Let Enc: {0,1}^k -> {0,1}^n be a public injective binary error-correcting encoding with minimum distance at least 2r+1, and let Dec return the unique codeword message within Hamming distance r, or failure. Grant efficient encoding and bounded-distance decoding; no special code is presumed to be a cryptographic primitive. All parameters are polynomial in security parameter. Let F(x,w) be a public n-bit feature of the ENTIRE canonical original witness, not a separately supplied verifier output. The attempted algorithms are:

    Build(x,sigma):
        K <- uniform {0,1}^k
        t <- Reference(x;coins)
        D = Enc(K) XOR t
        E = sigma XOR XOF_payload(encode(x,K))
        return (D,E,public parameters)

    Open(C,w):
        y = F(x,w)
        K' = Dec(D XOR y)
        if failure: return failure
        sigma' = E XOR XOF_payload(encode(x,K'))
        check original V and the exact native endpoint
        return sigma' if checks pass

All encodings are unambiguous and payload masking is domain separated; context binds capsule identity and the complete native graph scope. The explicit reconciliation equation is

    D XOR F(x,w) = Enc(K) XOR (t XOR F(x,w)).

Consequently Dec recovers K exactly if d_H(t,F(x,w)) <= r. Necessity here follows from the stipulated bounded-distance decoder, not a property of all possible decoders. Correctness for every qualified witness would follow if Reference, without knowing future evidence, could sample t such that all its features lie in that ball. There is only one K and no per-witness ciphertext. No such Reference has been constructed. An honest precheck of V cannot be the gate: an arbitrary attacker can evaluate the public Dec on a chosen y directly, and check the native VK/message without running Open.

## 2. Joint correctness/security preflight of reference selection

Case A: use the public baseline history or an authenticated anchor as t, or any public function t=G(x). A raw attacker computes D XOR G(x)=Enc(K), decodes and unmasks E. It need not produce any original evidence. The closest previous output-domain bypass applies unchanged. Rejected before implementation. The same is true if an unauthorized party can compute ANY y with d_H(t,y)<=r. Merely keeping the actual reference bytes off-chain does not imply secrecy from the original full auxiliary view: the notary or a malicious source producer can retain them. Assuming a hidden authentic reference shared by all future witnesses would change the problem.

Case B: sample t with fresh secret randomness and use a full-witness domain-separated random oracle for F. The following test deliberately assumes F independent of the real source verifier/original source hashes. It is not a statement about concrete SHA and does not establish security of the actual capsule. Fix a qualifying complete (x,w*) independently of F, with admissible public context. Fix the classical setup's adaptive F-query transcript, including its coins, and condition on its not having queried encode(x,w*). The remaining F(x,w*) is uniform n-bit even given the transcript. The reference and chosen code are transcript-determined, so

    Pr[Dec(D XOR F(x,w*)) = K | transcript]
       = B(n,r)/2^n,
    B(n,r) = sum_(j=0)^r binom(n,j).

This equality concerns the specified exact bounded-distance decoder; it does not count accidental payload collisions or another accepted signature as exact correctness. Disjoint radius-r balls for the 2^k codewords imply

    2^k B(n,r) <= 2^n,

by elementary counting. Hence the conditional probability of recovering the intended key is at most 2^-k. This does not rely on t being uniform, and holds even if setup selects t and the code adaptively using other F answers. For a classical q-query builder with probability p_hit of querying the fixed witness, the unconditional intended-key correctness is at most p_hit+(1-p_hit)*2^-k. This is a correctness resource check on the concrete candidate, not a QPT extraction statement. If setup can efficiently locate this witness, p_hit need not be small; there is no unconditional assertion that such a fixed witness is hard for every original instance.

Increasing the decoding radius cannot fix this while retaining unique decoding for k independent key bits: the disjoint-ball bound applies to every permitted parameter choice. This is why there is no parameter sweep or code implementation. If the actual Build happens to query the witness, the diagnostic no longer grants an independent feature. In particular no promise is made about auxiliary-dependent witnesses or quantum source-query distributions.

Case C: use actual header or tag values instead of an independent whole-witness feature. A PoW digest may satisfy a public range, but if correctness is established by covering an entire publicly specified digest range, a known point in that covered range can be submitted to the raw decoder without a preimage. This is the already-recorded output-domain bypass; reject that variant unchanged. If only an unknown subset is covered, the missing operation is to generate the secret reference so all actual qualifying original witnesses lie within its ball, and to show any raw recovery from arbitrary chosen feature values yields a qualifying original certificate or an independent justified break. The other two OR grounds need not share any work-digest feature. There is no source-derived reference correlation here, and no claim that actual header digests realize every value of a range.

## 3. Concrete repair attempt: several references with shared endpoint

Suppose setup publishes D_i=Enc_i(K) XOR t_i for independently sampled t_i, and Open tries each decoder on the complete feature. This is a legitimate same-capability equation on every successful reference; it avoids any requirement for the witness to produce identical features in distinct OR branches. In the independent-oracle diagnostic and with a single n-bit feature, conditioned on no setup query of w*, the union bound gives

    Pr[any intended-key decode] <= sum_i B(n,r_i)/2^n <= m*2^-k.

The same bound holds if independent domain-separated features F_i are used and the transcript avoids all the corresponding points; no independence among successful decodings is needed. Adaptively selected codebooks/reference strings remain fixed in the conditioned transcript. Polynomially many references therefore do not turn negligible correctness into every-witness completeness in this candidate. An exponential cover is not classical PPT setup. No native payload or code was generated, and no inference is made that an arbitrary succinct secret-bearing ball evaluator must obey the explicit-list bound.

One might instead let the decoder output a key and a recovered *original* witness, such that any recovered key entails a complete certificate. Ordinary bounded-distance decoding recovers Enc(K), not a source history, and yields no such reduction. To make it recover an original witness would require an executable reference/encoding with codewords or a succinct decoding rule tied to authenticated source histories, generated without those future histories. Simply checking V on an optionally supplied w does not provide that rule. Giving the decoder a secret reference generator as a black box grants precisely the correlated evaluation we need to construct.

## 4. Handoff

The necessary equation for this direction is a secret reference distribution (or genuinely different nonlinear reconciliation rule) correlated with the entire original accepted set, yet unavailable to public chosen-feature decoding. A proof must relate arbitrary raw recovery or native forgery to an actual original certificate or independent hash/native break, including auxiliary source coins and sibling capsules. The candidate supplies neither. Do not repeat public-reference, independent-feature or public-digest-range variants; the first and third fail by known bypass, the second lacks correctness even before security. No claim of a general impossibility of hash-only release, no code/parameter sweep, no isolated decoder-security result promoted to a WKEM.

Original malicious setup, full-public QPT security, exact signature versus same-message forgery, R225 slot/activation binding, R316 coverage-only correction, network/maturity and erasure obligations remain unchanged. No ordinary PR comment.
