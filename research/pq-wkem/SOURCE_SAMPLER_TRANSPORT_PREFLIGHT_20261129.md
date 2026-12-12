# Source-dependent sampler transport, and the matching-distribution repair — 2026-11-29 UTC

Nonqualifying static construction/repair iteration. No completed original-source release.

## Selection and provenance

Read actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start eb401748cee584f01fbed8641fa62e40b56c418d. Read head commit metadata, latest three substantive PR comments through R225, and exact-version SOURCE_NATIVE_TREE_TRANSPLANT_PREFLIGHT_20261129.md (blob 1bae4bfdcbc7daf7893138869b3f9974bb346380), SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md (65796b993b75d6dbfdbd476eccc1856cdde058f3), SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md (32fafd908ac3f75ea88d7a7929c4155c541e1344) and SOURCE_PUBLIC_DPF_PREFLIGHT_20261129.md (24a5bf8796de54a6972f252cf871b34e1affc474). Rechecked same head and this new path absent (404). No web/literature, other repo access, agents, new Core claims, native signature generation or code tests. Static derivation only.

Missing operation: before future evidence exists, Build must serialize an offline evaluator which recovers one frozen native cancellation capability using every qualifying ORIGINAL witness, without enabling unauthorized recovery from the full capsule. Keep all three independently sufficient original branches, authentic source and relevance/maturity policy. Do not assume all witnesses share a secret preimage.

Mathematical change from R289 local-label splicing, R327 additive evaluation, and the previous OR proof and native tree carriers: use **transport of whole random tapes across two public samplers**, with a hidden payload-key projection shared by transported tapes, rather than local secret labels, fixed transcript openings, or a common native authentication path. Different witnesses may produce different tapes. A sampler approach might exploit a source-specific method for sampling a fiber of a public distribution using a qualifying certificate. This would bind the complete witness through the fiber computation, not via an optional honest-code source check. Before trying to build a general fiber sampler, test the concrete proposed repair of independently matching a public challenge sample by witness-conditioned rejection sampling, then a target-bucket-conditioned version. No secret evaluator assumed.

## 1. Proposed serialized transport carrier

Fix public context x (all claim/source/native/capsule binding, native verification key and exact message), public sampler descriptions and hash domains. Let F_x be a deterministic algorithm of a fresh uniform random tape r, producing (Y,K), with K a lambda-bit payload key. F_x is public, does not take sigma_cancel, and has no retained setup secret. Define:

    Build(x,sigma;r):
        (Y,K) = F_x(r)
        E = sigma XOR ExpandHash("wrap",x,Y,K,len(sigma))
        return C=(x,Y,E,public sampler descriptions).

The target operation is an independently computable Transport(x,Y,w;u), for every ORIGINAL accepted w, returning a K consistent with the actual sample. One need not return r, and there need not be a common r across witnesses. If F_x has multiple tapes mapping to Y, their hidden-key projection need not even be unique for the attack considered below. For correctness in the attempted implementation it is enough to recover the actual K; an ordinary native verifier can be used to check candidate signatures. Exact recovery is the success criterion here, not just any accepted signature.

A concrete candidate for Transport uses a second public sampler G_(x,w)(u) producing (Y',K'), with complete w as input. Build cannot use w, but if G has a distribution close to F over pairs, perhaps independent G samples can match the published Y and carry the appropriate hidden K. The serialized Open can run G at most T times, check Y'=Y, unwrap E using K', check native acceptance, and return a candidate. If all matches fail, output bottom. We analyze exact-key recovery even if the real Open uses a native check to stop early. Grant that G's internals perform the complete original source check, and grant any efficient witness-dependent correlations internal to its output distribution. This is a correctness/security check on the public *transport mechanism*, not a proposed weaker source verifier. Both samplers use only classical public algorithms and hash operations.

The critical restriction of this first candidate is that the proposal distribution of (Y',K') uses x,w but NOT the fresh target Y or E; those are only used to check proposals. Fresh G coins may be correlated across a predetermined list of T proposals. Fix x, the hash function or oracle, and any other public prestate, and take a particular qualifying w fixed independently of the fresh F tape. Existence of that w is enough for the following analysis; the adversary need not know it. This scope covers a statement with an original witness not selected as a function of fresh capsule randomness. It is not asserted for a relation where the statement or its witnesses necessarily change with Y itself.

## 2. Whole-pair matching breaks the candidate without a source witness

Write p(z)=Pr_r[F_x(r)=z] on pairs z=(Y,K), and q_i(z)=Pr[G's i-th proposal=z] on the same set. If the Open algorithm stops early, imagine generating the entire predetermined list anyway. If the proposed mechanism recovers the actual K through a matching-Y proposal with probability c, then a matching pair exists with probability at least c. The union bound gives

    c <= sum_(i=1)^T <p,q_i>
      = T <p,qbar>,     qbar=(sum_i q_i)/T.

This calculation needs no statistical closeness of the samplers, no independence among G proposals, and no uniqueness of K given Y. Independence from the fresh F tape is used for each proposal's match probability. By Cauchy-Schwarz and ||qbar||_2 <= ||qbar||_1 = 1,

    ||p||_2^2 >= <p,qbar>^2 >= (c/T)^2.

Now the unauthorized algorithm ignores w and draws just ONE independent sample (Y*,K*) from the public F_x. It computes

    sigma* = E XOR ExpandHash("wrap",x,Y,K*,len(sigma)).

On the event (Y*,K*)=(Y,K), which has probability ||p||_2^2 over fresh Build and adversary tapes, the exact frozen sigma is recovered. The attacker may check Y*=Y before trying K*, but it is not necessary. The event already implies equality of Y and K. A native verifier check cannot remove the event. There is no hash collision, native forgery assumption, representation extraction or quantum rewinding involved. In particular, even perfect statistical coupling of the two public output distributions does NOT imply useful transport; independent matching with polynomially many proposals forces enough whole-pair collision probability for unauthorized recovery.

For T polynomial and nonnegligible c, this is nonnegligible exact recovery on a hard-TRUE family under the indicated independence premise. It is a classical algorithm and hence admissible as QPT. For varying public x and fixed independent witness choices per x, the conditional bound averages to at least (E[c]/T)^2 by Jensen when T is a common bound. This is an average-over-honest-Build statement, not a per-capsule guarantee. It attacks the attempted hard-TRUE security property; it does not itself prove a FALSE-instance distinguisher or violate a weaker definition that permits arbitrary hard-TRUE key recovery. We need the stronger original property.

Auxiliary dependence: the proof can condition on a public prestate that may include native VK/message, sibling capsules, source commitments, all public sampler descriptions and a fixed oracle, provided F's fresh tape is sampled after that prestate and proposals do not receive data dependent on the tape. It does not assert conditional independence if setup or another capsule leaks fresh-tape-dependent data to G. Such correlations would require separate analysis. The adversary above requires neither any sibling capsule nor any source witness nor any simulator.

## 3. Repair: target-bucket-conditioned proposals

Instead of drawing target-independent proposals, try a public stratification. Build chooses a public bucket identifier B before sampling the hidden tape, runs a public F_(x,B)(r) to produce (Y,K), includes B in the capsule and all hash domains. Open uses a witness-dependent G_(x,B,w)(u) inside the bucket, with Y and E still used only for checking candidates. This is a target-dependent modification at the bucket level, and allows arbitrary dependence on B, including buckets with highly unequal output sizes. It would be a practical public implementation if the bucket substantially reduced the rejection effort.

Condition on B=b and the fixed prestate. Exactly the same whole-pair matching proof applies to p_b and q_(b,i), because unauthorized F_(x,b) resampling is an advertised public sampler and requires no witness. The attacker gets the actual b from the capsule and samples within that bucket, not a fresh independent bucket. If c_b is the Open success probability in that bucket, its success is at least (c_b/T)^2. Averaging over B gives at least (E_B[c_b]/T)^2. This rejects the stratified implementation even when the overall unconditioned public distribution has enormous entropy. The key issue is publicly reproducible *conditional* sampling of the Build tape distribution, not global entropy or the number of buckets.

A genuinely different repair would let G receive the actual Y and use w to sample its fiber WITHOUT allowing public F resampling conditioned on Y. This defeats the specific proof because p and the proposal are no longer independent, and because the attacker cannot necessarily generate F samples conditioned on the actual Y. The operation needed is

    given (x,Y,w) with V_original(x,w)=1,
    find (K,r') with the correct hidden-key projection for Y,

where the relation between r' and the original F tape must be explicitly constructed. A sampler that simply sets Y'=Y and picks an independent K' does not implement this operation. Giving G the ciphertext or native verifier and letting it search candidate keys also does not establish a polynomial witness-dependent inversion algorithm. An arbitrary publicly samplable distribution, ordinary hash hiding of its tape, or a closeness theorem for independently generated samples supplies no fiber-inversion procedure. Do not assume such a witness-indexed inverter as a new primitive.

No public target-conditioned sampler with the required original-witness inversion and joint simulation has been constructed. The distinction from previous failures is that this route has no local label mixing and does not require witnesses to share a preimage; its explicit rejected implementations fail instead by the joint collision law on whole public-sampler outputs. No larger sample fixtures, entropy tuning, unrelated hash pad experiment, packing or coefficient work is justified. A continuation on this route would have to implement truly target-specific conditional inversion, without an efficient public conditional sampler for the corresponding Build distribution, using the unchanged actual source evidence and a full-public FALSE/hard-TRUE QPT reduction. Do not treat the necessary equation as progress toward an implemented evaluator.

## 4. Endpoint and disposition

No new source claims, no modified original predicate or maturity rules, no assumed source secret or online authority, and no change to the R225 native-message/slot binding choice. Exact-key recovery attack applies to the proposed wrapping mechanism even if sigma is a native SLH-like signature generated honestly and never reused. It is not a claim of a break of SLH. No native construction, malicious setup validation, sibling-capsule simulation, or practical original Build/Open is established. R316 remains coverage-only. No qualifying missing-advance report or ordinary PR comment.
