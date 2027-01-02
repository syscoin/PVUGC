# Dual-witness alternate-opening invariant release preflight

2026-12-20. Research-only analytic construction/repair iteration, not a qualifying release advance. Actual starting PR #1 head 0f8c9920b5214ad1526bb3ef73d52a11a18f4892, branch research/pq-wkem-validation-20260918, syscoin/PVUGC, open/draft/unmerged. Read actual PR metadata, head commit filename, exact head note PREFIX_FRONTIER_RELEASE_PREFLIGHT_20261220_f629001.md (blob 389f2e87654e1272c8059e89d795987a6488d2d8), exact preceding PUBLIC_ACCEPT_ENCODING_SIMULATION_PREFLIGHT_20261220_e0308fa.md, and substantive comments R153/R176/R177/R225. New path returned NOT_FOUND/404 at the starting SHA. No external literature/web, Core source claims, agents, or executed prototype. This preflight is an analytic design check, not a functional or security test. No ordinary PR comment.

## Selection and explicit mathematical change

Missing operation: convert any qualifying ORIGINAL BTC-work, authenticated burn refutation, or relevant SYS-history/tag-fault certificate into one common independent cancellation pad known to Build before the certificate is available, without a public raw key, independent puzzle substitution, or source-witness canonicalization.

Investigate dual-witness equivocation with an invariant, not another additive coefficient, local-label correction, prefix frontier, or proof simulator of a valid source transcript. Instead of asking the source holder to reproduce a particular hidden committed MPC view, allow entirely different valid alternate openings. Introduce a private Build seed s only to let Build generate its own valid alternate opening, and attempt to obtain the same pad as an invariant of all alternate openings. Source holders need never find s or reproduce Build's opening. A planted seed is acceptable only as internal setup randomness; it cannot replace original source evidence as the challenge. The candidate is rejected below unless a noncircular invariant and joint security argument can be supplied.

Keep the full original bounded relation R_x with all three OR grounds and all relevance, maturity, authenticity and claim/context constraints. No assumption that the hard-TRUE search ensemble follows from NP syntax. The following is a proposed wrapper, not a new weaker source relation to be accepted by the bridge.

## Candidate serialization, with an actual alternate-opening path

Sample s uniformly in {0,1}^lambda and h=H_seed(s) in a domain separate from source hashing. Form the public auxiliary relation

    Q_(x,h)(b,w,t) =
      (b=0 AND R_x(w)=1 AND t=0^lambda)
      OR
      (b=1 AND w=0^n AND H_seed(t)=h).

The zero padding makes the inactive branch canonical, not the original witness. The planted witness is (1,0^n,s); an original source holder obtains (0,w,0^lambda) directly. A public verifier can check either. A deterministic polynomial-size circuit reduction with a witness-completion map can represent these as distinct satisfying assignments (or different accepting combinatorial paths); the direct tuples already suffice for the preflight, so no additional proof compiler is assumed or implemented. Unlike the fixed committed-transcript design, these alternate openings do not require guessing a salt or changing any committed execution. Unlike the independent-label composition, each opening contains one complete global certificate. This only fixes generation of a complete alternate opening, NOT its conversion to a hidden independent release value.

Let U=Public(x,h;r) be public auxiliary parameters sampled using only x,h and independent randomness r, not s or w. For this candidate, if a commitment/identification layer is added, its public preliminary opening and parameters must be obtainable from x,h,r (for example a commitment to a public relabeling of a graph encoding Q, with the entire relabeling and its coins disclosed; an alternate opening would be an accepting path in that graph). One may use the direct tuple representation to avoid that layer. No hidden view, ideal evaluator, or trapdoor availability is being assumed.

Try the following design:

    Build(x,sigma):
        choose s; compute h; generate U
        a1 = (1,0^n,s)
        K = F(U,a1)
        C = sigma XOR Expand(K,context)
        publish V=(U,h,C,context,native_VK,native_message,...)
    Open(V,w):
        a0 = (0,w,0^lambda)
        K0 = F(U,a0)
        return C XOR Expand(K0,context)

F is a public algorithm yet to be constructed. It may be nonlinear and use domain-separated hash calls. The exact all-original correctness equation is

    F(U,(0,w,0^lambda)) = F(U,(1,0^n,s))

for EVERY qualifying w, with overwhelming probability over setup. F must derive the pad before looking at C; otherwise this is a different candidate. The view U includes x and claim bindings. Source authentication in R_x has to constrain F cryptographically, not by an optional Verify before an otherwise available pad. This candidate does not meet that obligation just by writing a0 or calling Q. The desired release is the fixed sigma, not permission to output a planted witness, a source proof, or another unrelated capability.

## Check whether ordinary witness-equivocation gives the invariant

A logical equivocal commitment or identification protocol may allow a new accepting opening given an appropriate witness. It does not imply that independent accepting openings contain a common hidden value. A concrete hash commitment to a canonically encoded message cannot supply distinct openings to the same digest without a collision. Logical equivocation (different accepted sets of commitments, partial openings or proof paths) need not cause a hash collision, but its alternate opening is a proof/witness, not by itself an opening of Build's secret. The candidate deliberately uses the latter, non-collision notion.

In the direct OR representation the plant coordinates of a0 are all zero and those of a1 include s. Simply selecting the plant coordinates fails correctness. Selecting a common public wire (e.g. the acceptance bit or h) makes the pad public. Adding an explicit H_seed(t)=h requirement in BOTH branches would instead require every original source holder to solve an independent planted preimage puzzle; that is not the original relation. Selecting a hard-core bit of s does not help: if it were independently unpredictable given h even with independently sampled (x,w), then the all-witness equation would directly give a predictor with that auxiliary information. A source-dependent unpredictable function, not an independently hard-core function of s, would need new construction and proof.

One could try a public quotient of alternate openings (e.g. a selected invariant of paths in a combinatorial reduction). It has to be computable from each path alone; computing the intersection of all paths is not a supplied PPT operation. The usual witness-preserving reduction gives individual paths, not this common hidden invariant. A forced publicly specified output wire is not hidden. No known equivalence of proof transcripts is assumed to identify different source witnesses.

## Preflight the suggested security reduction: extraction from the common invariant

It is tempting to use special soundness / alternate-opening extraction of Q and conclude that unauthorized recovery of K must reveal either a real source witness or a planted hash preimage. This would require a public way to turn the bare K (or the native cancellation signature recovered from it) into an alternate opening. The adversary is not required to output an opening. Test the stronger proposed proof route in this concrete candidate:

    G(V,K) -> (b,w',t') with Q_(x,h)(b,w',t')=1.

Even allowing randomized classical or quantum G, this particular public decoder cannot have nonnegligible success under both independent search assumptions below and the all-witness equation. This is a preflight of the proposed proof mechanism, NOT a general impossibility of source-specific hash WKEM.

Assume an efficiently jointly sampled hard-TRUE distribution (x,w,z) with R_x(w)=1, where search for an original certificate given x and allowed public aux z is QPT-hard. Sample s independently of this distribution. Assume QPT preimage resistance for H_seed on h=H_seed(s) with this random-input distribution. Include allowed z in U or give it to G. Native key/message/payload and sibling public parameters in the specific experiment must be generated using public x,h and independent coins, except for the masking by K; no additional s-dependent auxiliary object is silently assumed. For example sample an ordinary independent native signing key, compute its fixed signature and mask it as above. No need for EUF or signature uniqueness for this check.

In the real candidate experiment, partition G's successful outputs into disjoint branch-0 and branch-1 events, of probabilities p0 and p1, with the same real V and common K.

* Original-search reduction for p0: given x,z but not w, sample s, run honest Build, retaining K=F(U,a1). Sample every other parameter exactly as Build would. Run G(V,K); if a valid b=0 tuple is returned, output w'. All inputs have their real distribution because Build needs no source witness. Success probability p0. Hence p0 must be negligible on this source ensemble.
* Planted-preimage reduction for p1: given h from the random-input preimage challenge but not s, independently sample (x,w,z). Generate U from x,h,r. Compute K0=F(U,a0) with this genuine original certificate. Sample native key, message and signature with the same independent coins/distribution as honest Build; generate C with K0. Run G(V,K0); if a valid b=1 tuple is returned, output t'. Couple this experiment to the real one using the latent random s of the challenge and identical public/native coins. By the all-witness equation the full classical view including K and C agrees except on the correctness failure event of probability epsilon. Applying the same QPT G to these equal inputs preserves that coupling bound on the classical branch-success probabilities. Success at least p1-epsilon. Therefore p1 <= negl+epsilon.

Consequently p0+p1 is negligible for this proposed public decoder. The argument also covers a decoder of the bare recovered sigma in place of K, since both reductions can supply the same sigma and construct its corresponding public view. It does not require native verification to be injective. The second reduction is NOT claimed for additional unsimulated s-dependent setup objects or arbitrary secret correlations; if a proposed repair adds such objects, its joint simulation and actual source Open must be specified again. No QROM programming, rewinding, attacker internal state or classical-to-quantum extraction lift is used. The argument can use ordinary concrete hash preimage security for the stated distribution; it does not identify that assumption with QROM security.

Interpretation: the two routes to a common invariant are deliberately asymmetric in witness knowledge, so a single public decoder of that invariant back into *either* of the two independent secrets would let one of the two routes solve the other's hard problem. This is distinct from publishing a simulator of an accepting source transcript (which would immediately open a real capsule), from a split-label splice, and from the compact prefix search. The ordinary proof-of-knowledge argument extracts from a prover of an alternate opening; it says nothing about a bare shared invariant. This is not a claim that a security reduction which runs or transforms an arbitrary recovery adversary, with reduction-only setup or oracle programming, is subject to the same bound. Such a reduction is still a legitimate goal; it must actually be constructed and may not demand a volunteered transcript. Nor is this an impossibility of a common invariant itself.

## Disposition and next equation

The source-to-alternate-opening path is concrete but insufficient; it uses no original-source encryption at all until F is specified. No invariant F with all-original correctness and hidden full-public distribution was constructed. The obvious plant-coordinate and public-output repairs fail at the design check; do not implement larger combinatorial fixtures for them. A nontrivial repair would require an instance-dependent public quotient/transform F that agrees across both kinds of witnesses without reducing to either independent secret, together with a recovery-adversary reduction that does not assume a public inverse of F to an OR witness. In particular do not mistake proof-of-knowledge extraction of the alternate opening for security of the bare invariant or native acceptance.

All original branch predicates, R316 corrected LC coverage, R225 native scope choice, malicious setup/abort/correctness and sibling-capsule obligations remain intact. No original release, deployment, or concrete SHA-to-QROM claim. No implementation/test claims or qualifying advance. No ordinary PR comment.
