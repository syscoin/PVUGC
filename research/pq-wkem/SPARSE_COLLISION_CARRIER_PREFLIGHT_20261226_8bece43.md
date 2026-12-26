# Sparse source collision carrier and correlated-pair release preflight — 2026-12-26 UTC

Nonqualifying construction/repair iteration. No ordinary PR comment.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 8bece430e0943d636e0d80f15fb20d3ebcedc1bc. Read PR metadata and substantive discussion tail R153/R176/R177/R225, exact head FUZZY_ENROLLMENT_COMMON_RELEASE_PREFLIGHT_20261226_4588072.md (blob c7b2c118440d3ec1b423705e506c6393defb0fc2), R327 blob ab7602bfc54403bf68294034557206f62d69a5dc, PUBLIC_AUTHENTICATED_PREPROCESSING_PREFLIGHT_20261226_1353e0c.md, HC_FIXED_COMMITMENT_SWITCH_PREFLIGHT_20261226_fba09e6.md and MONOTONE_EXACT_COVER_RATCHET_PREFLIGHT_20261226_44b5cd2.md (exact pinned versions). Re-read unchanged head and checked destination absent (NOT_FOUND/404). No external search, new Core claims, agents, native signing or executable tests. Analytical preflight. Single-file contents-create lacks expected-head CAS; commit and content verification separate.

Missing operation: actual serialized public release of one frozen native capability on every complete original certificate. Mathematical change: use a sparse collision relation indexed by the ENTIRE canonical original witness, not independent occurrence labels, low-degree pad evaluations, or resamplable metric features. Two branches of a public map coincide only on a complete qualifying certificate. Couple the two outputs by a single hidden XOR difference on those coincident inputs, while noncoincident outputs are independent. The sparse paired structure avoids a source-independent global period; an ordinary hidden XOR period on a publicly evaluatable function is unsuitable against Simon's QPT algorithm even if the key is hidden from static inspection. Distinct original witnesses have distinct collision fibers; there is no canonical witness or shared original preimage. Check the compiler and its simulator jointly before implementing. This does not assume that the collision carrier is itself encryption.

## 1. Actual public collision map (not a release compiler)

Let x be the complete original claim and R_x(w) its deterministic bounded verifier, on a fixed-length canonical encoding of the complete source certificate (including branch selector). Grant the bounded verifier for this preflight, not an implementation of Bitcoin/Syscoin consensus. Use an injective framing, with all claim, protocol, capsule and native message/VK context fixed before evaluation. Define

    f_x(w,b) = frame(ctx,w, b AND (1-R_x(w))),  b in {0,1}.

Malformed input encodings reject or are separately injectively framed. Thus f_x(w,0)=f_x(w,1) iff R_x(w)=1. Distinct canonical input pairs can coincide only if their full w is identical and valid and their b differs. A hash-compressed version H("collision",f_x(w,b)) additionally has the independent ordinary hash-collision alternative: given any two explicit distinct colliding inputs, either their framed inputs coincide (which directly returns the original certificate) or the two distinct framed inputs themselves are a hash collision. This is a straight-line output reduction, including when the two inputs came from a QPT algorithm; no query log or internal representation is required. It does not prove collision resistance of the deliberately modified f_x. Every original witness yields a sparse collision efficiently, but nothing here yet reveals a setup secret. It is not a reduction from arbitrary native signature recovery to an explicit colliding pair.

## 2. Target paired release distribution and its joint simulation test

Try the mathematical coupling

    K <- uniform k-bit string
    T <- random function on framed inputs with k-bit outputs
    A(w,b) = T(f_x(w,b)) XOR b*K
    D = sigma_cancel XOR P(ctx,K)

where b*K is 0^k for b=0 and K for b=1, and P is an independent random oracle with output length len(sigma_cancel), framing ctx and K. T and P are independent ideal domains. For every valid w,

    A(w,0) XOR A(w,1) = K.

For invalid w the two T inputs differ. Thus an honest opener could recover precisely the same K and frozen signature using the two evaluations on any complete original certificate. This is nonlocal in the original witness; unlike the R289 split-mask case, a collision does not arise by selecting inconsistent local labels. The coupling is generated mathematically without an original witness. However A here is an IDEAL secret-function oracle, NOT a serialized public construction. Examine what it would have to emulate before attempting any actual implementation.

For this test use the injective f_x framing (no hash compression). The distribution of A is exactly equivalent to independent uniform random functions U(w,0), U(w,1), with the single override

    A(w,0) = U(w,0)
    A(w,1) = U(w,1)                         if R_x(w)=0
             U(w,0) XOR K                   if R_x(w)=1.

This is joint over all inputs, not merely marginal hiding. In particular for FALSE, A is an independent random function, and independent of K. The following hybrid checks the desired source dependency without treating a real publicly serialized A as an oracle by fiat.

Fix x, ctx, sigma_cancel and auxiliary/native public data independent of the fresh K, U and P. They may correlate with one another. Single honest capsule; no source coins generated by this capsule, no adaptive choice of x based on these fresh ideal domains. Sample D uniformly and K independently, start with reference oracles U and P, and in the real game make the A overrides above and program P(ctx,K)=D XOR sigma_cancel. This has the same distribution as the real ideal coupling, including D. Reference D and oracles are independent of K and (conditional on fixed context) carry no additional information about sigma_cancel. This reference is an ideal distribution, not a simulator for public bytes encoding hidden T or K.

Let a QPT adversary use at most q coherent oracle calls to A/P, with padding to a fixed q. Consider reference-prefix states for all calls, and let p_j be the probability that measuring call j's input yields an A input (w,1) with R_x(w)=1 (zero on P-only calls). Let t_j be the probability it yields the programmed P input (ctx,K) (zero on A-only calls). For an oracle call over XOR output registers, the two call unitaries differ only on the indicated input subspaces, with operator norm of their difference at most 2. Telescoping from reference-prefix states and bounding Euclidean norm of each difference by 2 times the square root of its input weight gives, after averaging over the sampled functions and K, a bound on any final event probability difference

    delta <= 2 sum_j sqrt(E[p_j]) + 2 sum_j sqrt(E[t_j]).

One can include an explicit oracle-domain selector in the input and bound the two disjoint subspaces separately. This is the usual direct hybrid norm argument, not classical rewinding. Intermediate measurements and classical coins can be purified. In the reference experiment K is independent of the entire adversary state, so E[t_j] <= 2^-k. Define eps = (1/q) sum_j E[p_j]. By Cauchy-Schwarz,

    delta <= 2q sqrt(eps) + 2q * 2^(-k/2).

Here eps is the success probability of a concrete reference-game extractor: choose one query index uniformly, run the adversary once up to that query while answering with reference oracles, measure the input and return w only if it is an A-branch-1 query with R_x(w)=1. The reduction supplies and intercepts the ideal oracle interface; it does not request a volunteered internal state or query log. This is a QROM-relative extraction argument for this exact ideal distribution. If a finite-domain implementation of the reference oracle is wanted for that reduction alone, 2q-wise independent functions suffice for q-query averaged density matrices: expand amplitudes into paths with at most q oracle evaluation factors, and products with conjugate paths involve at most 2q distinct input points. Polynomial evaluation over a binary extension field large enough to encode the framed domain, with independent coefficients and projected output bits, realizes that limited independence with polynomial setup and coherent evaluation. This realizes the REFERENCE oracle for the analysis only, not the correlated real A.

Consequently a nonnegligible change in any event between the games implies nonnegligible original-witness extraction in that oracle model, up to the negligible programmed-point term for k>=lambda and polynomial q. On FALSE the A override set is empty. An accepted cancellation signature in the reference game would have to be independently obtainable from the native public/auxiliary data and random reference view; under the usual independent target-message native unforgeability experiment (no already leaked signature for the target), that is a native forgery. This is not a proof of strong unforgeability after selective opening or of extraction from a real public capsule, and it does not turn hash security of concrete SHA into this oracle hybrid. If the native signature is already available via auxiliary input, the reference forgery premise does not hold. Related capsules, adaptive source-coin retention, and malicious setup have not been simulated. A direct public plaintext representation of A would invalidate the whole oracle-access analysis.

## 3. Try actual hash-only publication of the correlated evaluator

An obvious actual implementation chooses a fresh mask seed s and replaces T by H("pair-mask",s,f_x(w,b)) with output k bits. The required public evaluation is

    A(w,b) = H("pair-mask",s,f_x(w,b)) XOR b*K.

If s is public, one evaluation of branch 1 at ANY w yields K by XOR with its publicly computable mask. Even if no qualifying witness exists, the same attack works. If s and K are placed in the ordinary classical evaluator's program bytes, they are in the full public view; not returning them through an API does not hide them. If they are both retained private, A is not publicly implemented. This is not a low-degree interpolation issue; the attack is direct removal of the public mask at a single query.

Try splitting the implementation into two public mask generators T0 and T1, with A(w,b)=Tb(f_x(w,b)), seeking T0(y) XOR T1(y)=K for y in the set of valid collision images. If the relation is imposed on all y, a raw caller queries both generators on one arbitrary y and immediately obtains K, even on FALSE. If the two generators use independent public hash seeds, the XORs on two distinct valid collision images are independent uniform k-bit strings in the independent-domain random oracle model (for fixed inputs and independent seeds); they equal one another with probability 2^-k, not all-witness correctness. With an identical seed their difference is the public zero. Masking seed values by hash commitments does not supply public evaluation at the hidden seeds. A polynomial table of all valid collision images is not supplied by the verifier and would require enumerating potentially exponentially many full source certificates. Neither using public proof verification as a software check nor feeding a public collision image into a native hash signer turns that deliberate source collision into an ordinary native hash preimage. Native Bitcoin verification does not evaluate f_x.

The exact repair equation is a public serialized pair of functions, or a single coupled evaluator, with hidden common difference precisely on the authenticated full-source collision fibers, without exposing the mask table, private seed, or K. The oracle simulation in section 2 cannot be invoked on real public program descriptions unless their full joint public distribution is independently simulated, including all public correction material. Merely postulating an evaluator for the formula in section 2, a programmable oracle at future unknown source points, or a constrained PRF with that exact special correlation assumes the missing release operation. No such serialized evaluator was found. Do not implement a larger collision fixture, a hidden-period family, additional public seed masks or another independent-label correction table; the known projection/splice or direct-mask attacks would not be changed.

## 4. Handoff

The sparse full-source collision carrier has an explicit public algorithm and an ideal correlated-pair target with a precise query-model security check. The actual hash-only publication attempts fail; there is no actual Build_inc/Open_inc, exact native cancellation signature, full-public simulator or practical construction. The ideal target must not be promoted as a release primitive or a qualifying advance. Future work needs a genuinely different serialized realization and its joint simulator, not improvement of the ideal-oracle bound. No new Core claim or deployment claim. Preserve all three original independent OR grounds, strict source/claim binding and maturity (R316 only coverage), one-honest N-of-N setup distinct from challenge authority, R225 slot-global versus activation-specific native binding, correctness and DA before funding, timely enforceable inclusion and ordinary native Bitcoin signatures only. No source policy, production or schedule change. Preservation is not research progress.
