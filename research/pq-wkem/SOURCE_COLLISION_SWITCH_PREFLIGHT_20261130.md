# Original-source collision switch and capability transfer — 2026-11-30

Nonqualifying static construction/repair iteration. No bridge WKEM, consensus finding, deployment recommendation, or user notification.

## Selection

Actual syscoin/PVUGC PR #1 is open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Start 1112f4f40d272c1b102710cee7a07a7ad3ed2cfc. Read recent substantive discussion R176/R177/R225 and exact start-head SOURCE_COMMITTED_VECTOR_OT_PREFLIGHT_20261130.md (blob f88664179b52f0ffdcf4f6f9b5b1456669c85047), SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md and SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md. Rechecked unchanged head; this new path returned NOT_FOUND/404. No web, external literature, other repository, new Core fact, subagent, or executed cryptographic fixture.

The missing operation remains offline classical-PPT Build(x,sigma_cancel) and public Open(C,w) for every qualifying ORIGINAL certificate, returning the same precommitted capability, with full-public QPT recovery and forgery security. V(x,w) denotes the entire original three-ground OR verifier with authentic and relevant evidence, claim scope and required maturity.

Mathematical change: try a **whole-certificate collision switch**, rather than transferring individual labels, computing a private polynomial evaluation, or changing the challenge of an ordinary OR proof. A real accepted certificate can produce a collision at a builder-selected image without finding a second preimage of the underlying hash. The proposed release would make that collision serve as a second opening of a secret-bearing capsule. Since the switch takes a complete original certificate, the closest independent-label splice attack has no individual labels to combine. That is not yet evidence for payload secrecy; the release map itself must be constructed and simulated. Test that map before implementing.

## 1. Explicit switch

Use canonical injective encodings of inputs and a domain-separated hash H to lambda bits. Define an instance-dependent public function F_x with two typed modes:

    F_x(0,r)   = H(ctx,0,r)
    F_x(1,w,y) = y                      if V(x,w)=1
               = H(ctx,1,w,y)            otherwise

where y is lambda bits and the type-1 certificate is polynomially bounded. All parameters and V are public. Malformed inputs reject rather than silently alias distinct encodings.

Given any setup image y=H(ctx,0,r) and any qualifying original w, the two inputs (0,r) and (1,w,y) collide. If r is public, opening the switch is a classical PPT operation. This does not require the source certificate to contain the preimage of a fixed hash.

For an arbitrary collision-finding QPT algorithm on distinct canonical inputs, inspect the two actual output inputs. If either is type 1 with V(x,w)=1, output that ORIGINAL certificate. Otherwise both evaluations are H at distinct canonical domain-separated strings; output those strings as an H collision. This is a straight-line implication about the adversary's final output, not extraction from its representation or quantum query transcript. False-instance collision resistance and hard-TRUE collision search reduce to the respective certificate search/collision game, with whatever auxiliary correlations those games actually permit. No programmed-QROM or native unforgeability conclusion follows. In particular the reduction is not a proof of the actual source relation's search hardness.

This gives a target-programmable public collision *predicate*, not a key-release mechanism. It does not implement Open of the requested capsule.

## 2. Attempted capability transport through the second opening

Sample r and K, choose y=H(ctx,0,r), and serialize y, E=sigma_cancel XOR XOF(ctx,K), together with auxiliary switch data. The hope is that changing the opening from (0,r) to (1,w,y) enables recovery of K.

Try making the collision a commitment to a shared masking value: use K=J(ctx,y) for a separately domain-separated public hash J. This normalizes to the same K for every valid w, and indeed works for all certificates, but K is computable before a certificate exists. Reject before implementation.

Repair: use an opening-specific hash instead, K=J(ctx,0,r). There are two cases.

* If r is serialized, the attacker computes K without any collision.
* If r is hidden, (1,w,y) is only another input to F_x with the same image. It need not be a preimage of H at all, and provides no algorithm for obtaining r or J(ctx,0,r). In the separate independent-oracle diagnostic, for fixed fresh ordinary-opening hash input not queried by the builder's public-data sampler or the opener, its J value is uniform conditional on the other queried outputs. This is a conditional correctness check for the proposed evaluation, not an arbitrary-QPT bound on attacks against a full capsule containing E. In particular Build itself may query J at the hidden r when constructing E; the diagnostic concerns the absence of that value from public opener computations, not the entire setup transcript.

Try a public correction T for the second opening, with
    K = T XOR J(ctx,1,w,y).
If Build can normalize one known valid w, another valid w' with a distinct fresh J input requires exactly the same J value. With fixed T,K and independently uniform fresh J output this holds with probability 2^-lambda. This calculation is only for fixed fresh inputs, not for arbitrary adaptively correlated witnesses. Replacing T by a public function of w that cancels the J term simply requires that function to provide K; an honest-code branch that returns a stored K on V=1 exposes K in the public bytes. Thus a programmable collision image eliminates the need for a common source preimage, but does not normalize a hidden opening-dependent key across all original certificates.

There is an important distinction from a normal chameleon commitment: the second opening here is a certificate and an image, not a new preimage under the ordinary hash mode. Extracting the hidden ordinary opening from this pair is not a property of collision resistance. A collision of F_x does not give a collision of H when the source mode accepts. Treating those two collisions as interchangeable would be an invalid reduction.

## 3. Exact next equation

A different collision-switch construction would need an actual public **secret-bearing equivocation decoder** D, with serialized auxiliary data A generated before the future witnesses exist, satisfying

    D(A,y,w) = K  for all V(x,w)=1.

Unlike the switch F_x, D must depend on the preselected K through A; the source collision alone is independent of K. An independently justified decoder might exploit additional structure in the source commitments, but none follows from the switch or ordinary hash commitment. Do not assume a trapdoor chameleon-hash algebra, a secret evaluator, or a proof that changes a commitment opening while implicitly supplying K. The entire A,y,E, native VK/message, context, original source data, auxiliary inputs and sibling capsules must be secure jointly. An arbitrary successful key recovery need not provide a collision of F_x, so the straight-line reduction in section 1 cannot simply be reused as a recovery theorem.

No fixture was executed because these concrete mask choices fail their equations. No generic impossibility claim or replacement challenge relation. The construction is a diagnostic attempt at using original evidence for a target-independent switch, not a standalone verifier milestone or an advance that closes the required release. Do not expand it into more collision domains or test counts without a different secret-bearing decoder. R316 coverage-only correction, R225 native endpoint binding, original three-ground source policy, setup/erasure, deadline and network obligations remain unchanged. No ordinary PR comment.
