# Original-source function authentication preflight — 2026-11-29

Nonqualifying construction/repair iteration. No completed WKEM or deployment claim.

## Selection and provenance

Read actual PVUGC PR #1 metadata (open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 3096e994d20f1816665fcc9873d568bab41f8342), recent substantive discussion R153/R176/R177/R225, exact head SOURCE_GLOBAL_RECONCILIATION_PREFLIGHT_20261129.md (blob 3c9d06c227f2df60ef7c42bed43c3707848e0156), SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md, SOURCE_SUPPORT_TRANSPORT_PREFLIGHT_20261129.md, SOURCE_STREAMING_REACHABILITY_TRANSPORT_PREFLIGHT_20261129.md and SOURCE_RANGE_PULLBACK_PREFLIGHT_20261129.md, at start. Rechecked head unchanged; new path NOT_FOUND/404. No web, external literature, other repository, new Core claim, subagents, or executed cryptographic tests.

Missing operation: generate a frozen native cancellation capability in offline classical PPT Build, then permit every qualifying ORIGINAL witness to recover it through public Open, with arbitrary QPT recovery/native-forgery security in the full view. Keep V(x,w) as the entire original three-ground OR relation, actual source admission, maturity, relevance and full claim/graph binding.

Mathematical change: examine function-authenticated evaluation with a **canonical secret-bearing terminal authenticator**, instead of per-wire independently released labels or correction entries. Use a global original input as the authenticated data set and one exact function identifier for V. The closest splice attack would not apply to a proof object that is required to contain a single complete w and proves every operation on that same w. The question is whether the authentication mechanism itself can supply a single hidden terminal value, not whether honest software can check the proof. Test the actual evaluation and simulator before implementing; no new assumed functional-signature primitive.

## 1. Proof-carrying function tags

Fix a canonical fixed-length encoding of w of length n (including lengths and padding); let f identify the precise bounded computation of V, and let ctx bind x, the claim, capsule ID and native VK/message. Attempt an independent hash-based authentication keypair (sk_A,pk_A), with the following classical setup:

    for i in 1..n, b in {0,1}:
        a[i,b] = Sign_A(sk_A, encode(ctx,"input",i,b))
    t = Sign_A(sk_A, encode(ctx,"terminal",f,1); fixed chosen coins)
    E = sigma_cancel XOR XOF_payload(ctx,t)

Publish pk_A, all a[i,b], E, the exact computation f and public format. Never publish t or sk_A. Input and terminal messages use disjoint domains. The authentication key is independent of the native cancellation key.

An explicit proof-carrying evaluation on any w produces

    P(w) = (w, (a[i,w_i])_i, deterministic complete V trace on (x,w)).

The proof verifier recomputes w's canonical encoding and the trace, verifies the selected input authentication signatures and requires final V=1. This may be inefficient in absolute terms but polynomial in the bounded verifier; it grants no extra source admission. A valid proof contains an original witness and has global consistency by direct checking, not a representation-extraction assumption. Different witnesses need not give identical proofs. No ordinary proof verification computes the secret t. In particular ordinary hash-based signatures on the input messages do not homomorphically generate a signature on the different terminal message. If an evaluation algorithm using only these published input signatures could do so on any valid w, a straight-line fresh-message forgery reduction would generate an independently sampleable valid (x,w), request just the input signatures, invoke that algorithm and output its terminal signature. This observation assumes that E and any additional secret-dependent evaluation material are not needed for that particular attempted algorithm. It does not rule out an encoding that supplies essential new correlated material. Fresh-message EUF here concerns the independent authentication key, not same-message native cancellation security.

The attempted repair is to make P itself the authenticator, avoiding the need to sign a new message. For the exact payload equation this needs a common hidden value derived from P:

    Normalize(ctx, P(w), public capsule data) = t*     for every V(x,w)=1.

Ordinary proof authentication gives a validity bit, not this value. For example t*=H(ctx,f,1,pk_A) is computable without P; requiring P first is only an honest-code if-check. A proof-dependent t(w)=H(ctx,P(w)) distinguishes different canonical original inputs, but no single precommitted E masked under one t(w) opens with all the others. In an independent-oracle diagnostic, two distinct proofs not queried by setup have independent t values; the builder cannot predict either. This is not a claim about concrete SHA or about all possible correlated normalization rules.

## 2. Attempted concrete tag evaluation by authenticated preprocessing

One way to make an output tag canonical would be to define authenticated wire values over a field F of size at least 2, with a fixed secret authentication slope alpha and independent secret offsets r_l for each wire l:

    tag_l(b) = r_l + alpha*b.
    t* = tag_out(1).

This is a proposed exact MAC relation, not a cryptographic assumption. For one fixed input l the two public tag values give alpha = tag_l(1)-tag_l(0), and r_l=tag_l(0). Using independent slopes per wire still reveals each slope at any input where both tokens are published. For additive gates, publishing offset corrections to canonicalize independently authenticated values does not impose the original-source trace on raw tag use. Multiplication with public Beaver-style preprocessing requires source-dependent authenticated differences; merely opening all shares or making the honest evaluator verify a MAC adds no secret enforcement to a raw public evaluation. The known additive/private-coefficient and independent-label regressions are therefore applicable to this repair; reject it before implementing or changing degree/basis/parameters.

A nonlinear candidate sets tag_l(b)=H(tag-key_l,ctx,l,b), avoiding recovery of the key by subtraction. For a binary gate g with inputs u,v, the direct hash transfer H(ctx,g,tag_u(a),tag_v(b)) generally differs across input pairs yielding the same bit. For example an AND gate has three distinct pairs with output zero. If the hash inputs are distinct and independently unqueried, their outputs collide with probability 2^-lambda for a pair in the ideal independent-oracle experiment. A forward hash rule therefore does not canonicalize output tags. The conventional correction entry

    D[g,a,b] = tag_g(g(a,b)) XOR H(ctx,g,tag_u(a),tag_v(b))

does canonicalize, but with public access to both tags for each input it reintroduces exactly the independently traversable gate rows from the earlier splice regression. It is not an authentication repair. Do not build a larger garbled fixture.

A data-set identity d=H(ctx,w) would change tag names to (d,l,b), and the full proof P would authenticate d by revealing its complete w. The hoped-for property is that evaluation under one d cannot use any tokens from another d, and that the only admissible input tags under d are the canonical coordinates of w. This is materially different from using one common identifier for all possible assignments. However, for unknown future d the builder cannot just publish all independently keyed per-data-set input tags and gate corrections. A public signing/authentication key that is restricted to genuine coordinates of d needs an actual constrained signing algorithm and security proof; giving the full key away permits arbitrary tags. More importantly, even if such input authentication were granted, the canonical terminal tag for all d must still be the SAME t*. The source proof alone provides no transformation from a dataset-specific accepting tag to t*. Hashing d into an ordinary precheck is not such a transform. Merkle proofs of input membership with root d merely validate public data and have no dealer secret. Replacing proof-carrying tags with unique function-level tags is the missing cryptographic operation, not an established property of hash-based signatures.

## 3. Exact security target for this direction

An actual construction would need a serialized EvalTag(C,w) yielding one tag t* generated by Build, for EVERY original w, where arbitrary raw computation of t* (or accepted native forgery) without a qualifying ORIGINAL certificate is reduced to a justified independent QPT break. The tag must itself be secret-bearing; a proof of its provenance appended after raw computation is insufficient. Even conventional homomorphic authentication unforgeability for a fixed data set would not suffice: the builder must support many possible data sets and both input values, and ordinary correctness of derivation from signed inputs does not extract a global w from an arbitrary canonical terminal tag. The terminal tag cannot just be defined as a primitive whose security already promises the desired source-dependent common-value release. The joint simulator must include all terminal-payload correlations, input authentication tokens, source commitments and retained coins, native checking keys and related capsules. None of the explicit repairs provides that simulator or the recovery-to-original-certificate reduction.

Handoff: proof-carrying evaluation is globally checkable and variable per witness, while canonical tags need a cryptographically enforced cross-dataset normalization. The precise missing step is that normalization, with an executable public hash-only algorithm and an arbitrary-recovery theorem; standard signature verification, authenticated arithmetic, hash-gate corrections and function IDs do not supply it. Do not repeat affine MAC variants, independent gate tag tables, proof-hash masks or identifier-only binding. No general impossibility of computational hash-only WKEM is inferred.

No original-source Build/Open, native cancellation signature, QPT proof, or qualifying result. R316 coverage-only interpretation, R225 slot/native binding, malicious setup, erasure, source maturity and network conditions unchanged. No ordinary PR comment.
