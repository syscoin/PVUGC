# Native Merkle-root graft as a source-dependent release — preflight, 2026-12-06

NONQUALIFYING. Static construction/repair attempt; no executable original WKEM, actual native signature, or QPT security theorem.

## Selection before implementation

Actual syscoin/PVUGC#1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start d4171ce8cd65b8a1b4aac93779f1d46fe7b8a21c. Read exact latest SOURCE_OR_TRANSCRIPT_SWITCH_PREFLIGHT_20261206_5fe1458.md (blob 0cddd8a833e9ef4e87f32344be6a3d4a1263678b), its predecessor SOURCE_CONTINUATION_COALESCENCE_PREFLIGHT_20261206_d293b5b.md and recent substantive comments including R225/R177/R176/R153. Narrow search for FORS returned an unrelated matrix-helper commit; not a novelty guarantee. No new Core claims, whole PR diff, web, external literature, or source modifications. Re-read unchanged head and checked unique destination absent (404).

Missing operation: witness-free classical-PPT serialized Build_inc(x,S) and public Open_inc(C,w)=S for every qualifying ORIGINAL certificate w, including arbitrary full-public FALSE/hard-TRUE recovery and accepted native forgery security. S is the same frozen safe capability. Closest attack R289 combines independently released labels from incompatible witnesses. Mathematical change: use a single native hash-tree authentication path with an ORIGINAL source commitment grafted into an internal node, instead of any local correction labels or proof-transcript switch. In the proposed mechanism the native checking key itself would authenticate the witness path; a splice between unequal path nodes should require a hash collision rather than merely a label from a different session. Determine whether this can be done for the existing ORIGINAL source commitments and the fixed native message/VK without programming a hash or assuming the source is a native key issuer. This is a preflight of an endpoint-coupled mechanism, not a change to the source verifier, cancellation policy, or signature requirements. No code if the graft equations fail.

## 1. Candidate, granting the surrounding native machinery

Write Hs_i for the actual source path node operation at level i (including its exact order and encoding), Hn_i for the native signature's addressed, domain-separated hash-tree node operation, and Fn for its leaf operation. We reason symbolically; these are not claims about exact deployed SHA/SLH parameters. The only native assumption is a hash-based tree signature of the type contemplated by the target. Even grant that every other part of a fixed-message native signature can be correctly precomputed by the builder; this is a relaxation for testing a necessary condition, not an implemented signing algorithm.

Suppose an original witness contains an authenticated source path with leaf Ls, siblings s_i and directions d_i. Write

    u_0 = Ls,
    u_(i+1) = Hs_i(d_i,u_i,s_i),
    u_k = R_s.

Try to graft R_s at a chosen node of the native signature tree, with a fixed upper path A, so that the native root is

    PK.root = Fold_n(A,R_s).

The capsule publishes the fixed parts and upper path, not the unknown native leaf opening. A legitimate opener supplies a native leaf secret a(w) and path B(w) such that

    Fold_n(B(w),Fn(a(w))) = R_s.

With exactly matching node/leaf functions and path positions, an ORIGINAL proof of an appropriate secret leaf in a *fixed* authenticated source root could in principle provide the lower path without encrypting it. Under this special premise the lower-path correctness is a direct composition of Merkle paths. It is not a construction of the real full bridge relation: no premise states that an ORIGINAL witness opens such a secret native leaf, that the source and native hash domains match, or that all qualifying witnesses authenticate through one such root/leaf. Nor does composing an authentication path provide the other native signing components or the same exact frozen signature bytes.

The proposed graft would avoid public local wire labels entirely. It must pass three tests before any native checker is worth implementing: exact domain/path translation, source relevance and future-root compatibility, and a fixed capability.

## 2. First missing operation: domain translation without secret or oracle programming

For the direct reuse B=(s_i,d_i), correctness of the path-level graft requires, at minimum, a native leaf value v_0=Fn(a(w)) and a resulting final v_k=R_s, where v_(i+1)=Hn_i(d_i,v_i,s_i). The equality u_i=v_i is preserved inductively only under appropriate equality of the node functions on the actual encodings (and a matching leaf). Ordinary hash collision/preimage resistance does not establish such equality between distinct domains.

Attempt a public level-wise translation: use an adapter T_i on a source node and generate native sibling t_i from the authenticated source edge, requiring

    Fn(a(w)) = T_0(Ls),
    Hn_i(d_i,T_i(u_i),t_i) = T_(i+1)(Hs_i(d_i,u_i,s_i)),
    T_k(R_s) = G_x,

where G_x is a fixed native node computed by Build from the public source commitment. Open can compute the left native parent for arbitrary chosen siblings, but that only computes a new value; the right side is the specific value needed to preserve the upper path. In particular, choosing t_i by hashing the source sibling does not establish this equation. Choosing T_(i+1) to return the left value requires the actual lower path, and no longer defines it as a function of the public source root alone. Defining T_i as a constant or setting the leaf from a public root could trivially meet a modified equation but removes the cryptographic requirement for source authentication unless a further guarded operation is supplied.

In a model of independently domain-separated random functions, a previously fixed independent target y for an addressed native node has per-fresh-classical-query match probability 2^(-n) for n-bit outputs. This observation is only about a fresh fixed target in that model; it is not a SHA hardness proof, a bound for adaptively correlated targets, or a QPT extraction theorem. We do not program native hashes to make the desired equations true. The candidate has no classical-PPT translation algorithm, and changing native hashing to match the source is not an available premise. This is already enough to reject direct grafting under the given constraints.

## 3. Repair attempt: graft at the root, not at the source leaf

To remove the domain mismatch, treat R_s as an opaque native node. Build can compute an upper root from R_s and chosen upper siblings without evaluating the source subtree in the native domain. But a native verifier that requires a lower path still requires a native preimage/path to that node. If it accepts R_s directly as a leaf input, and the upper path is public, the supposed source-derived input is public too. If the upper path is secret, the opener needs that path; ordinary knowledge of a source path to R_s gives no information about independently chosen upper siblings. This is a choice between public opening and an unconstructed guarded recovery, not a proof of impossibility of all adapters.

Now grant ideal domain compatibility to isolate the second obstruction. A fixed upper path defines a function U(r)=Fold_n(A,r) with the same orientations and addresses at every level. If r != r' and U(r)=U(r'), comparison of the two explicit evaluation paths finds the first level at which their distinct node values become equal; the hash inputs at that level differ in the child position, giving an actual collision. Thus a fixed upper path cannot coalesce distinct native nodes for different qualifying histories without a hash collision. This conclusion is deterministic given two explicit paths, not an extraction argument against arbitrary recovery.

The source relation intentionally permits competing histories, different authenticated witnesses, different evidence branches, and finite refutations. There is no requirement that all produce an opening to a single nonpublic leaf in a fixed preexisting commitment. The common public anchor, where applicable, is not such a leaf. A native graft to one fixed known root is not enough to establish every-witness correctness. A root per witness with varying upper paths would need a compact public, source-authenticated map from each witness to a path to the SAME native root; this reintroduces a nontrivial release operation rather than solving it. A pre-enumerated list of future roots or leaves is not classical PPT for the unrestricted original witness space. Also a proof of a source leaf's membership is not a proof of claim-relevant work, ancestry, maturity, or burn inconsistency. For example, whenever the fixed source root has an unrelated publicly available opening accepted by the proposed native leaf/path check, that opening is sufficient for native authorization even though it does not prove the ORIGINAL predicate. This is an exact conditional counterexample to replacing that predicate by membership, not an assertion that any particular on-chain source root or LC accepts such an opening.

## 4. Repair attempt: freeze the native signature; use a root-graft secret only as its wrapper key

Let the independent frozen capability be S, and publish D=S XOR H("wrap",ctx,K). The goal is now for a native/source graft to yield K, not to make a witness-dependent native signature. This avoids changing the signature bytes and leaves the native checking key fixed. If K is a public source node (the output of the path), D opens immediately. If K is a secret path/leaf value, Build must know or derive K to create D, and every qualifying original witness must recover that identical K. A graft with varying opening bytes a(w),B(w) does not supply this equality. Hashing the entire original witness or its leaf/path bytes gives a witness-dependent value, not the same key; a public correction for each possible opening is precisely the absent original-source correlation. If one instead defines K as a fixed canonical opening that every witness computes, the actual canonicalizing algorithm must be given and shown not to work without qualifying evidence. It is not a consequence of path authentication. Nor may one choose independent fresh commitments for K and call their openings source evidence.

The exact missing operation for a graft repair is therefore either a polynomial public hash-domain/path adapter that yields one hidden fixed capability from each ORIGINAL witness, while proving its security under arbitrary capsule inspection, or a distinct way to derive the same hidden fixed key from authenticated original evidence. Providing a native proof checker or an ideal node-lifting oracle is insufficient. Do not test larger Merkle trees, alternate native address encodings, or a synthetic identical-hash fixed preimage example as an advance.

## 5. Security and continuation

No joint simulator for the capsule, native keys/message, source commitments, retained source coins, auxiliary input, sibling capsules, selective openings, and malicious setup has been constructed. The displayed collision implication concerns explicit path pairs, not arbitrary QPT recovery or native forgery. A fixed-message verification key alone does not establish source dependence or same-message exact-signature recovery security. Preserve the R225 native activation-binding choice and one honest offline N-of-N participant, all-contributor opening, useful completeness, abort/correctness/DA before funding, and all three ORIGINAL OR grounds with actual qualified source depth (R316 is a coverage regression only). No new Core/version or deployment claims.

This iteration used static algebra and the listed GitHub reads only; no agent, executable checker, native signing test, or QROM experiment was run. No qualifying notification or ordinary PR comment. The public original-source release mechanism remains unconstructed.
