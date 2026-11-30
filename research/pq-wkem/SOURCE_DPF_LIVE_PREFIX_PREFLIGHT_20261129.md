# Original-source two-seed live-prefix release preflight — 2026-11-29

Nonqualifying construction/repair iteration; no completed WKEM or deployment claim.

## Selection and provenance

Read actual PVUGC PR #1 metadata (open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 0d35c81f74823700a26899553c12ac9434912e40), recent substantive discussion R153/R176/R177/R225, exact head SOURCE_FUNCTION_AUTHENTICATION_PREFLIGHT_20261129.md (blob dd1e682289ae983b0fc7b0c1537a1ceb4b2413a0), and exact SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md, SOURCE_STREAMING_REACHABILITY_TRANSPORT_PREFLIGHT_20261129.md and SOURCE_GLOBAL_RECONCILIATION_PREFLIGHT_20261129.md at start. Proposed new path returned NOT_FOUND/404; recheck head before preserving. No web, external literature, other repo, new Core source claim, subagents, or executed cryptographic tests. Static algebraic preflight only.

Missing operation: a classical-PPT offline Build(x,sigma_cancel) and public Open(C,w) for every qualifying ORIGINAL certificate, returning the same frozen safe capability, with arbitrary QPT full-public recovery and forgery security. V(x,w) remains the complete original three-ground OR verifier, including actual source authentication, relevance, maturity, claim and endpoint scope. Pad its canonical evidence encoding to a fixed polynomial length n without changing V.

Mathematical change: investigate a distributed-point-function-style **two-seed paired prefix traversal** generalized to the entire original accepting language. There are no independently available wire labels or per-transition hidden coefficient evaluations. Both seed trajectories are evaluated on the identical complete input w; equal paired states remain equal forever. This is intended to avoid the closest independent-label splice by using whole-prefix state rather than independently authenticated occurrences. Unlike the previous materialized complete configuration graph, a seed tree can be traversed at cost polynomial in n and seed length without listing its nodes. The issue is whether its short shared correction words can be generated offline for V, and whether the two keys together reveal the frozen terminal capability. These are the tests before any implementation, not an invocation of FSS as an assumed release primitive.

## 1. Explicit paired-seed equations

Let s_j be a lambda-bit seed and t_j a bit, for j in {0,1}. Define a domain-separated hash expansion G(s,b)=(g(s,b),h(s,b)) for branch bit b, giving a lambda-bit seed and one flag bit. Fix a common public correction word at each level i, CW_i=(c_i,d_i,0,d_i,1), where c_i is a lambda-bit word and d_i,b is a flag. In pseudocode, with t_j the OLD flag:

    (a_j,b_j) = G(s_j, w_i)
    s'_j = a_j XOR (t_j * c_i)
    t'_j = b_j XOR (t_j * d_i,w_i)

Multiplication by a bit is conditional XOR, not field interpolation. Equal (s_0,t_0)=(s_1,t_1) stays equal under every subsequent input because both trajectories use exactly the same update. Build samples two initial seed/flag pairs (initial flags differ), a terminal correction word Z and a payload E=sigma_cancel XOR XOF(ctx,K), where K is a fixed fresh lambda-bit key. Both initial pairs and all CW_i and Z must be serialized publicly. Use a separately domain-separated terminal hash J and output

    F(w) = J(s_0(w)) XOR J(s_1(w)) XOR ((t_0(w) XOR t_1(w)) * Z).

This is a concrete evaluation algorithm using only public hashes and corrections. The intended F(w) is K on V(x,w)=1, zero otherwise. A well-formed capsule with these equations would let every qualifying witness unmask E. A public validity or native signature check after computing F is not the gate. The proposed Build must actually compute the corrections without future witnesses; sampling arbitrary corrections is not correctness. Even exact function evaluation alone would not prove arbitrary-recovery security with both root keys public.

For an ordinary single designated point known to the builder, one can choose correction words along its path: at each active parent make the other branch equal and retain unequal flags on the point path. At the final known leaf with flag XOR one, set Z=K XOR J(s_0) XOR J(s_1). That is not the current problem: V can have many distinct future witnesses, unknown to Build. We do not replace V by a known designated point.

## 2. Exact test of the shared correction construction

At a parent with t_0 XOR t_1=1 define

    Delta_b = g(s_0,b) XOR g(s_1,b)
    delta_b = h(s_0,b) XOR h(s_1,b).

The child seed difference is Delta_b XOR c_i and the flag difference is delta_b XOR d_i,b. Thus an equal/dead child necessarily requires c_i=Delta_b and d_i,b=delta_b. Retaining one live child and killing its sibling is feasible at one known active parent. But killing both children of that parent with a common c_i requires Delta_0=Delta_1. At distinct live parents p,p' where branch b and b' must be killed, the same word requires Delta_(p,b)=Delta_(p',b'). Separate c_i,0 and c_i,1 would only avoid the within-parent constraint; multiple killed branches with the same bit at distinct prefixes still impose it.

In an independent-oracle diagnostic, condition on four distinct, not-yet-queried hash-expansion inputs for the two killed branches and on their seed/branch names, fixed before those outputs. The corresponding two seed differences are independent uniform lambda-bit words, so the equality probability is 2^-lambda. This is not a bound for arbitrary adaptively selected parent pairs or concrete SHA. In particular a builder might arrange shared/repeated seed names; the probability statement explicitly excludes that case. It is an exact algebraic compatibility requirement for this shared-word Build, not an impossibility of arbitrary tree encodings.

If seed/flag inequality is strengthened to mean **this prefix has at least one accepting original continuation**, then the full-public security issue is more immediate and independent of that hash diagnostic. Given both public root keys, compute both next state pairs at every step and select an unequal child. Under the strengthened invariant and existence of a true input, at least one exists. After n steps the resulting w is an accepting ORIGINAL encoding by the invariant. This takes at most 2n paired transitions and n-bit storage for w, and works even on an implicit tree of exponential width. Thus exact visible prefix liveness provides a public witness-search algorithm, not a mechanism for source-witness hardness. The invariant is only a proposed construction property, not a property asserted for the actual source relation or for arbitrary DPF keys. Such a search would actually produce a witness, so it is not by itself an unauthorized-recovery attack under an extraction-style definition; rather it destroys the intended hard-TRUE protection in any setting where no public PPT search exists. No need to materialize the tree or run a fixture.

## 3. Attempted repair: retain dead prefixes until a whole-input terminal check

Do not reveal exact prefix liveness. Allow both states to remain unequal for rejecting prefixes until the entire canonical w is supplied; the final source verification then decides whether to collapse the pair. This genuinely removes the greedy-prefix-search argument. It also avoids requiring offline knowledge of which prefixes have no extension.

Try computing prefix-specific correction words publicly from the two seed states and the original transition. Given t_0 XOR t_1=1, c(p,b)=Delta_b and d(p,b)=delta_b collapse the pair on demand. At the terminal one can compute V(x,w) in public and use those corrections on rejects. This produces zero on rejecting inputs without a precomputed exponential set of rows. But a surviving pair on accept does not yet reveal the SAME K. If its final flags differ, the original output rule requires

    Z = K XOR J(s_0(w)) XOR J(s_1(w))

for every accepting w. With a single setup word Z, all accepting pairs must therefore have the same terminal hash XOR. As a diagnostic, for two accepting witnesses whose four terminal seed hash inputs are distinct and fresh relative to the classical setup and preterminal traversal transcript (J has its own domain), the two XORs are independent uniform words. Conditional on that transcript and on setup's fixed Z,K, the probability that both XORs match K XOR Z is 2^(-2 lambda). If one output pair is already programmed/known, the independent fresh second pair satisfies it with probability 2^-lambda. These are conditional correctness tests, not QPT hash security claims. Deliberately correlating terminal pairs can invalidate the freshness assumption; the required correlation is what Build must construct.

Could instead publish a function Z(w), calculated at evaluation time. Exact correctness now requires an executable rule yielding K XOR J(s_0(w)) XOR J(s_1(w)) on every qualifying w, even though K was chosen offline and is not otherwise public. The honest evaluator can calculate both J values and V, but neither gives this missing correction. A dealer-side PRF seed that computes the correction is not a public evaluator unless its public release capability is actually implemented and secure. Revealing K in a program branch conditioned on V is an honest-code check, not cryptographic hiding. A different proposal that uses separate Z_w per accepted leaf can be correct for an explicitly enumerated set, but setup does not know that set and it may be exponentially large. No per-witness encryption or point-function list is a practical repair.

One might preserve a common secret invariant I(s_0,s_1)=K throughout accepted trajectories instead of using the terminal hash XOR. If I is publicly computable at the root, the two public keys expose K immediately. The constructive requirement for an alternative invariant is therefore more specific: an executable prefix transition with a jointly simulatable public encoding, whose terminal invariant is publicly extractable only on ORIGINAL accepted paths, not at the initial pair or arbitrary mixed states. A hidden seed evaluator or an assumption that a public FSS key pair is opaque except for black-box evaluation grants this very missing property. Ordinary one-key FSS privacy concerns one marginal distribution, not the full view with both keys. No such terminal invariant is constructed here.

## 4. Handoff

The candidate does not use local garbled-wire labels. The shared-word construction fails its general accepting-language correction equations; exposing exact live-prefix information instead makes witness search easy. Delayed whole-input collapse solves the rejecting-output side of the greedy-search issue but leaves the accepting common-value terminal correction unimplemented. Do not expand a point list, vary the hash placement, increase seed length, or run a larger seed-tree fixture. A future direction must specify a different public correlated transition or terminal normalization jointly with its full-public simulator. Security must cover arbitrary QPT access to both seed states/keys, retained source coins, context, sibling capsules, native VK and exact-versus-same-message forgery; one-key marginal pseudorandomness or a proof for honest traversal is inadequate. No generic impossibility is inferred. The explicit repair is not a complete Build/Open, does not claim a practical bridge or native signature, and is not a qualifying update.

Original source admission, three independent OR branches, R316 coverage-only correction, R225 native endpoint binding, malicious setup/erasure and network obligations remain unchanged. No ordinary PR comment.
