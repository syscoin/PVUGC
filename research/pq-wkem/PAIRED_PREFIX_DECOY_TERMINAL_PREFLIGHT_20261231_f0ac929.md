# Paired-prefix decoy terminal coupling — analytical preflight, 2026-12-31

Nonqualifying research note. PR #1 actual start f0ac9299378d04e6973878bd02899791bd0b39e9, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, head commit metadata, exact head note CHALLENGE_SWITCH_COUPLING_PREFLIGHT_20261231_132001a.md (blob a8756dcb3d2cea56b5b5e7d418a304b92385632e), and recent substantive discussion R225/R177/R176/R153. No source-code claim or change, external literature, agent invocation or test execution. No assertion of novelty over every archived iteration.

## Selection before implementation

The missing operation is the ORIGINAL-source-dependent public recovery of one fixed native cancellation capability for every qualifying BTC-work, authenticated burn-refutation, or qualified SYS history inconsistency/tag-fault certificate. Preserve the full predicate and its context. Closest recorded attack: R289's split-mask splice, and the preceding challenge-switch preflight's uncorrelated pad. Instead of separately obtaining reusable local labels or deriving an independent pad from a proof response, consider a *paired prefix machine* with joint state indexed by the entire original certificate prefix. The proposed change is a difference-of-two seeded tree evaluations with a common terminal correction, including decoy paths with unequal states that nevertheless cancel at rejecting terminals. Exact prefix-scoped state would remove the particular local split-mask splice, if implemented; polynomial setup and public evaluation are not yet established. We must not expose a test for viable accepting prefixes. Test the terminal decoy repair before implementing traversal or allocating a full witness tree.

## Proposed serialized construction and the simulator obligation

Let x be the entire bound claim (not a simplified source relation), R_x(w) the original three-branch predicate on injectively encoded fixed-length padded certificates w (including a canonical length field). Let lambda be the mask length. For this candidate only, let H(context,s) be a domain-separated random function into lambda bits. A real hash implementation would require an independent argument. Build picks independent uniform pad K and publishes D=sigma XOR X(context,K), with X an independent payload-length random function, plus paired root states, prefix traversal correction material T, and a single lambda-bit terminal correction c. The intended prefix evaluator uses both seeded states jointly and deterministic transitions on the next certificate bit. For a complete w let the two terminal states be (s_0,t_0),(s_1,t_1), where s_i are lambda-bit seeds and t_i control bits. Open computes

    b = t_0 XOR t_1
    Y(w) = H(context,s_0) XOR H(context,s_1) XOR (b*c)
    return D XOR X(context,Y(w)).

Here b*c is zero or c. The strong candidate correctness invariant is Y(w)=K for every R_x(w)=1, and Y(w)=0 for every R_x(w)=0. This latter exact-zero choice is a construction choice, not an original requirement. The ordinary payload check cannot substitute for that invariant. In particular, simply computing R_x publicly and then selecting a public K is not acceptable. A FALSE simulator must simulate both root keys, T, c, D, the native checking data, and correlated source/sibling views jointly, with no accessible K. A single-key pseudorandomness theorem would not imply this.

A standard point-style synchronization invariant would be that two public states coincide iff no accepting certificate extends their prefix. Given both roots this is a public prefix-viability test: on a TRUE statement, choose a child with unequal states recursively and get a complete original witness in at most twice its bit length evaluations, without the source work or auxiliary knowledge assumed hard. This is not a FALSE confidentiality counterexample by itself; it is incompatible with a hard-TRUE distribution on which that efficient witness search is hard. In addition, setup does not know a specific accepting point and needs every accepting certificate, not one point. Do not use a point-function key generator with a guessed witness.

The proposed repair is to allow unequal paired states on dead branches and make their outputs cancel *only at the terminal*. In particular, independent decoy terminal seed pairs with b=1 would hide the above equality test without exposing a source witness. The next check grants the strongest convenient traversal and isolates whether this specific terminal rule can maintain those decoys while producing one K. It does not assume a private evaluator as a solution.

## Joint terminal coupling check (classical Build/Open preflight)

Fix one context. Write h_s=H(context,s). Condition on no two queried distinct seeds having equal outputs and no four distinct queried seeds having XOR of outputs equal to zero. For a total Q distinct terminal-domain queries, even adaptively selected by classical algorithms, the bad-event probability is bounded by

    [binom(Q,2)+binom(Q,4)] / 2^lambda.

Reason: each fresh distinct oracle input has a uniform output independent of the earlier query transcript; charge a bad equation to its last fresh query. Include queries of Build and any polynomial collection of complete paths opened in the check; explicitly evaluate both terminal seeds even if the evaluation had not previously queried them. This is an ideal-function classical bound, not a concrete SHA or QPT theorem. It allows Build to select c and seeds *after* seeing hash outputs; no independence of c is used. No exponential union over all leaves is claimed.

On the good event, the XOR h_a XOR h_b for a != b uniquely identifies the unordered pair {a,b} among the queried distinct seed pairs. Indeed, two pairs with one common seed would imply an output collision; disjoint pairs would imply the four-output bad event.

For a rejecting terminal with b=0, exact zero forces s_0=s_1. For b=1, exact zero implies h_s0 XOR h_s1=c. If c=0, again s_0=s_1. If c!=0, every rejecting terminal with b=1 has the *same unordered seed pair*, among all paths examined. Thus the intended independently randomized unequal rejecting terminal decoys cannot be generated by selecting fresh seeds and a common correction, even adaptively. If two examined rejecting paths have distinct unordered decoy pairs and b=1, either exact-zero completeness fails or the bad event occurs.

For accepting terminals the corresponding equation is h_s0 XOR h_s1=K when b=0, or K XOR c when b=1. If the right side is nonzero, the same uniqueness implication holds within that class; if zero, equal seeds suffice. So the repair can only employ a shared terminal pair per nonzero class, not independent fresh pairs and a single correction. This is a joint property of the terminal evaluation distribution, not a restriction on an adversary to provide a representation. It does NOT establish arbitrary-recovery security or insecurity of a more general construction.

## Attempted repair after the check

One could deliberately reuse the same unordered decoy pair at every rejecting b=1 terminal and use a distinct pair for accepting terminals (or use equal seeds for one class). This avoids the random-function bad event without requiring equal states at intermediate dead prefixes. But it creates the precise new Build obligation: generate a polynomial-size public paired traversal T that maps *all* future ORIGINAL certificates to the appropriate terminal pair, yet gives no direct access to the accepting pair via public T, either alone or jointly with all decoys and other capsules. Merely encrypting the accepting pair with a local accept label fails to explain its derivation from the full source prefix, and the old splice applies if that label is assembled across different paths. Publishing that pair or its XOR as an unconditional correction trivially exposes the pad. A full per-prefix tree of independent transition encryptions could enforce occurrence scope but has exponential worst-case size. A polynomial-size table over merged verifier states whose entries are all traversable is not an independently justified hidden transition representation. No candidate T or joint simulator is supplied by these terminal equations.

Alternatively permit a variable c(w) to support distinct pairs. Its required exact relation is

    c(w) = h_s0(w) XOR h_s1(w) XOR (R_x(w)*K)   for b=1.

Computing the rejecting portion from the public hashes is easy; computing the accepting portion without exposing K is exactly the missing release operation. A correction keyed only by an optional verifier decision does not solve it. Do not implement larger fixtures, more seed bits, a new coefficient basis or test decoy counts in the absence of this operation. An alternative that abandons exact-zero rejection or the one-global-correction form is not ruled out by this check; it needs its own actual serialized construction and simulator.

## Handoff

Reject the independent unequal-terminal-decoy variant before implementation. Preserve the deliberate-shared-terminal-pair idea only as a precise open traversal-design obligation, not as a constructed evaluator. This preflight concerns a specific difference-of-two hash-tree proposal and a classical completeness obstruction; it is not a general impossibility theorem. No qualifying advance or security correction. R289/R303/R327 and R316's corrected coverage-only status, R225 slot-global versus activation-specific endpoint, genuine source admission, all three original OR grounds, malicious setup and joint full-public QPT extraction/forgery obligations remain unchanged. No ordinary PR comment or notification.
