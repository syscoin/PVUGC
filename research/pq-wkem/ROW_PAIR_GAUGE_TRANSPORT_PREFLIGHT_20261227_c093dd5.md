# Independent row gauges and pair-indexed edge couplings — preflight

2026-12-27 UTC. Nonqualifying research note; start and immediately rechecked head c093dd52934d72c6d11d3ad47bfc64e08a31b746, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata and relevant substantive comments, head commit filename, and exact CYCLIC_GAUSSIAN_CONGRUENCE_PREFLIGHT_20261227_9f7f19b.md (blob 651081e125b6a6c2e462cf05cb03e66a49774d67). A targeted commit search "row pair gauge" returned no matches (not an exhaustive novelty claim). New note path absent at pinned head (404 NOT_FOUND). No external search, new Core claims, deployment claims, agents, or empirical tests.

## Selection before implementation

The missing operation remains a polynomial public encoding giving one frozen native cancellation capability from every original valid challenge, with a joint full-public simulator and extraction/security argument. The previous determinant carrier used an incidence gauge shared by all rows having the same bit, so a single unchanged incidence gave a public transport between other incidence gauges. Change that exact property: use independently sampled gauges even for occurrences of the SAME bit in different rows, and publish couplings indexed by BOTH adjacent factor rows, rather than by the bit. The old unchanged-gauge formula no longer holds. Test this repair before implementing; do not enlarge the field, vary ranks or run a synthetic fixture.

## Candidate classical algorithms

Let R_x be the bounded complete original verifier (all three independent OR grounds, source admission, context and maturity unchanged). Its bounded-degree binary factor graph has factor j with allowed tuples A_j and distinct incidence spaces for each edge e. This is a compiler input, not an implemented new source verifier. Work over an explicitly represented finite field F of sufficient bit length, polynomial d. All sampling can use capped rejection with negligible failure in the intended parameterization; the algebra below holds for every successful sample.

Choose secret dense K_j with invertible d by d blocks K_{j,ef}; let K be block diagonal over factors and E0 swap the two incidence spaces of each edge by I_d. S=det(I+K E0). For each row t of factor j and incidence e choose an independent uniform invertible d-square Z_{j,t,e}. Define Z_{j,t} to be their direct sum. Publish

    A_{j,t} = Z_{j,t} K_j Z_{j,t}^T.

For oriented edge e from j to k, and every pair of allowed rows t,u with matching bit on e, publish

    E_e(t,u) = Z_{j,t,e}^{-T} Z_{k,u,e}^{-1},

with the transpose for reverse direction. No coupling for incompatible pairs. All tables polynomial in bounded factor size and d; this is a real public table construction, not an ideal private evaluator. Publish mask M = sigma_cancel XOR ExpandHash(ctx, enc(S)), graph, tables, field and statement/context. The entropy and malicious setup of S would require separate arguments even if public recovery were hard.

A genuine ORIGINAL certificate yields accepting rows t_j. Form A as the direct sum of their published matrices and E using their published pair couplings. For Z the direct sum of all chosen row gauges,

    A = Z K Z^T,   Z^T E Z = E0,
    I + A E = Z (I + K E0) Z^{-1}.

Open computes S by ordinary determinant elimination and unmasks the same native capability. The polynomial-size cyclic evaluator is unchanged, while each row has independent gauge coordinates. In particular, equality of bits does NOT imply equality of Z and the previous fixed-incidence transport formula cannot be applied as written.

## Joint public view — pair-coupling transport replaces the missing reference

This repair inadvertently publishes enough information to reconstruct the gauge change.

First repeatedly remove a local row if it has no compatible remaining row at the other endpoint of any incident edge (ordinary arc consistency). All genuine accepting rows survive inductively; the process takes polynomial time. If an empty row set occurs, no accepting tuple selection exists, so the recovery below need not proceed. Otherwise every surviving row has a compatible neighbor on every edge.

Suppose rows t,t' of factor j agree at incidence a. After pruning, there is a surviving row u of the opposite endpoint k that is compatible with BOTH. Treat coupling matrices as oriented from j to k, transposing stored matrices if necessary. Their ratio satisfies

    E_a(t',u) E_a(t,u)^{-1}
      = Z_{j,t',a}^{-T} Z_{j,t,a}^T.

Therefore its inverse transpose is exactly

    T_a(t',t) = Z_{j,t',a} Z_{j,t,a}^{-1}.

This is not the old identity T_a=I; the full change is now derived from the two pair-indexed public matrices, without knowing any of the three gauges. For every other incidence e of j, use its published invertible cross block:

    T_e(t',t)
      = A_{j,t';ea} (T_a(t',t)^T)^{-1} A_{j,t;ea}^{-1}
      = Z_{j,t',e} Z_{j,t,e}^{-1}.

The equality follows by substituting A_{j,t;ea}=Z_{j,t,e} K_{j,ea} Z_{j,t,a}^T; the middle product Z_{j,t',a}^T (T_a^T)^{-1} Z_{j,t,a}^{-T} is I. For e=a the directly recovered T_a suffices. All inverses exist by construction.

Join two surviving rows at a factor if they share any bit. Along paths in this row graph, ordered products of the T_e telescope exactly. Thus for each connected factor choose a reference row t0 and, independently for each incidence e, choose any surviving target row t_e. Construct

    A^*_{j;ef} = T_e(t_e,t0) A_{j,t0;ef} T_f(t_f,t0)^T
               = Z_{j,t_e,e} K_{j,ef} Z_{j,t_f,f}^T.

The target rows need not be the same. In contrast to the previous carrier, even two target rows agreeing on a bit can have different gauges; the construction explicitly retains the chosen row identity at each incidence and chooses the edge coupling for that exact row pair. No assumption that row gauges are functions of bits is made.

For binary positive-degree factors the row graph is connected except when precisely two complementary tuples survive: a distinct third tuple shares at least one bit with each complement and connects them. A singleton is connected. Handle constant degree-zero factors directly. As before, solve the following relaxed affine system: each edge bit must be in both endpoints' surviving supports; a two-row complementary disconnected factor must select a common row, enforced by b_e XOR q_j = u_e for a fixed representative u. Connected factors impose no additional equation. This has a solution on every true instance, because an accepting trace satisfies it. It can also have a solution on false instances, but no assertion about all actual false source statements is made here.

At connected factors choose the independent rows t_e containing the relaxed edge bits and synthesize A^*_j as above. At disconnected factors use the selected actual row for every incidence. For each edge choose its published E_e(t_e,u_e) using the independently chosen exact row identifiers at the endpoints; it exists by their matching bit. Put Z^* equal to the direct sum of these independent row/incidence gauges. Then

    A^* = Z^* K (Z^*)^T,
    (Z^*)^T E Z^* = E0,
    det(I+A^* E) = det(I+K E0) = S.

Thus the public repair still recovers the same masked capability without solving the original relation. This is an exact analytic derivation, not a measured test or a representation-only extraction assumption. It works for independent row gauges, noncommuting blocks and cycles. On hard-TRUE instances the relaxed solver does not need a genuine challenge. The attack is against this candidate encoding, not against deployed Bitcoin/Syscoin or native hash signatures.

## Next selection gate

Reject before implementation. Do not retry this determinant family by adding independent occurrence gauges, larger fields or different invertible pair masks. The new pair-table entries themselves provide a common compatible neighbor as the reference. A future repair would have to change that operation, not merely hide the local gauge: e.g. an edge compatibility operation that does not reveal a usable cross-row relative coordinate map, while still supporting the exact common-value global evaluation on every original witness. Multiplying E_e(t,u) by independently chosen nonseparable matrices does not implement such an operation: the displayed similarity proof then fails unless the new global invariant is established separately. Do not assume that invariant or a private source evaluator. Seek a different carrier if no explicit global invariant and joint simulator are available.

No source scope or endpoint changes. Preserve the R316 coverage-only qualification, all three independent original challenge grounds, R225 slot-global versus activation-specific native message distinction, one-honest setup and erasure, capsule correctness and DA, full-public QPT and arbitrary hard-TRUE extraction/native forgery obligations. No qualifying advance, no ordinary PR comment, no disablement. This is an analytical repair and rejection, not a theorem ruling out hash-only WE generally.

Preservation: unique create-only research path. Connector create_file lacks expected-head CAS; checked actual branch/head immediately before write, no overwrite. Verify exact note content/blob and actual PR head afterward. Parent/tree verification depends on returned metadata; do not infer it.
