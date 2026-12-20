# Nonlinear polynomial automorphism gauges: whole-state walk release preflight

2026-12-20. Bounded analytic construction/repair iteration; NOT a qualifying advance.

Continuity: actual syscoin/PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 582777021e87cbef5fd470b133bd563234dcb213. Read actual metadata, substantive discussion including R176/R177/R225, latest commit filename, exact head note NONLINEAR_WALK_GAUGE_PREFLIGHT_20261220_56bca1b.md (blob 61d3ceeb3f738127748b9f92fd3cac6fafda9c8a), and exact-version residual-state, fresh-proof coupling and hidden-challenge-index notes. New path checked absent at start (404), PR head reread unchanged. Single new-file contents API (no expected-head parameter available on that operation); no replacement, force push or ordinary comment. No external search/literature, Core factual claim, agent or executed prototype/checker. The derivation below is analytic, not a concrete SHA or QPT theorem.

## Selection before implementation

Missing operation: a serialized public release of a single fixed native capability for every qualifying ORIGINAL witness, with global witness consistency and full-public arbitrary-attacker security. Preserve the stipulated R_x(w), all three independently sufficient OR grounds, actual source admission, claim/window/maturity, typing, relevance and exact native context. Grant a witness-preserving PPT reduction of the bounded complete original verifier to directed Hamiltonian path with prescribed endpoints a,t, decoding every Hamiltonian path to a complete original certificate. This is a candidate complexity reduction, not a source compiler implemented or inspected here.

The last affine-gauge nonlinear live/count walk was rejected using an exposed constant live direction and an affine count quotient. Try a genuinely nonlinear polynomial AUTOMORPHISM as each local gauge, not a different affine basis. The output live direction can vary with the input; the hidden count quotient need not be affine; individual coordinate tokens are absent; public linear combinations of whole encoded states do not respect the visit-count or live conditions. The previous derivative/affine-quotient attack does not apply unchanged. Choose a fixed constant D>=2 and gauges with BOTH forward and inverse polynomial degrees <=D, e.g. compositions of boundedly many triangular polynomial shears and affine maps. This permits a polynomial serialized dense transition without an unconstructed secret evaluator. Preflight the new nonlinear encoding jointly with its proposed release before implementing or tuning any fixture.

## Actual candidate algorithms

Let graph have N vertices, a != t. Remove all edges entering a and leaving t, which cannot occur in an a-to-t Hamiltonian path. Omit a from visit counts; it is fixed as the initial vertex and cannot recur. Use F_p with p>max(N+1,2D^3+1) and polynomial-bit prime representation. Field arithmetic here is elementary; no discrete-log or group hardness assumption. Hidden state z=(b,l) in F_p^N consists of N-1 visit counts for vertices other than a, and one live coordinate. Initial state (0,1). On an edge entering v, use

    f_v(b,l)=(b+e_v, l*(1-b_v)).

The hidden target at the final layer is z*=(ones,1). Every N-vertex Hamiltonian path from a to t reaches it; every repeated vertex kills the live coordinate, and counts cannot wrap in a real walk. For each layer/current-vertex pair U independently sample an explicit invertible polynomial gauge G_U with degree and inverse degree bounded by D, using e.g. boundedly many shears. Build serializes the entire expanded vector polynomials

    F_e(y)=G_V(f_v(G_U^(-1)(y)))  for edge e:U->V entering v.

These have degree <=2D^2. Publish y0=G_root(0,1), graph, full x/context, native VK/message, all F_e, and

    C=s XOR Expand(H("release",context,G_T(ones,1)),|s|).

All field and context encodings must be canonical; hashes domain separated and length bound. For fixed D the coefficient count, polynomial composition, field operations and evaluation have polynomial complexity. Build never needs an original witness. Open decodes an original w to its ordered graph path, evaluates F_e along it and unmasks C using the whole terminal vector. Correctness for every qualifying witness is exact by conjugation. Native checking is only a test of recovered output; it does not substitute for release. This variant removes the affine quotient in the visible coordinates and uses nonlinear whole-state hashing, not a scalar readout or separate occurrence keys.

## New public invariant: Jacobian determinant gives normalized hidden guards

For any polynomial automorphism G over the field, formal chain rule applied to G^(-1) composed with G shows det J_G times det J_(G^-1) composed with G equals 1 as a polynomial identity. Units in the polynomial ring are nonzero field constants. Thus both determinants are nonzero constants, even for nonlinear G and in positive characteristic. For f_v the determinant is 1-b_v. Applying the chain rule to the actual serialized F_e gives

    det J_(F_e)(y) = alpha_e * g_e(y),
    g_e(y) = 1-b_v^U(y), alpha_e != 0,

where b_v^U is the hidden count coordinate of G_U^(-1). No recovery of the gauges, affine quotient or constant live direction is presumed. The determinant polynomial has degree <=D, by this identity, even though naive determinant expansion would be much higher degree.

Compute its coefficients by evaluating the publicly differentiable F_e, taking numeric matrix determinants, then interpolating a total-degree <=D polynomial in N variables. This is polynomial time for fixed D. For instance evaluate on all nonnegative integer grid points whose coordinate sum is <=D; the multivariate falling-factorial/binomial basis yields triangular interpolation on these points, and p>D ensures nonzero factorial denominators. The number of points is binomial(N+D,D). This avoids exponential symbolic determinant expansion.

Call edge e feasible if there is a layered walk prefix from root to its tail which avoids v. Find one such prefix by reachability in the layered graph with v removed. The prefix can repeat other vertices and need not be a valid certificate. Its encoded state y_e is publicly evaluable. Since b_v^U(y_e)=0, det J_F_e(y_e)=alpha_e. Divide the interpolated determinant by this nonzero constant to recover the exact normalized guard g_e. Every edge on a Hamiltonian path is feasible. This guard extraction is new relative to the affine gauge attack: it works on the entire polynomial automorphism family with no affine hidden-coordinate assumption.

## Recover every terminal count coordinate without a witness

Construct the feasible-edge layered graph by the prefix searches above. On a TRUE instance it has a root-to-T route, and for each vertex v != a it has some edge entering v on a root-to-T route, because a genuine Hamiltonian path provides all such existence facts. Find any such edge and a suffix route to T by ordinary reachability; the different chosen routes may be incompatible.

At the tail U of that edge, b_v^U=1-g_e is now a known degree <=D polynomial. To transport it across any edge F:U->V of the chosen suffix, solve for coefficients of a polynomial q of total degree <=D satisfying the formal identity

    q(F(y)) = b_v^U(y) + delta,

where delta=1 if the edge enters v, otherwise zero. This is a linear system in the unknown coefficients of q: F is already public, not an unknown input. The identity has the solution b_v^V by conjugation. It is unique because F is dominant over the algebraic closure: f_v is birational on the nonempty open set where 1-b_entered !=0 (invert count translation and divide live by the guard), and polynomial automorphisms preserve dominance. Composition with a dominant map is injective on the polynomial ring. Coefficient matching uses degree <=2D^3, hence polynomial size for fixed D. Iterating along the suffix recovers b_v^T. Repeat for each v != a. All counts are recovered as nonlinear polynomials in the original terminal encoding coordinates, not as a linear quotient. No total-count extrapolation or assumed consistency of the chosen routes is needed because the transported identity holds on the entire coordinate space.

## Recover the terminal live coordinate by a divisibility/minimal-degree system

Select ANY root-to-T route of feasible edges, not necessarily Hamiltonian. Denote its N-1 consecutive transitions F_i and normalized guards g_i. For each route node U_i introduce an unknown polynomial h_i in its encoded coordinates of total degree <=D. Solve the simultaneous homogeneous linear constraints

    h_(i+1)(F_i(y)) = g_i(y) * h_i(y).

The actual hidden live polynomials l^U_i are one nonzero solution, since the transition multiplies live by the guard. For a candidate solution write tilde h_i(z)=h_i(G_U_i(z)), of degree <=D^2. Under composition along the route, counts translate by fixed vector c and live is multiplied by a polynomial P(b), the product of all N-1 guard factors along the route (each factor is affine linear in its entered count, shifted by earlier visits). Each factor is nonconstant and nonzero. Hence deg P=N-1, even if vertices repeat. The identity becomes

    tilde h_T(b+c,l*P(b)) = P(b) * tilde h_root(b,l).

Set l=0. The left side has degree <=D^2; the right side, if nonzero, has degree >=N-1 because degrees add in the polynomial ring. For N-1>D^2 this forces both sides zero. Therefore tilde h_T(b,0)=0 identically (translation by c is invertible), and tilde h_T is divisible by l. Conjugating back, every terminal polynomial of a solution is divisible by the actual hidden l^T.

The genuine solution with terminal h_T=l^T is present. Find the minimum total-degree bound d_T between 0 and D for which the linear system admits any solution with nonzero terminal polynomial (compute a nullspace and inspect its terminal projection; keep the original D bound on all other nodes). Every nonzero terminal polynomial is a multiple of l^T, and total degree adds under multiplication; thus the minimum-degree nonzero terminal solution is exactly h_T=alpha*l^T for some nonzero scalar alpha. No multivariate factoring or nonlinear equation solver needed.

Backwards along the chosen route, the identities imply h_i=alpha*l^U_i, since cancellation of the nonzero g_i is valid in the polynomial ring. Evaluate the solution h_root at the public actual y0, where l^root=1, obtaining alpha. Normalize h_T by alpha to recover l^T exactly. This works even when the arbitrary chosen route contains repeats and its actual live output is zero. For fixed D the omitted finite small-N cases N-1<=D^2 are solvable by direct graph witness search in constant graph size; no hardness claim for them. The proof for large N does not claim efficiency for growing D.

## Recover the WHOLE encoded target without solving a nonlinear system

At terminal, all hidden inverse-gauge coordinates (b_v^T,l^T) are now known. Do not assume that solving arbitrary polynomial equations is easy. Instead explicitly reconstruct the forward gauge by linear coefficient matching. For each encoded coordinate j solve for P_j(z) of total degree <=D satisfying

    P_j(b^T(y),l^T(y)) = y_j

as a formal polynomial identity. Existence is guaranteed by the actual forward G_T and uniqueness by invertibility of the recovered inverse. The equations are linear in P_j's coefficients, of composition degree <=D^2. Evaluate the recovered P_j at z*=(ones,1), obtaining the exact original G_T(z*). Hash its canonical whole-state encoding and unmask the fixed capability.

This recovers s from the actual public serialization on EVERY TRUE graph in polynomial time for fixed D, without needing any Hamiltonian path, original certificate, hidden gauge, volunteered representation, query log, native forgery oracle, or hash break. The Jacobian determinant, dominance transport, route divisibility and inverse polynomial interpolation replace the earlier affine quotient and derivative calibration. There is no claim of a general FALSE recovery algorithm for this format, no claim that all true original-source distributions are hard, and no impossibility theorem for arbitrary hash-only encodings. For any hard-TRUE distribution compatible with the assumed reduction/setup, the public recovery itself succeeds even though it need not yield a source witness. In particular the identical algebraic recovery works with a fixed independently known capability in a security experiment, so recovery does not establish extraction of actual source evidence. A simulator restricted to honest route evaluations cannot cover these off-route algebraic observations.

## Joint simulator / next operation

This nonlinear automorphism repair was genuinely different from a new coefficient basis; nevertheless its polynomial serialization has exposed a new invariant, and efficient recovery survives whole-state hashing. No implementation or parameter sweep is warranted after the exact recovery argument. A future candidate must remove the recoverable low-degree guard invariant, not just vary the shears or enlarge fixed-degree fixtures. Non-polynomial hash-based secret permutations would not have this determinant identity, but composing them into the public transition while hiding their seeds requires an actual compact implementation. Publishing seeds or merely asserting a conjugated oracle is not that implementation. High-degree succinct arithmetic circuits require a distinct public representation analysis; the fixed-degree proof above does not automatically apply, nor does increasing degree establish security. No such new transition plus independent joint simulator was produced here.

Full-public security would have to include native VK/message and correlated capability, exact capsule/context, source commitments and malicious retained source coins, nonuniform auxiliary input, sibling capsules and selective openings; no QPT lift, extraction, malicious-setup correctness or endpoint repair established. Preserve full original R_x with all three OR grounds, R316 correction, R225 endpoint scope and existing maturity/relevance/typing boundaries. No new Core claim, deployment, or qualifying constructive advance. Research-only preservation; no ordinary PR comment.
