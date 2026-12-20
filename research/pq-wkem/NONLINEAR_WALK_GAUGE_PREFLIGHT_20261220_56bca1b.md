# Nonlinear joint walk gauges: hidden whole-state hash release preflight

2026-12-20. Bounded analytic construction/repair iteration, NOT a qualifying missing advance.

Continuity: syscoin/PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, starting SHA 56bca1bfd7869bf632b8ffbc6a376509177d37cd. Actual PR metadata, recent substantive discussion (R176/R177/R225), latest changed filename, exact head note NILPOTENT_WALK_RELEASE_PREFLIGHT_20261220_f43c7bd.md (blob d032b0dbcd2987eeea581db7156f09cd3f58c162), HIDDEN_CHALLENGE_INDEX_PREFLIGHT_20261220_d95a19f.md, FRESH_PROOF_COUPLING_PREFLIGHT_20261219_1f5f60f.md and RESIDUAL_STATE_EDGE_CAPSULE_20261219_eaf73fc.md read. New filename checked absent at start (404); PR head reread unchanged. No external web/literature, agents, source-code claims, execution of a candidate or synthetic checker. All calculations below are analytic, not measurements or concrete hash/QPT theorems.

## Selection before implementation

Missing operation: a compact serialized public evaluation of one complete original certificate which releases the same setup-fixed native capability, with an independent arbitrary-adversary full-public security argument. Preserve the full stipulated R_x(w), including three independently sufficient OR grounds, actual source admission, maturity, typing, relevance, claim/window and native context. Grant a witness-preserving classical-PPT reduction of the bounded relation to directed Hamiltonian path with prescribed endpoints a,t, including decoding a Hamiltonian path back to an actual R_x certificate. This is a candidate complexity reduction, not an implemented source compiler or a new source-code claim.

The previous nilpotent walk attempt used exponential-dimensional linear joint state. Compact linear maps exposed a walk-basis search; factoring the tensor exposed independent-coordinate splices. Try a genuinely NONLINEAR joint state of polynomial dimension, without exposing per-coordinate factors or independently keyed local occurrence labels. An accumulated live bit multiplies by a hidden coordinate test on each edge, permanently killing repeats. The full terminal hidden vector, rather than a scalar readout or the individual coordinates, is hashed once to mask the release capability. This avoids both previous attacks as stated: arbitrary mixtures of live input states do not commute with the quadratic map, and the capsule contains only densely mixed joint coefficients, not independently evaluable factor tokens. Check joint public security of this actual serialization before implementing. Arithmetic is elementary finite-field computation only, with no group/lattice hardness assumption.

## Explicit compact Build/Open candidate

Use a graph on N vertices, N>=3, and a prime field F_p, p>N+1 and with polynomial-bit representation (e.g. a security-sized prime fixed as a public parameter). A hidden state z=(b_1,...,b_N,l) records visit counts and a live coordinate. Initial b=e_a, l=1. For an edge to vertex v, define

    f_v(b,l) = (b+e_v, l*(1-b_v)).

Along any genuine N-vertex walk from a, l remains 1 until the first repeated vertex (its prior count is 1), then stays zero. A path is Hamiltonian iff it reaches the final t with all b_j=1 and l=1. Counts do not wrap in actual walks at this field size.

For each layer/current-vertex pair U=(i,u), independently sample an invertible affine gauge G_U(z)=A_U z+c_U on F_p^(N+1). Serialize coefficients of the entire dense degree-two vector polynomial

    F_e(y)=G_V(f_v(G_U^(-1)(y))),  e: U=(i,u) -> V=(i+1,v)

for each graph edge at each layer. Publish the root y0=G_(1,a)(e_a,1), graph, x, all context and native VK/message. Define the terminal T=(N,t), Y*=G_T(ones,1), and publish C=s XOR Expand(H("release",context,Y*),|s|), where s is the fixed native cancellation capability. Canonical fixed-width field encodings, length binding and independent hash domains are required. Build does not use an original witness. The coefficient count is O(N^3) per edge, and field sampling/inversion, serialization and evaluation are PPT. No hidden evaluator is assumed.

Open maps actual w into its ordered N-vertex graph path, starts at y0 and applies the corresponding F_e. Then hashes the WHOLE terminal vector in the same release domain and unmasks C. Every genuine satisfying path gives the identical Y* by telescoping the gauges, so correctness for qualifying witnesses is exact. Invalid walks do not reach Y*, by injectivity of G_T. Native verification of a recovered candidate is not a source-authentication substitute. This is only the candidate; correctness on honest paths does not prove security.

## Public differential information (not the old linear walk-basis attack)

Write b_j^U(y), l^U(y) for the affine hidden coordinate functions G_U^(-1). Write d_U=A_U e_l for the direction of the hidden live coordinate. For any edge e:U->V the homogeneous quadratic coefficient vectors are proportional to d_V and not all zero, because the homogeneous linear parts of l^U and b_v^U are nonzero independent forms. Recover the line D_V=span(d_V) directly from a nonzero public quadratic coefficient vector.

Let pi_V be any public linear quotient projection with kernel D_V. Then pi_V F_e is affine, and its linear part has rank N and kernel D_U, because the visit-count update is a translation and has no live dependence. This recovers D_U even at the root. In chosen quotient coordinates pi_U and pi_V the induced map barF_e is an affine isomorphism: it is the hidden count translation under a change of affine count coordinates. All of these operations are field-linear algebra on the actual public coefficients; gauges need not be recovered.

Choose any nonzero direction d in D_U and any linear scalar projection q of output with q(D_V) nonzero. The directional derivative is

    D_d [q F_e](y) = alpha_e * (1-b_v^U(y)),    alpha_e != 0.

Indeed b_v^U is constant along D_U, and l^U changes at a nonzero constant rate. This derivative is a public affine polynomial (formal differentiation of the serialized coefficients). It can also be evaluated exactly by central finite differences for degree at most two over this odd prime field.

Call a layered edge e feasible for this attack if there exists a graph walk of exactly i vertices from a to u avoiding vertex v entirely. This is ordinary bounded layered reachability in the graph with v removed; find and retain one such prefix for each feasible edge. It need NOT avoid repeats of other vertices. Evaluate the public edge maps along that prefix to get y_e. Its b_v^U=0, even if its live coordinate is zero. Therefore division by the derivative at y_e, which is alpha_e, yields the exact public normalized affine function

    g_e(y) = D_d[q F_e](y) / D_d[q F_e](y_e)
           = 1-b_v^U(y).

Every edge on a genuine Hamiltonian path is feasible. Feasibility can be found without a Hamiltonian path. The old linear span argument cannot propagate whole live states; these derivatives give extra information particular to the nonlinear serialization.

## First readout variant (rejected)

For comparison, if the terminal capsule published an affine readout r_T(y)=k*l^T(y) and masked s under H(k), a direct backwards attack works. Find ANY root-to-terminal route of feasible edges by layered reachability; a true graph guarantees one. For each edge e of that route backwards, given r_V=k*l^V, compute the public quadratic P=r_V composed with F_e. Divide exactly by g_e to obtain r_U=k*l^U. This follows from the polynomial identity P=g_e*k*l^U. The quotient is affine and its coefficients can be found by linear equations or polynomial division. At root evaluate r_root(y0)=k. No valid global path was needed.

Generic graph-level FALSE control for this readout variant: vertices a,b,c,d,t,z; complete directed graph without loops on a,b,c,d,t, with only a->z and z->a incident to z. Any Hamiltonian path from a to t would need to visit z and immediately return to a, impossible. Yet the six-vertex route a,b,c,d,b,t is edgewise feasible. Its first three edges have their own simple prefix; for d->b use a,d,c,d (avoids b); for b->t use a,b,c,d,b (avoids t). Thus the backwards algorithm recovers k even here. This is a generic graph-level analytic example, not a claim about an actual output graph of the original-source compiler.

The intended repair is to omit r_T entirely and hash Y*, not a scalar. The preceding backwards division cannot start, so evaluate the repair separately instead of treating the first attack as unchanged.

## Whole-state hash repair: recover the normalized terminal live coordinate

The public derivatives suffice to recover terminal live normalization even without any terminal readout.

Restrict to a root-to-T route of feasible edges (choose by reachability). At an INTERNAL node U on this route let e:U->V be its outgoing route edge. Evaluate F_e on an affine basis of the hyperplane g_e=0. On that hyperplane b_v^U=1, so b_v^V=2, l^V=0, and F_e is affine. Its image spans exactly the affine subspace S_e given by those two hidden coordinate equations (dimension N-1). Solve public affine linear equations for a functional Q_V vanishing on S_e whose linear part is nonzero on D_V. This exists because l^V itself is one. The annihilator of S_e among affine forms is exactly span{l^V,b_v^V-2}; hence Q_V=alpha*l^V+beta*(b_v^V-2) for alpha!=0. Pull back and divide:

    Q_V(F_e(y))/g_e(y) = alpha*l^U(y)-beta.

The result J_U is a known affine form, with unknown nonzero scale and offset. The preceding route edge e_prev into U is feasible, so g_e_prev is known. Pick ANY field vector in its g=0 hyperplane and evaluate F_e_prev to produce y_U^zero; l^U(y_U^zero)=0, even though this input need not correspond to a real prefix. Subtract J_U(y_U^zero), giving precisely alpha*l^U.

Normalize at the first internal node (layer 2) using the actual root image along the first feasible route edge; this has l=1 because the edge cannot return to a. At every subsequent internal node, once the normalized l^U is known, choose an arbitrary y solving the two independent affine equations l^U(y)=1 and g_e(y)=1. Its output under F_e has l^V=1. Use this point to normalize the next internal form after subtracting its zero offset. These are public field operations; a repeated vertex on the chosen route does not prevent choosing such an artificial source state.

At the terminal there is no outgoing edge to infer J_T. Instead use the already normalized l^U at the preceding node. Evaluate F_e on an affine basis of the hyperplane l^U=0. Its image is exactly the affine hyperplane l^T=0, since count translation ranges over the entire count space and the live output is zero. Solve for a nonzero affine defining form and normalize at the point with l^T=1 produced by the artificial input satisfying l^U=1,g_e=1. This recovers the exact hidden terminal live functional. It did not use a native checking key, hash preimage, witness or readout. The field vectors used for calibration are permitted arbitrary evaluations of the serialized public polynomial, not volunteered internal states.

## Whole-state hash repair: recover the terminal count point

We still need all terminal count coordinates equal to one; a live functional alone does not supply Y*. On the quotient by D_U, all transition maps barF_e are affine isomorphisms, and the normalized g_e for a feasible edge factors through pi_U. For each vertex v other than a, find ANY feasible edge entering v that belongs to some root-to-T route of feasible edges. This can be found by ordinary reachability in that layered graph. On every TRUE graph a genuine Hamiltonian path guarantees the existence of at least one such edge for each v. Different chosen edges/routes can be incompatible.

The form b_v^U=1-g_e is explicitly known on the quotient at that edge's tail U. Choose a suffix from this edge through T, compose its quotient affine isomorphisms to obtain barP from U to T, and let n_v be the number of suffix edges entering v, including the chosen edge. Then the terminal quotient count function is exactly

    b_v^T(q_T) = (1-g_e)(barP^(-1)(q_T)) + n_v.

This is an identity for all quotient vectors: each edge translates count b by its fixed e_v, irrespective of validity or the live coordinate. It recovers a common terminal coordinate form for each v!=a. No need to recover b_a from an edge returning to the starting vertex (such an edge is never feasible).

Compute the affine hull A of terminal reachable QUOTIENT states from the root using the feasible-edge graph. Use homogeneous coordinates (q,1), keep a basis at each layer/node and propagate by the affine maps as linear maps on these homogeneous coordinates. Take the slice with last coordinate 1. This is a polynomial walk-basis calculation only on the quotient, not on the nonlinear joint state; the span algorithm of the preceding note is valid for this projection. Every state represented in A has hidden counts summing to N in F_p, since every path starts with total count 1 and takes N-1 increments and the condition is affine. If the graph is true, A contains the quotient point corresponding to all-ones counts. Solve the linear constraints in A

    b_v^T(q_T)=1 for all v!=a.

All solutions then also have b_a^T=1 by the sum equation. Because the hidden count coordinate map on the quotient is an affine bijection, there is exactly one such quotient point q*. No extraction of a Hamiltonian path follows from this affine mixture: the live coordinate was discarded in the hull computation.

Lift q* arbitrarily to a field vector y in the terminal encoded state. Adjust along D_T to satisfy the separately recovered normalized l^T(y)=1. This is one linear equation with a nonzero coefficient on D_T. The resulting vector is exactly Y*=G_T(ones,1). Hash its canonical bytes and unmask the precommitted s. No need for terminal scalar readout, independent coordinate tokens, a hash collision/preimage, source witness, query logs, or reconstruction of the secret gauges. All route searches, polynomial arithmetic, affine hull operations, quotient inversions and linear systems have polynomial bit complexity in the explicit candidate size. On TRUE input, every existence step is guaranteed. The algorithm recovers the secret from the public capsule alone, not an original certificate. On FALSE graphs the per-vertex route existence or hull feasibility may fail; no general FALSE attack on this repaired format is claimed. No assumption that all actual original instances map to hard graphs is needed for the algebraic recovery itself.

This is a separate hard-TRUE failure of the readout-free nonlinear repair. It uses a public derivative/quotient decomposition of the actual polynomial maps and arbitrary input evaluation to repair the live state. It does not presume linearity in trace bits, expose independent factor keys, or run a low-dimensional walk-basis on the full joint state. A witness-hard original distribution independent of the setup secret cannot be protected by this representation: sampling Build with a fixed independently known s and applying the above public recovery succeeds on every true instance. That success supplies no original witness or independent hash/native break. No claim that these calculations alone prove an impossibility for general nonlinear encodings or for concrete SHA.

## Next missing operation and simulator

A further repair cannot just omit the terminal readout (already checked), mix the field coefficients more densely, alter the affine basis, or hash the entire final vector (already checked). A candidate would need a serialized public nonlinear transition with no exposed affine count quotient and no recoverable live-coordinate calibration, while retaining exact same-capability opening on each original witness. Replacing G_U with secret-key hash permutations gives no implementation of the conjugated F_e; publishing the permutation seeds exposes its inverse and the terminal state; writing down an arbitrary black-box conjugated evaluator is not a hash-only construction. No such alternative implementation was obtained here. No fixture or parameter sweep warranted after the exact public recovery argument.

A full joint simulator would have to include all polynomial descriptions, native VK/message, masked exact capability, auxiliary data, source commitments, malicious retained source coins, sibling capsules and selective openings. A single honest path simulation misses both the quotient exploration and off-path live calibration. These classical attacks already preclude the attempted full-public hard-TRUE claim; no lifting, QROM extraction, setup correctness, endpoint repair or forgery reduction was established. Preserve R316 correction, R225 endpoint choice, full original admission/maturity/relevance/typing and all three original grounds. No ordinary PR comment, deployment or completion assertion. Publication is preservation only.
