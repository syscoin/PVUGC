# Cyclic full-rank copy-tensor release — construction/repair preflight (nonqualifying)

2026-12-27 UTC. PR #1, syscoin/PVUGC, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start and pre-write recheck head d708b6995cf973c536bfab487e47afa37f3ed661. Read PR metadata, recent substantive PR comments including R153, R176, R177, R225, changed filename index (capped; not used as a complete history), exact latest commit metadata and its ENTANGLED_FACTOR_GAUGE_TREE_PREFLIGHT_20261227_495bcbf.md (blob d4d82c6fa1cd790b3b4573d0c7303e9282d1f479). New path absent at pinned SHA (NOT_FOUND, HTTP 404). No external web/literature, new Core-source claims, agent invocation, empirical checker, or real native signatures. Analytical construction and security check only; no assertion of novelty across all intervening notes.

## Selection before implementation

Missing operation: public reusable polynomial-sized source-dependent encoding that releases the exact same frozen native capability for any globally consistent ORIGINAL evidence, with no unauthorized release by combining local source-check states.

The immediately previous tree-backbone candidate had rank-one off-tree key bonds; an adversary stripped those bonds and recovered the exact scalar using an integer affine projection of relaxed assignments. Here make **every** bond full key rank D>=2, including non-tree edges, by using a shared hidden component index on a cyclic network. Honest polynomial contraction comes from a globally correlated copy tensor, not a tree approximation, rank-one omitted edges, secret coefficient evaluation, or an inaccessible evaluator. This is an explicit change to the object: off-tree cuts can no longer be replaced by one scalar per incidence, and the previous stripping equation does not apply as stated. Test whether public decomposition of the new correlations nevertheless yields an exact release without global source consistency. Derive the complete serialized candidate before deciding whether empirical fixtures are justified.

## Build and Open

Fix a bounded deterministic Boolean verifier R_x for the ORIGINAL relation with all three OR grounds, authentication, context, maturity, relevance and exact safe native endpoint. This note takes the circuit as an input, not an implemented or re-audited source verifier; a bounded evidence policy must actually be established independently. Convert its gates, fanout/copies, constants, free witness inputs and required accepting output to a connected bounded-degree factor graph. Each factor j has allowed binary tuples A_j on its incident edges. A global consistent tuple assignment is exactly an accepting execution and an original witness gives such an assignment in polynomial time. Disconnected components can be joined with fixed-zero dummy edges. For decomposition below ensure degree at least three: for each existing vertex attach a fresh factor by three parallel fixed-zero dummy edges; its only tuple is (0,0,0), and extend the existing factor's allowed tuples with these zeros. This preserves the relation, bounded degree and connectedness. Parallel key edges are distinct physical legs, not independent source observations.

Use a finite field F with large polynomial-bit cardinality, e.g. GF(2^lambda) with a fixed explicit irreducible polynomial or a suitably chosen large prime field; no group or field hardness is assumed. Let D be polynomial and at least 2. For each edge e sample an invertible 2D-by-2D matrix B_e, and orient it L to R. Write J_b for the 2D-by-D injection into block b. Endpoint columns are

    g_{L,e,b,k} = B_e J_b e_k,
    g_{R,e,b,k} = B_e^{-T} J_b e_k,

for b in {0,1}, k=1..D. Hence g_L(b,k)^T g_R(c,l) = delta_{b,c} delta_{k,l}. Every selected block has D independent columns. Neither the matrices nor these column lists are separately published.

Choose the exact scalar S uniformly nonzero in F. Choose nonzero scalars c_{j,k} such that

    s_k = product_j c_{j,k},   sum_k s_k = S.

For example choose independent nonzero c for all nonroot vertices, sample nonzero s_1..s_{D-1}, set s_D=S-sum_{k<D}s_k, resample if zero, and solve for c_root,k by division. Expected polynomial sampling; a polynomial retry cap can make setup failure negligible, with no irreversible funding on failure. Likewise cap rejection sampling of invertible matrices if strict PPT is desired. Secret state at every factor is the weighted rank-D copy tensor sum_k c_{j,k} tensor_e e_k. For each allowed tuple t in A_j publish the following actual tensor:

    W_{j,t} = sum_{k=1}^D c_{j,k} tensor_{e incident j} g_{j,e,t_e,k}.

Here the key state has genuine cyclic rank-D bonds, not rank-one off-tree bonds. Publish graph, indices, all tensor entries in canonical field encoding, x and context ctx, and M = sigma_cancel XOR ExpandHash(ctx, enc(S)) to exact native capability length. All tensors have polynomial size since degree is bounded. No private source evaluator or source-dependent secret issuance. The masks are generated without a witness. Builder erases S, c and B after ordinary safe setup if possible.

Open first computes the allowed tuples of a qualifying ORIGINAL trace. Full graph contraction of the selected W has delta pairings on every edge: connectedness forces one common component k, giving exactly sum_k s_k=S. Thus every qualifying witness yields the same exact pad. Direct exponential contraction is unnecessary: the public local decomposition below and matching of its normalized components on the selected edges recover the exact contraction in polynomial time. This makes the candidate an actual classical evaluation algorithm rather than merely an identity for an exponential tensor contraction. Honest code checking R_x is not itself security; the public tables must prevent arbitrary recovery. That is the test.

## Public local decomposition (algorithm shared by Open and attacker)

For any W_{j,t}, its degree r is at least three; all coefficients c are nonzero and all leg column matrices have full column rank. The rank-D decomposition is recoverable up to permutation and nonzero per-leg scalar normalization in randomized polynomial time over a sufficiently large field:

1. Use flattenings on first and second legs to get their D-dimensional column spaces and explicit coordinate bases. Other legs' product column vectors are independent: applying dual vectors on any one leg suffices to separate the summands. The flattenings therefore have rank D.
2. Contract all remaining legs (viewed together as one product leg) against two independent random linear functionals l_0,l_1. The resulting two D-by-D matrices in the chosen coordinates are M_i=A diag(c_k l_i(h_k)) B^T, where A,B are invertible coordinate matrices and h_k is the tensor product of remaining columns. Because h_k are independent, the l_i(h_k) are independent uniform field values for each i. With failure probability O(D^2/|F|), every l_0(h_k) is nonzero and the ratios l_1(h_k)/l_0(h_k) are distinct.
3. Then M_1 M_0^{-1} is conjugate by A to the diagonal matrix of these ratios. Find eigenvalues and one-dimensional eigenspaces via ordinary randomized finite-field polynomial factoring and linear algebra. This recovers the first-leg column directions, not any hard discrete logarithm. Normalize first nonzero coordinates to 1, and apply dual coordinate functionals on the first leg to isolate each rank-one tensor on the other legs. Factor each such tensor by nonzero slices, normalize each direction and retain its exact scalar.
4. Verify reconstructed W exactly, distinctness and independence of columns. Retry unsuccessful random choices with a polynomial cap for negligible failure (choose field cardinality sufficiently larger than all polynomial table counts and D^2). The correct recovered summands are permutations of the true components; eigenvector isolation above supplies this fact for a successful ratio draw. All table dimensions are polynomial; no exponentially large source domain is enumerated.

Thus from the public capsule each local component is recovered as

    W_{j,t} = sum_k a_{j,t,k} tensor_e u_{j,e,t_e,k},
    u_{j,e,b,k} = g_{j,e,b,k}/z_{j,e,b,k},
    a_{j,t,k} = c_{j,k} product_e z_{j,e,t_e,k},

where z is the first nonzero coordinate of the original column. The notation k refers to the conceptual global index, unknown initially; each local decomposition returns arbitrary local component numbering. The normalized direction for a given incidence, b, k is independent of the rest of the tuple.

For two matching endpoint labels b, the public pairing of normalized columns is nonzero exactly when the global k is equal, and then equals

    p_{e,b,k} = 1/(z_{L,e,b,k} z_{R,e,b,k}).

For honest Open, on the selected tuples use these unique pairings to transport local component indices along a spanning tree, starting from each of the D components at one vertex. Check the non-tree edges as well; they agree for an actual accepting trace. Multiply all local a and edge p for each component and sum over the D components. This recovers S exactly without secret matrices. Importantly, this procedure does not approximate a general high-treewidth contraction by deleting constraints; it uses the algebraic diagonal structure of this particular construction.

## Attempted security: preserve cycles and exact scalar, then use the whole public view

Construct a public row graph H with vertices (j,t) for each allowed tuple. Add edges between neighboring factor rows whenever their shared source bit matches. Also add edges between rows of the same factor whenever they share a bit on at least one incidence (optional for correctness of the attack). Construct an expanded component graph with nodes (j,t,i) for each public local decomposition index i. For inter-factor row edges match components by the unique nonzero normalized pairing. For intra-factor row edges match by equal normalized direction on a shared incidence; independence ensures uniqueness. Every row edge lifts to a perfect matching of D components. These matches preserve the *actual* global k by the equations above, even though the attacker does not initially know any k.

Consequently for each connected component H0 of H, its expansion is exactly D disjoint copies of H0, one for each k. This is a trivial-cover property from the independent B gauges applied to the same common index in all tuples; it is NOT a general claim about arbitrary cyclic tensors or arbitrary lifted graphs. Any attacker can recover the copies by ordinary graph search. Even if two components of H correspond to overlapping global indices, there is no need to align across them.

For a TRUE original statement, the selected rows of any actual accepting trace form a connected subgraph (the original factor graph is connected), so all are contained in some H0. The attacker need not find the trace. Instead try each H0, using only its rows and the following signed **integer** consistency system:

    sum_{t:(j,t) in H0} n_{j,t} = 1                 for every factor j;
    sum_{t:(j,t) in H0, t_e=b} n_{j,t} = m_{e,b}    for each endpoint j of edge e and b=0,1.

All variables n,m are arbitrary integers, not necessarily nonnegative. Include all factors, including the dummy factors. If a row set at a factor is empty, its equation makes the component infeasible. Actual globally consistent accepting rows in H0 give an integral solution (one selected row per factor, one bit per edge), so at least one component has a solution in the TRUE case. Solve the linear system by polynomial-bit integer normal-form algorithms; no NP search over binary tuples, no rational-root extraction. The matrix entries and targets are small integers; standard integer linear algebra yields polynomial-bit coefficients. This is a different calculation from tree relaxation and scalar stripping; here it arises only after public recovery of the cyclic copy components.

For any e,b with m_{e,b} nonzero, there is at least one row using b at each endpoint, since the corresponding sum of row coefficients is nonzero. Both such rows belong to H0 and their pairing is available in each lifted copy. When m=0 omit the edge factor even if no rows carry that label. For each of the D connected lifted copies, denoted conceptually by k, compute

    V_k = product_{j,t in H0} (a_{j,t,k})^{n_{j,t}}
          * product_{e,b: m_{e,b} != 0} (p_{e,b,k})^{m_{e,b}}.

Negative powers are ordinary field inversions of nonzero values; exact modular powering is polynomial in coefficient bit length. Every z_{j,e,b,k} has exponent sum_{t:t_e=b} n_{j,t} - m_{e,b}=0. Every c_{j,k} has exponent sum_t n_{j,t}=1. Therefore V_k=product_j c_{j,k}=s_k, exactly, independently of whether the signed integer solution is a real source trace. Sum V_k over the D lifted copies of this *one* H0. There is no ambiguity about multiplicity or duplication of equal s_k because all D copies are enumerated for that component. The sum is S. Unmask M using the exact scalar.

This recovers the frozen native capability on every TRUE instance (except negligible local decomposition failure) in randomized classical polynomial time, without possessing or producing a qualifying source witness. The same recovery applies to any FALSE instance whose row component admits the displayed integer consistency system; no claim that this occurs for every real FALSE original statement. If the original hard-TRUE challenge distribution is hard as required, recovery here succeeds on it without a corresponding certificate-finding algorithm. This is not a native forgery, SHA break, discrete-log attack, or a claim about the deployed bridge. It is a failure of the full public candidate: checking keys, auxiliary information and sibling capsules cannot restore secrecy to already public recovery. No QROM assumption, programmable hash or adversary representation/log is needed.

## Outcome and handoff

The candidate repaired the prior rank-one off-tree and projective ambiguities syntactically, with genuine D-dimensional cycles and an actual public polynomial contraction, but the common copy index itself exposed a trivial cover. Local full-rank tensor decomposition plus exact signed consistency cancels all hidden normalization factors. Do not continue with larger D, another field, extra fixed-zero cycles, additional independently masked copy components, hash of a vector of the same component products, or more fixtures. The attack recovers the whole list s_k for a feasible row component, up to a common permutation; simple symmetric aggregation cannot repair it. The conclusion is about this concrete weighted copy-tensor construction, not a theorem against every non-diagonal cyclic entanglement or every hash-only WKEM.

The next actual mathematical change would need an efficiently evaluable, non-copy cyclic key network where the label-conditioned public local data does not expose a common component cover, and a source-dependent evaluation procedure that is polynomial for **every** qualifying original trace. It must provide an independent joint QPT simulator/extractor against arbitrary public evaluation, not assume tensor-network hiding or rely on local consistency as a proxy for a real source witness. Merely replacing the copy tensor by generic dense tensors loses the displayed honest PPT contraction. Merely retaining common indices with different public scalar masks loses the displayed recovery test unchanged. A candidate must specify a distinct contraction mechanism and its simulator together before any parameter/fixture work.

Carry forward original OR grounds and complete source/claim/window authentication; R316 coverage-only correction; R225 explicit slot-global veto vs genuinely activation-specific native message; malicious setup/capsule correctness and DA before funding; distinct one-honest N-of-N covenant authorization; exact native capability and full-public QPT false/hard-TRUE obligations. Nothing here changes the source relation or proves a new Core-source fact. No qualifying advance, no ordinary PR comment, no task disablement.

Preservation: unique research-only path on existing PR branch. Connector create_file lacks expected-head CAS; normalized exact-head commit response lacks parent/tree fields. Recheck head immediately before write (done above); independently read exact committed bytes/blob and recheck PR head after write. Do not claim parent verification absent actual parent metadata.
