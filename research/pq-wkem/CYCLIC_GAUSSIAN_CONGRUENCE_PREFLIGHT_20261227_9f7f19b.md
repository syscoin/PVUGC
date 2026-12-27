# Cyclic dense determinant release — public congruence transport preflight (nonqualifying)

2026-12-27 UTC. syscoin/PVUGC PR #1, open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start SHA and immediate pre-write metadata recheck: 9f7f19b03bac6e7d5d472dbc9ed0b5c940109b46. Read PR metadata, recent substantive comments (including R153/R176/R177/R225), exact head commit metadata and CYCLIC_COPY_TENSOR_PREFLIGHT_20261227_d708b69.md (blob 6605d332e063d14369bbcf93f107e07eca4f7bff). New note path absent at pinned head (NOT_FOUND/404). No external web or literature, no new Core-source claims, no agents, no empirical test execution, no deployment claims. Analytical construction and rejection before implementing a fixture. No claim to have searched all intervening research.

## Selection before implementation

Missing operation: public polynomial-sized encoding that lets *any* complete authentic ORIGINAL challenge recover the same precommitted safe native capability, without enabling arbitrary recovery from incompatible local source states.

The immediately preceding full-rank cyclic copy-tensor carrier decomposed into public component directions and a trivial common-index cover, permitting signed integer scalar cancellation. Replace that carrier, not its field size or basis: use a dense noncommuting block operator with a globally cyclic determinant evaluation. Dense local blocks need not admit a common component basis, and all cycles are retained in a single determinant computed by ordinary polynomial-time elimination. The previous component-cover extraction does not apply unchanged. Test the *joint public view* for recovery by another mechanism before investing in a checker or simulator. The original relation is unchanged.

## Serialized candidate and actual public evaluation

Let F be an explicitly represented sufficiently large finite field (e.g. GF(2^lambda) with an explicit irreducible polynomial); use polynomial dimension d>=2. No field hardness assumption. Take the bounded circuit for the complete original source relation R_x, including all three independent OR grounds, claim, context, actual authentication and maturity. As in prior notes, write it as a bounded-degree binary factor graph with allowed local tuples A_j; edge agreement and allowed tuples everywhere are exactly an accepting execution. This is a compiler input, not a newly implemented or re-audited verifier. Factor incidences are distinct; self-loops can be subdivided with a copy factor. No need to add fixed dummy legs or remove cycles.

For each oriented edge e, choose secret invertible 2d-square B_e. Let J_b inject d coordinates into block b. Define the two endpoint embeddings G_{L,e,b}=B_e J_b and G_{R,e,b}=B_e^{-T} J_b. They satisfy

    G_{L,e,b}^T G_{R,e,c} = delta_{b,c} I_d.

For each factor j of degree r_j choose one dense r_j*d square secret matrix K_j, with every d-square block K_{j,ef} invertible. Choose independent random blocks conditioned on invertibility, using capped rejection sampling. The blocks can be noncommuting, with no shared diagonal structure. Define K=diag_j(K_j) on the direct sum of all incidence spaces, and E0 to swap the two incidence spaces of each edge by I_d in both directions. Set S=det(I+K E0). If desired reject S=0 at setup (not needed for the recovery argument; zero is a perfectly defined field value). For every allowed tuple t publish the full block matrix

    W_{j,t}=G_{j,t} K_j G_{j,t}^T,
    G_{j,t}=diag_{e incident j}(G_{j,e,t_e}).

W is r_j*2d square; all tables and their generation are polynomial in bounded circuit size, d and field bit length. Publish graph, tuple indices, matrices, field specification, statement and context, and M=sigma_cancel XOR ExpandHash(ctx,enc(S)), expanded to the exact fixed native capability length. No hidden evaluator or source issuance. All builder secrets can be erased after setup. This note does not assert sufficient entropy of S or malicious-secure setup: the direct public recovery below applies regardless of the initial entropy, even if setup is strengthened to guarantee it.

For every incidence, bit b occurring in some allowed row, take U_{j,e,b} to be a deterministic canonical basis of the column space of the corresponding W_{j,t;ee} (e.g. RREF of the transpose). Its dimension is d, since K_ee is invertible and G_e has full column rank. This space and canonical basis are independent of the other bits in t. Write G_{j,e,b}=U_{j,e,b} Z_{j,e,b} for a unique secret invertible d-square Z. Compute a public left inverse of U for each occurrence. The resulting coordinate matrix for a published row has blocks

    A_{j,t;ef}= Z_{j,e,t_e} K_{j,ef} Z_{j,f,t_f}^T.

This follows by multiplying W on both sides by the corresponding left inverses. Every block of A is invertible by construction. Honest Open derives the allowed tuples of any qualifying ORIGINAL trace, sets A=diag_j(A_{j,t_j}), and uses the public edge coupling E with block U_{L,e,b}^T U_{R,e,b} for matching b and its transpose in the reverse direction. For Z=diag_{j,e} Z_{j,e,t_{j,e}}, we have

    A=Z K Z^T,
    Z^T E Z=E0,
    I+A E=Z (I+K E0) Z^{-1}.

Consequently det(I+A E)=S exactly, and Open unmasks the same sigma_cancel for every qualifying trace. Evaluation is polynomial for arbitrary graph treewidth by determinant elimination; no copy tensor, rank-one bond, secret coefficient evaluator or exponential state graph. No honest-code verifier check is counted as a security barrier.

## Joint public view: exact row transport defeats the construction

A *different* algebraic recovery is available even without any common eigenbasis or component matching. At a factor j, build a graph on allowed rows, joining rows t,t' that agree on any incidence a. For such rows the Z_a in the above equations is identical. For e != a compute solely from the published matrices

    T_e(t',t)=A_{j,t';ea} (A_{j,t;ea})^{-1}
              = Z_{j,e,t'_e} Z_{j,e,t_e}^{-1}.

For e=a set T_a=I, which is the same exact identity. All inverses exist. Matrix multiplication order is essential; no commutativity is used. Along any row path, ordered products telescope to the exact coordinate transport Z_{j,e,b'} Z_{j,e,b}^{-1}, independent of path. Thus no unknown gauge or scalar remains. This can be done simultaneously for every incidence, even with different target rows for different incidences.

If the row graph at j is connected, choose any reference row t0. For *each* incidence e and desired bit b occurring anywhere in that factor's published rows, choose a path from t0 to a row containing b on e and compute its exact T_e. Now construct

    A^*_{j;ef}=T_e A_{j,t0;ef} T_f^T
              = Z_{j,e,b_e} K_{j,ef} Z_{j,f,b_f}^T.

The desired tuple (b_e)_e need not be in A_j. The same block congruence as for a genuine row is recovered for arbitrary independently supported incidence bits, without finding a valid local computation. This is a public synthesis of a mixed row; it is not a collision of the source hash and does not require a forged source proof. Dense noncommutation does not stop the transport, because one unchanged incidence acts as a full-rank reference across rows.

## Full graph recovery without solving the original relation

For binary factor tuples, the row graph joining rows sharing any incidence is either connected, or consists of exactly two singleton complementary tuples (assuming nonempty allowed rows and positive degree). Proof: two distinct rows that are not adjacent must be complements. Any third distinct row agrees somewhere with both, since it is neither one of them nor their complement. Hence it connects both. A single row is connected. Isolated degree-zero factors are constants checked separately.

Thus after public row synthesis, the only constraints remaining on the adversary's edge-bit choices are:

* For each edge, the bit must occur at both endpoints. Empty intersection is infeasible; singleton intersection pins that bit.
* At a factor with two complementary isolated rows, require the chosen bits to equal either one row or its complement. If u is one row, introduce a binary variable q_j and impose b_e XOR q_j=u_e for every incidence. The allowed local row is then exactly the one indexed by q_j.
* Connected factors impose no further restrictions beyond support; a one-row factor already pins all incidences.

This system is affine over GF(2), solved by elementary elimination (or parity union-find). It is a constraint on *which public coordinate spaces can be paired*, not the original source relation. Every actual accepting original trace satisfies it, so on every TRUE instance the system has a solution. Some FALSE statements may also satisfy it; no claim that all actual FALSE source statements do. For connected factors synthesize A^*_j as above; for disconnected factors select the actual row given by q_j. Choose public edge couplings E using the consistent edge bits. The same global identities A^*=Z K Z^T and Z^T E Z=E0 now hold, although the synthesized local tuples may not correspond to any execution. Hence

    det(I+A^* E)=det(I+K E0)=S.

The full native capability is recovered exactly from the public mask. The whole algorithm uses only field linear algebra, row graph search and binary affine solving. It is polynomial without access to any hidden field matrix, secret seed, original witness, adversary log, native signing oracle, or hash inversion. No QROM programming, classical-to-quantum lifting or probabilistic representation assumption. Honest Open and this adversarial computation both use the same dense global determinant, with every cycle intact.

On a genuinely hard-TRUE challenge distribution, recovery of this scalar provides no qualifying original certificate: the algorithm finds only a solution to the relaxed parity system, then computes the key, and any supposed required extraction from its success without a separate justified break would solve the assumed hard original search problem. The failure is in the carrier, not evidence of a vulnerability in deployed Syscoin or Bitcoin. Related capsules, checking keys and auxiliary inputs cannot cure recovery already possible from this one public view. Even changing the output to a vector of similarity invariants of I+K E0 does not repair this transport: the public fabricated operator is similar to the original exactly.

## Outcome and next mathematical gate

Reject this candidate before implementing a fixture. It is a distinct exact polynomial-time non-copy cyclic contraction, but public invertible cross-incidence blocks make the row changes observable; these transports compose even across individually selected incompatible labels. This does NOT rule out all Gaussian/tensor-network encodings or source-specific computational hash release. Do not spend the next run on increasing d, choosing noncommuting or different field blocks, extra cycles, alternative bases, or hashing more invariants. Transport identity is exact regardless.

A viable follow-up would need a genuinely different efficient cyclic evaluation that does not provide a shared invertible reference from two locally allowed rows: either no recoverable cross-incidence transport, or a way that transport inherently requires the authentic *global* source object. Simply making some K blocks singular removes this particular inverse but does not by itself supply such a construction or joint simulator; do not pursue rank/parameter sweeps. Require a concrete serialized Build/Open and joint public security argument (including how any legal opening exposes the exact same scalar/capability without enabling arbitrary mixed rows), before implementing variants. In particular, a known label-switching vulnerability of a proposed carrier is a reason to reject it in notes, not to count fixture runs as progress.

Carry forward all original OR grounds, complete source/claim/window authentication, R316 coverage-only correction, R225 slot-global veto vs genuinely activation-specific native message, separate one-honest covenant setup, capsule correctness and DA before funding, and exact native forgery/recovery and full-public QPT obligations. No source relation or endpoint claim changed. No qualifying advance, no ordinary PR comment, no disablement.

Preservation: create-only unique research path, existing PR branch; the connector's create_file has no expected-head CAS. Head rechecked before write, no overwrite, verify exact committed note content/blob and head after write. Exact normalized commit metadata did not expose parent/tree fields at start; do not claim a verified parent without actual metadata.
