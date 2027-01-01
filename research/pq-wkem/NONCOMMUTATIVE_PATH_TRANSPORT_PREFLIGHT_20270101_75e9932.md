# Noncommutative path transport / visit-once token preflight — 2027-01-01 UTC

Nonqualifying research. Start syscoin/PVUGC PR #1, open/draft/unmerged, head 75e9932851299c28e15a1b7702baf094fdfcabcc, branch research/pq-wkem-validation-20260918. Read exact latest note EXACT_MATCHING_TARGET_PREFLIGHT_20270101_bb665fb.md, blob ffd70b525924e74738b1e9ee0a96840983246fd5; read PR metadata and last four substantive comments through R225. The following is a symbolic candidate selection and screening, not an implemented system or a claim of archive-wide novelty.

## Selection before implementation

Missing original operation: compile the unchanged bounded original relation V(x,c,w) into a public, polynomial-size serialized evaluator whose same native release mask can be obtained by every V-accepting original w, but whose full public view does not permit recovery without original evidence. The preceding exact-matching candidate was rejected because a linear marginal solution cancels its private additive weights. Investigate instead ordered multiplication of explicit invertible maps with hidden vertex frames and visit-once tokens. The intended mathematical change is a noncommutative public edge algebra, in which a fractional local marginal cannot be directly evaluated as a linear combination of edge weights. This is a new screening of that proposed operation, not an assertion that prior reversible-frame regressions are avoided. No group/discrete-log hardness assumption: all operations below are explicit polynomial-time binary matrix operations; hashing is the proposed mask derivation. If the path-cover relaxation still recovers the mask, reject without implementation.

Use a prospective witness-preserving circuit-to-directed-Hamilton-path reduction G(x,c) with public endpoints s,t: qualifying original trace -> Hamilton s-t path; actual Hamilton path -> original input accepted by V. This is a conditional interface for screening the release layer only; no specific reduction or source consensus execution is claimed. It must retain all three original OR grounds, not a weaker local relation. The negative result applies to any such graph, so no need to implement a source compiler before screening.

## Explicit candidate

Let n be graph size, d polynomial in security parameter and graph size. Choose F_v uniformly from GL(d,2), and commuting invertible token matrices T_v for v != s. For example, choose random invertible B and a common block-diagonal invertible family D_v, with each block a power of one fixed invertible block generator, then T_v=B^-1 D_v B. Sample B and frames in bounded expected polynomial time (or truncate with negligible failure). No discrete-log calculation or assumption is used. More generally the argument holds for any mutually commuting invertible tokens, with arbitrary private sampling/correlations. The visible M matrices need not commute, because each edge transports between different hidden frames.

Publish for every directed edge u->v the actual d-by-d matrix

    M_uv = F_u^-1 T_v F_v.

Edges entering s and leaving t can be dropped without affecting Hamilton s-t paths. Define K = F_s^-1 (product of T_v over all v != s) F_t using a fixed vertex order. Build computes K without a witness, and publishes (G, all M_uv, E = sigma_cancel XOR ExpandHash(domain,c,Encode(K))). The encoding includes the bound context, statement, source commitments, claim and slot, native VK/message, capsule ID, and necessary graph digest; all public. This is a candidate serialized public algorithm at the abstract graph interface. For any original qualifying w, derive its Hamilton path P, multiply M in traversal order, hash the resulting matrix and unmask E. Frames cancel along P, and commuting T ensure every Hamilton path gives K despite different order and hence different local source states. This is not the prior linear mask equation and does not assume an inaccessible edge-map evaluator. It is nevertheless insecure.

## Screening: cover with transported cycles

Construct a public bipartite graph of possible directed edges, with left copies of all vertices except t and right copies of all vertices except s. Any Hamilton s-t path gives a perfect matching here. A public polynomial-time matching algorithm therefore finds some perfect matching on every TRUE input, without finding a Hamilton path. Its selected arcs decompose uniquely into one directed simple path from s to t plus disjoint directed cycles covering all other vertices: the degrees are out=1 except t, in=1 except s. A directed walk from s cannot enter a repeated vertex because each other vertex has in-degree one; it ends at t. The other components have all degrees one.

Let A be the public ordered product of M on the selected s-t path. For each remaining cycle Q with chosen base v, multiply its public edge matrices around Q to get

    C_Q = F_v^-1 (product of T_i for i in Q) F_v.

On every TRUE input the underlying undirected graph is connected, since it contains a Hamilton path. Find any undirected walk from s to v using the public graph, not necessarily the selected matching. For forward traversal use M_uv; for backward traversal use M_uv^-1. The walk product W_v is F_s^-1 L_v F_v, with L_v a product of token matrices and their inverses. Since all token matrices commute,

    W_v C_Q W_v^-1 = F_s^-1 (product of T_i for i in Q) F_s.

Consequently the following purely public polynomial-time matrix expression recovers the exact Build mask input:

    (product over cycles Q of W_v C_Q W_v^-1) A
      = F_s^-1 (product of T_i over all i != s) F_t
      = K.

This is not linear marginal averaging: it uses actual integer path/cycle cover, public invertibility and transport of closed-loop products. It succeeds for all TRUE graphs regardless of the hidden frames, choice of tokens, source correlations, native VK/message, auxiliary input, or hash placement after K. Thus hard-TRUE recovery fails against an ordinary classical adversary, hence also against QPT. Exact native signature recovery suffices to violate the target even if the native verifier admits alternate signatures. No representation from the adversary or QROM argument is needed. There is no independence premise between the frames and the source. The visible noncommutativity of edge matrices is not a defense.

FALSE synthetic control: graph vertices s,a,b,t and arcs s->t, s->a, a->b, b->a. Every vertex is weakly connected to s; the matching chooses s->t and the a,b cycle. There is no Hamilton s-t path because t can be reached only directly from s. Yet W_a=M_sa transports the a,b cycle, and the expression recovers K exactly. This is a graph-layer counterexample, NOT a claim that this graph is produced by a specific authentic BTC/SYS instance or that any source LC check fails.

## Screen the noncommuting-token repair

Replace the T_v by genuinely noncommuting matrices. The same serialized generator is still implementable and no longer has the above cycle-transport identity in general: W_v C_Q W_v^-1 now inserts L_v (product around Q) L_v^-1, not necessarily the unmodified product. This is an explicit algebraic change that invalidates the direct attack step. But the all-original-witness correctness identity is also lost: the path product is ordered, while Build must select a single target independent of witness. If two qualifying Hamilton paths differ by just exchanging adjacent vertices a,b while retaining the same prefix and suffix, equal targets imply T_a T_b=T_b T_a by cancellation of invertible prefix and suffix. More broadly each pair of witness orders gives a word identity that Build must enforce without enumerating original witnesses. The existence of noncommuting matrices by itself supplies neither such identities nor a common correction. Do not implement the commuting construction or treat this noncommuting variant as a surviving encoder.

A further precise candidate question is whether a particular original-source reduction has a publicly computable presentation of its all-accepting-path word identities, with nontrivial noncommuting representations in which the above path-cover expression is not an identity. That would require (i) a witness-independent algorithm generating those representations and a known common K for every original accepted path, not just one planted path; (ii) a computational full-public simulation or reduction showing that arbitrary recovery/forgery yields an actual original certificate or an independent justified QPT hash/native break, not just failure of the displayed cover attack. A presentation that encodes only independent local swaps may miss global witness changes; a public normal-form solver that computes K directly would again defeat the capsule. No such representation generator or security proof is supplied. Do not proceed to parameter sweeps or different matrix bases. The next useful work must address the common-value nonlinear correction itself, with actual serialized Build/Open and joint proof.

## Provenance and boundaries

Symbolic derivation only; no code or test counts, no source consensus execution, no external literature/web, no agent, no native signing, no measured duration. This is screening prior to implementation as required by the anti-spinning rule. It establishes failure of the exact transport candidate, not impossibility of hash-only source-specific WKEM or new source facts. No changes to the original three OR grounds, R316 correction, R225 slot scope, setup/native endpoint, authentication, DA or network assumptions. No qualifying user notification or ordinary PR comment. No production writes. The latest head was re-read unchanged and this new filename returned GitHub NOT_FOUND (404) at that exact SHA. Available single-file create tool has no expected-head field; use only a fresh path on the existing research branch, not overwrite, and verify returned commit and exact readback.