# Noncommutative whole-source Hamiltonian invariant preflight — 2026-11-30

Nonqualifying static construction/repair iteration. No completed WKEM, source consensus claim, or deployment claim.

## Selection and provenance

Actual syscoin/PVUGC PR #1: open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 66d2ac5ec0531dd3e6bb32cb681ea6762ca4d7ce. Read PR metadata and recent substantive R176/R177/R225 comments, start commit's note path, and exact SOURCE_FUZZY_CENTER_PREFLIGHT_20261130.md (blob 291cd0949a55ae7e8e9846d49b1fd1aa66e9c3b8). Re-read PR metadata: unchanged; this new path returned NOT_FOUND/404. Static derivation only; no external literature, web, Core claims, tests or subagents.

Missing operation: serialized classical-PPT offline Build(x,sigma_cancel) and public Open(C,w) for every original qualifying certificate, returning the same native capability, with arbitrary QPT full-public recovery/forgery security. V denotes the complete original three-ground OR verifier, including admission, relevance, maturity and claim scope. Do not replace V by a weaker relation. A bounded verifier can in principle be compiled to a directed Hamiltonian-cycle decision relation by classical circuit-to-NP reduction; the following is a conditional gate preflight for any witness-preserving such reduction, not a concrete compiler or assertion about deployed source. If this gate succeeded, source extraction would still require the reverse reduction and full public proof.

Explicit mathematical change from R327 low-degree additive private coefficients and R289 local garbled-label splice: try public **noncommuting permutation transport** along a single complete certificate path, with a common hidden invariant of the resulting permutation, not a sum, linear reconstruction, fuzzy center, or separately released bit labels. Independent vertex conjugations conceal the coordinate system across edges, and the path-ordered product depends nontrivially on the witness. Star transpositions do not commute. The common invariant is their support, not the product itself, so varying witness orders can recover the same key. There is no private evaluator or inaccessible oracle. Before building a source compiler or fixture, test the joint-public simulator boundary, in particular whether a distinct attack can recover this invariant without any accepted path. No discrete-log assumption or hardness of permutation groups is used.

## 1. Literal candidate and exact correctness

Let G=(V_G,E_G) be a public directed graph with m>=2 vertices and designated root s. A qualifying original certificate w is to map to a Hamiltonian cycle rooted at s, visiting every vertex once before returning to s. Every such cycle must reverse to an actual qualifying certificate under the intended compiler. Fix ambient N>=m+1, polynomial in input/security parameter. Permutations are explicit tables on [N], composed right-to-left. Build chooses distinct uniformly sampled secret points a,b_v (one b per vertex) and independent uniform permutations P_v on [N]. Let Q_v=(a b_v), fixing other points. For each directed edge u->v publish

    T_uv = P_v Q_v P_u^{-1}.

Set S=P_s({a} union {b_v : v in V_G}). Set K=XOF(ctx, canonical_sorted(S)), E=sigma_cancel XOR K, domain-separating the mask with full public claim/capsule/native message context. The capsule is (G,s,N, all T_uv, ctx,E). Build does not need a future cycle, witness or source secret. It erases temporary permutations and points. Sampling and explicit table construction are classical polynomial operations. This is a diagnostic gate with unspecified concrete security parameters; even a hypothetical sufficiently large hidden-support entropy does not affect the attack below.

Open obtains a cycle v_0=s,v_1,...,v_m=s from w; optional full V check is not a security boundary. Compute

    T = T_(v_(m-1),v_m) ... T_(v_0,v_1)
      = P_s (Q_(v_m)...Q_(v_1)) P_s^{-1}.

The Q factors are distinct star transpositions with common pivot a. Their product in any order is a single (m+1)-cycle on {a,b_v}, fixing the rest. Proof by induction: multiplying a cycle containing a by a transposition (a b) on a previously fixed point b inserts b into that cycle; base case a single transposition. Conjugation maps its support to S. Thus Open can compute support(T) by scanning the permutation table, derive exactly K, and recover the same precommitted sigma_cancel for every Hamiltonian cycle, regardless of its order. No equal source hash or common preimage is required.

## 2. Full-public bypass through short closed walks

The intended noncommutativity is genuine: for distinct b,c, (a b)(a c) != (a c)(a b). An ordinary additive cycle-cover sum attack is not the analysis for this candidate. Nevertheless the invariant rather than the ordered product is the cryptographic release input, and it can be accumulated from arbitrary closed walks.

If G contains a Hamiltonian cycle, G is strongly connected. In ANY strongly connected directed G, the following deterministic public algorithm recovers S from the serialized edge tables without a Hamiltonian cycle, certificate, native forgery, hash inversion, source secret, or hidden evaluator.

For each v != s find simple directed paths A_v:s->v and B_v:v->s, using ordinary graph search. Concatenate them to a closed walk W_v. The destination vertex v occurs exactly once in W_v: it is the last destination of A_v and is not revisited by simple B_v. The root s is likewise a destination exactly once. Other vertices may recur. Compute public ordered product M_v of T along W_v; telescoping is exact for repeated vertices too:

    M_v = P_s (product of Q_destination along W_v) P_s^{-1}.

All factors move only the original point set, so support(M_v) subset S. Moreover b_v is moved by exactly one factor, Q_v, and every other factor fixes b_v. Starting with b_v, the unique Q_v sends it to a; subsequent factors cannot return it to b_v (a permutation fixing b_v cannot send a different point there). Thus P_s(b_v) belongs to support(M_v). The same argument includes P_s(b_s). This does not require the two paths to be disjoint, a Hamiltonian cycle, or a valid original certificate.

Choose additionally a nontrivial simple directed cycle through s, which exists in a strongly connected graph of at least two vertices. It can be obtained from a non-self outgoing edge and a simple return path to s. Its destination vertices are distinct; its product is a single star cycle and moves a. Hence P_s(a) appears in its public support. Equivalently one can use a shortest nontrivial return walk, which is simple apart from the endpoint.

Taking the union of these public supports yields **exactly S**, because every support is contained in S and every point of S is covered. Compute XOF(ctx,canonical_sorted(S)) and XOR E. This returns the exact frozen signature/capability, not merely another signature of the same message. Runtime is polynomial: O(m) ordinary path searches, O(m^2) explicit permutation compositions each O(N), plus support scans. A classical attacker is a QPT attacker. There is no query logging, representation disclosure or internal-state extraction assumption.

A FALSE diagnostic graph is a bidirectional star with center s and at least two leaves, no other edges. It is strongly connected but no Hamiltonian cycle exists, since a leaf can only return to s. The attack recovers S in that graph. This is an explicit counterexample to general Hamiltonian-graph security, not a claim that an actual compiled false Syscoin statement yields this graph. More importantly, for every TRUE original statement represented by the proposed witness-preserving graph compiler, the graph is strongly connected and the attack succeeds regardless of the hardness of finding the original witness. The algorithm gives no satisfying cycle or original certificate. The gate cannot establish hard-TRUE security by source-certificate hardness. If the source witness were already efficiently discoverable, that would not supply the sought hard-TRUE gate.

## 3. Repair boundary and simulator

The obvious repair of hashing the full ordered product instead of its support removes the specified attack only by sacrificing correctness: different Hamiltonian orders generally yield different permutations (already different products for two swapped distinct star factors). For generic cycle orders, equality of masks would then require equal hash outputs or separately programmed correlations not provided by this Build. Canonicalizing all such products by sorting their support restores correctness but restores the exact support-union attack. Cycle length/parity alone is publicly known. Increasing N or adding further independent conjugation layers without changing the telescoping/support invariant does not affect the attack; do not spend another run implementing those variants. A huge implicit ambient permutation domain is not a repair without a classical-PPT serialized public evaluator AND support normalization; hiding the coordinate maps behind an opaque ideal evaluator violates the task.

In a full-public simulation the edge tables and all short-walk products are available jointly. The release input S is a deterministic efficiently computable function of those public tables on strongly connected instances. It therefore cannot be treated as a hidden independent XOF input. An independent-label or single-product marginal does not prove security; in this construction there is an explicit classical exact recovery. Auxiliary information, siblings, malicious setup, native VK correlation and QROM programming are unnecessary for the attack. The optional original verifier check after raw recovery cannot repair it.

A genuinely different repair would need a polynomial public noncommutative transport whose *common* normalization survives all Hamiltonian orders but cannot be generated by polynomially many inconsistent closed walks or other arbitrary public computations, plus a joint simulator/extractor tying normalization recovery to an original certificate. Neither a new invariant named but not implemented, nor a private oracle computing it, is such a repair. The present failure is specific to the star-support construction; it is not an impossibility theorem for noncommutative encodings or hash-only source-dependent release.

## 4. Handoff

Rejected at preflight; no fixtures or parameter sweep. The explicit correctness equation and the distinct public support-union bypass are preserved to avoid revisiting this variant. No source-scope weakening, no concrete source compiler, no actual native signature, no full-public QPT proof. R316 remains coverage-only; R225 remains an endpoint-scope constraint. Original three grounds, setup correctness and erasure, multi-capsule security, native forgery, graph/activation binding and network assumptions unchanged. No qualifying missing advance and no ordinary PR comment.
