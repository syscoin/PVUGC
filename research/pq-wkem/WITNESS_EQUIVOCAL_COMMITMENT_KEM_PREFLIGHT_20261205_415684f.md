# Witness-equivocal commitment as a KEM entry — preflight

2026-12-05. NONQUALIFYING. No original-source release construction.

## Scope and provenance

Actual PVUGC PR #1 was open, draft and unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 415684f6bf72dd61145b71d6e0db49ddee6f100b. Read recent substantive PR comments through R225; read exact head note HIDDEN_TRANSPOSITION_RELEASE_PREFLIGHT_20261205_8616061.md, blob 5a45a900815635170815e9fda9ddaf18b4898684. Scoped commit searches for public rerandomization, homomorphic encryption, key regression, authenticated encryption, functional encryption, randomized encoding, hash chain, equivocation, instance-dependent commitment, trapdoor commitment, lossy, PSM, CDS and Beaver returned no matches; not a comprehensive historical search or novelty claim. New note path returned NOT_FOUND (GitHub 404) at the start. No external literature/web, other-repository access, Core source changes or consensus claims.

Missing original operation: classical PPT Build_inc(x_W,S) before qualifying original witnesses are known, public Open_inc(C,w)=S for EVERY qualifying original witness, where S is one safe precommitted native capability or its DEM key, with full-public FALSE and hard-TRUE security. The original x_W and R_x must include the three independent OR grounds and all admission, claim relevance, maturity, ancestry and deadline rules; no substitute source credential. Retain R316 corrected coverage scope, R225 endpoint scope, malicious setup, joint auxiliary/capsule and native signature requirements.

Selected mathematical change: rather than transport secret state through a hidden-point network, use a **witness-equivocal structured commitment with an already public opening**. A qualifying entire witness would produce a second, semantically different opening. Try to make the difference between openings carry a single precommitted key. This avoids the previous random hidden-entry hit requirement at the level of producing the alternate opening; it also does not start with private coefficient evaluations or independently selectable wire labels. The actual KEM correlation, not merely a verifiable alternate opening, must be constructed. Preflight before implementation.

## A. Concrete alternate-opening interface

Use a deterministic polynomial witness-preserving reduction of the complete bounded original verifier to directed Hamiltonian cycle. Denote graph G=(V,E) and maps F_x(w) and Extract_x(cycle). Require both directions: every admitted original witness maps to a cycle and every cycle maps to an admitted original witness. This is a proposed use of an NP-completeness reduction, not a claim that the pinned original circuit, reduction, parser or extractor was implemented here. The algebra below is for any graph with those two maps; it does not change the target to graph Hamiltonicity or prove a general WE primitive.

For |V|=n, choose a random permutation pi and independent lambda-bit opening salts r_ij. Let b_ij be the adjacency bit of pi(G). With canonical encoding and domain separation set

    A_ij = H("adj", context, i, j, b_ij, r_ij).

All n^2 commitments are public. A graph opening O_0=(pi,{r_ij}) is public as well. A distinct kind of opening O_1 is a Hamiltonian cycle of pi(G), together with r_ij for every selected edge. Its verifier checks exactly n distinct vertices, closure, and the n commitments opened as bit 1. Given an arbitrary valid original witness w, map to F_x(w), apply pi and copy the selected opening salts out of O_0. This is a real polynomial-size public alternate-opening operation on the proposed graph layer. It uses no secret evaluator, shared hidden point, online signer or independently invented hash puzzle.

Straight-line security of the *alternate-opening proof*, not of a KEM: given any accepted O_1, examine the public O_0. If an accepted edge has b_ij=0, the two distinct canonical hash inputs with the same A_ij are an explicit collision. If all edges have b_ij=1, the inverse permutation maps O_1 to a genuine cycle in G, and a correct Extract_x produces an original certificate. This statement needs no adversary query log, rewinding or representation of an internal secret. A classical accepted output from an arbitrary QPT algorithm is enough for this syntactic extraction; quantum collision resistance is a separate hash assumption. It assumes the graph reduction and public graph opening are correct and checked. It proves neither actual source admission nor key recovery security. A capsule that only produces this proof is not the required operation.

## B. Attempt to turn the semantic alternate opening into key material

For a cycle c let L(c) be the n salts selected by it, sorted by canonical edge index rather than traversal start. Try

    k_c = H("cycle-kem", context, encode(c), encode(L(c))).

This avoids treating the receiver's verified predicate bit as the key. Distinct cycles give distinct hash inputs regardless of salts. In a random-oracle model, for two distinct fixed cycles with inputs sampled independently of that domain of the oracle, the two outputs are independent uniform lambda-bit values. The chance of equality is 2^-lambda. This is a specific distributional correctness failure, not an assumption that concrete SHA has programmable random-oracle behavior. Build cannot select the single DEM key this way before knowing the valid cycle. If it samples k independently, even one fixed valid cycle yields k with probability 2^-lambda in that model. If it chooses a reference cycle to derive k, the construction needs a witness at Build and still excludes other cycles. This violates the actual EVERY-witness condition, even if the underlying alternate-opening proof has perfect completeness.

One could encrypt the same S under every k_c with a publicly accessible dictionary. This is explicit in principle but requires enumeration of valid cycles, and the number of possible cycles is factorial in n even for the complete graph. No polynomial dictionary or generator is supplied. The anti-spinning rule excludes testing a larger witness table or another cycle hash to address this failure.

## C. Exact invariant-key repair and why it is rejected before testing

Change the commitment generator so all outgoing edges from vertex i use the same random salt t_i, with edge position retained in the hash domain:

    A_ij = H("adj", context, i, j, b_ij, t_i),
    k = H("vertex-kem", context, t_1 || ... || t_n),
    E = DEM.Encrypt(k, S; context).

Build samples the t_i, constructs A, publishes O_0 and E. Open uses the whole alternate opening to collect one t_i from each outgoing edge, orders by source vertex, computes k, decrypts E. Every Hamiltonian cycle visits each vertex exactly once; therefore this repairs the unequal-key equation from B, without finding a cycle at setup. Independent salt reuse does not require a hash collision for correctness, and no same-message native forgery issue is used in the attack.

But O_0 itself gives all t_i. An attacker ignores the cycle predicate, derives k directly and decrypts E. This is an immediate full-public attack on FALSE and hard-TRUE. Removing O_0 but publishing openings of every present edge instead does not repair the problem: for any graph in which every vertex has an outgoing edge, choose one such edge per vertex, without checking that they form a cycle. For a directed graph with two disjoint directed 2-cycles, every vertex has an outgoing edge and no Hamiltonian cycle, yet the same key is exposed. For any Hamiltonian graph the public extraction also works without finding a Hamiltonian cycle. This variant has the already-recorded local-label/affine-style mixing issue in a new representation; reject it now, no larger fixture, parameter search or implementation. Omitting the plaintext cycle check is not a hash break.

For the usual two-opening proof in A the second opening is a different *semantic* representation of already public salts, not a second opening to different data at an individual hash commitment. Equivocation therefore does not magically disclose hidden setup coins. Requiring a selected edge to be opened with a different salt r'_ij while the public O_0 already contains r_ij would demand an actual hash collision if the same adjacency commitment must verify and the encodings differ. Valid original witnesses need not break the chosen hash. Appending a fresh secret auxiliary field to O_1 and demanding a commitment opening to that field merely demands knowledge of the desired capability; it does not generate it.

## D. Joint distribution and next repair criterion

Consider a two-stage repair: replace O_0's salt disclosure by an independently sound certificate of graph consistency, and provide edge openings only as a function of the whole original witness. This removes the public-salt extraction premise in C. But public Open then needs to obtain fresh secret t_i for every i selected by a valid cycle. A simple hash lock H(context, w) on t_i cannot be computed at Build for all unknown witnesses; a publicly computable mask depending only on the edge index is accessible without the whole witness. The exact missing correlation is now

    Setup(x; rho) -> (A, P, E, {t_i} private),
    for EVERY R_x(w)=1:
        WholeOpen(P, w) -> a valid alternate opening with salts
                          from which ordered t_1,...,t_n are obtained.

P must be actual serialized public bytes, with arbitrary-QPT hard-TRUE recovery and accepted forgery reduction to an original certificate or independent justified break. In particular every edge salt used by a whole opening must be simultaneously bound to the SAME original witness without independent edge-label extraction, and the simulator must reproduce all public consistency evidence, native VK/message, auxiliary source coins and related capsules. A simulator which simply generates unrelated salts and hidden commitments cannot answer a real whole opening consistently. In the explicit exposed-salt variant the attack checks DEM correctness and trivially distinguishes challenge plaintexts; in the hidden-salt variant neither a public WholeOpen nor a joint simulator exists as specified. No assertion of impossibility for witness-equivocal commitments generally, non-black-box hash constructions, or source-specific computational WE.

This preflight differs from the previous hidden transposition approach by producing a semantic alternate opening from every witness using fully public graph data, then testing whether its randomness can carry a secret. It reaches a definite negative result for two concrete key choices and identifies why semantic proof extraction does not compose with key extraction. It is not the missing advance. Next work should not repeat another cycle-salt basis, public opening aggregate, graph embedding or larger graph. Only revisit this direction with a new concrete witness-dependent salt recovery operation that does not expose local salt labels, together with its simulator, or with a different mechanism that changes the entry premise entirely.

Analytical preflight only; no checker, agents, native signature, source/consensus tests or implemented original circuit. No ordinary PR progress comment.
