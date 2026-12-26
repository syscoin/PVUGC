# Public paired-tree release preflight — 2026-12-26 UTC

Nonqualifying construction iteration; no ordinary PR comment.

## Selection and provenance

Actual PR #1 start: syscoin/PVUGC, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 72c76c142c9fc1d75630bb45e522c95daef88d8e. Read PR metadata, single-head changed-file metadata, NATIVE_MERKLE_GRAFT_PREFLIGHT_20261225_44ac6c2.md (blob 462578c499f778cd89b1208c48964113d7b3671d), and substantive comment tail R153/R176/R177/R225. Rechecked head unchanged and this destination absent (NOT_FOUND/404). No external search, new Core source reads/claims, agents, executable checks, or native signing. All analysis below is algebraic, not measured testing.

Missing operation: serialize a witness-dependent evaluation of a common hidden cancellation pad K for every original qualifying certificate w, with no privately available evaluator or post-setup label issuer. Explicit mathematical change from R289 split-mask and R327 low-degree private coefficients: try a paired pseudorandom seed tree in which the two streams are evaluated along the SAME complete framed original certificate, and rejected paths cancel by identical-state coalescence rather than by summing separately usable local masks. The only release value is a terminal XOR of two full-path outputs. This avoids the premise of local-label splicing in the honest algorithm, but both serialized keys must be public, so a one-key function-secret-sharing proof is not sufficient. First derive an explicit hash-only update and its generator; do not implement a larger fixture unless that generator can work for unknown original witnesses and the joint view survives.

Let R_x(w) be the exact bounded ORIGINAL three-ground verifier; fix an injective padded framing of all admitted certificates into n bits, including branch selector and lengths. Invalid framing rejects. No restriction to a unique proof, no new source commitment or issuer. Desired capsule: D and paired tree T, with D = sigma_cancel XOR K (for the actual signature length, or a domain-separated expansion of a uniformly sampled nonzero pad seed K). Desired terminal reconstruction E(T,w) = K if R_x(w)=1, and 0 otherwise. Nonzero K is essential; in the expansion case D uses the seed only via its domain-separated expansion. Merely having a deterministic rejected terminal output does not prove security of T. Native VK/message and context remain public and fixed; a simulator has to reproduce their joint distribution with T,D and all related capsules.

## 1. Concrete paired-tree update

Use a public hash-based expander G(s) with two framed child outputs (g_b(s),h_b(s)) of lambda+1 bits each. h_b is a control bit. Give each evaluator a root (s_j,t_j), j=0,1, with independent seeds and t_0 XOR t_1=1. Both roots and the shared correction words are serialized. At level i, child b of each stream is

    s'_j = g_b(s_j) XOR (t_j * u_i)
    t'_j = h_b(s_j) XOR (t_j * v_(i,b)).

Here multiplication by a bit means either the all-zero mask or the operand, and u_i is a lambda-bit correction. Let H_o be a domain-separated terminal hash into the pad space. With common terminal correction d, the paired output is

    E(T,w) = H_o(s_0^w) XOR H_o(s_1^w)
             XOR ((t_0^w XOR t_1^w) * d).

A pair with both seed and control equal is dead: it stays equal under any subsequent shared corrections, including corrections indexed by the common prefix or jointly computed from both states. Its output is exactly zero. This cancellation is independent of the values of the dead seed. A live prefix is one whose complete pair is unequal.

For a SINGLE KNOWN accepting path a, the exact generator at its live prefix chooses keep=a_i and lose=1-a_i:

    u_i = g_lose(s_0) XOR g_lose(s_1)
    v_(i,b) = h_b(s_0) XOR h_b(s_1) XOR [b=keep].

Indeed, t_0 XOR t_1=1 on the live prefix, so the losing pair has equal seeds and equal controls, and the kept pair has unequal controls. Compute the new live prefix by the same update. Finally set

    d = K XOR H_o(s_0^a) XOR H_o(s_1^a).

Thus E is exactly K at a and zero at every other leaf, even if some hash outputs collide. Build and Open for this single-point template have linear numbers of hash calls and correction words in n. This is a known-point construction only; it is NOT Build_inc for the original relation, and it is not secure when both keys are public: anyone can follow the unique child whose controls differ, reconstruct a, and evaluate E. The example makes the intended alternative transport concrete without claiming an independent primitive for the missing operation.

## 2. Proposed repair for multiple unknown original certificates

To avoid the unique path and retain whole-witness binding, try to allow both branches to stay live where appropriate and replace the single level word by a public prefix-dependent shared correction generator U(T,p,s_0,t_0,s_1,t_1), with terminal correction V(T,w,states). Both functions would be ordinary serialized classical-PPT code, not secret evaluators. No restriction on the number of original witnesses. A reasonable first strategy is to have one live pair for each prefix with at least one accepting extension, and to kill the other prefixes. At a parity-one node, for a child that should die, the necessary seed equation is

    u = g_b(s_0) XOR g_b(s_1).

If both children should die with one common u, both right sides must equal; otherwise use separate per-child seed words. To keep a child live, impose parity one with v_b = h_b(s_0) XOR h_b(s_1) XOR 1. To kill a child set its parity zero and enforce the seed equation. A branch-specific word does remove the common-u algebraic restriction, so no coefficient/basis repair or larger random fixture is relevant. The actual unresolved generator task is now selecting child survival and arranging terminal normalization without the future original certificates.

A naive exact frontier generator requires the extension predicate

    Ext_x(p) = exists z of length n-|p|: R_x(p||z)=1.

A polynomial-time public Ext_x would itself solve search by walking into a child with Ext=1, with at most 2n calls. Unlike the original finite-certificate verifier, Ext is not a check on supplied evidence. Giving Build or Open an Ext oracle would change the original task. If Build explicitly computes the frontier, it has the same issue. If Build lists per-prefix correction words, its size grows with the represented frontier, not the original verification circuit. No guarantee of polynomial size or a generator from actual BTC/AuxPoW/burn commitments was established.

A more favorable repair is to retain dummy live prefixes, so live status need not mean existence of a valid extension, and delay actual verification to the leaf. It is important that this does not need an Ext oracle in the definition of Open. But check the terminal equation on the full view. At every valid parity-one leaf,

    V(T,w,states) = K XOR H_o(s_0^w) XOR H_o(s_1^w).

At invalid parity-one leaves, zero output instead requires V = H_o(s_0^w) XOR H_o(s_1^w). Since both seeds and controls are public computable, V's required value is exactly the original witness-controlled correlation, masked by a public value. The tempting implementation using R_x(w) to select K or 0 would disclose K in the serialized public code or leave its evaluation uninstantiated. The equation does not itself rule out a different independently justified compiler for V; it shows why the particular correction-by-public-seeds recipe has not supplied one. A single fixed d works only when the terminal hash XOR is constant across the relevant valid leaves, and on any live invalid parity-one leaf that hash XOR would have to equal d. No such invariant follows from G being a PRG or from original source authentication. Setting the hash XOR using only a public common source value also fails to hide K from d.

## 3. Joint-view preflight, including dummy prefixes

There is a separate issue with trying to make the full paired-tree correction dictionary practical by limiting the number of live prefixes. Suppose the shared transition, even with per-prefix corrections, preserves equal pairs and the terminal evaluator cancels equal pairs. Suppose the total number L of live prefixes of length 0 through n is polynomial. Then a deterministic public search algorithm:

1. Starts with the serialized root pair and empty prefix.
2. Expands both children of each live prefix, retaining exactly those whose complete pairs are unequal.
3. At each retained full-length leaf, runs the original R_x on the actual framed certificate, returning a valid one if found.

This takes O(L) transitions plus at most L original verifier calls. Every valid leaf must have nonzero paired output K, hence it cannot have an equal pair at any ancestor. Thus the search finds an original witness on every TRUE instance on which the stated completeness and L bound hold, regardless of dummy prefixes, hash collisions, or whether terminal control parities were randomized. This is a classical public algorithm, also available to a QPT attacker. It uses no adversary query log, hidden key or representation.

Careful interpretation: this search actually finds ORIGINAL evidence, so it is not a demonstrated unauthorized recovery *without* evidence and not a FALSE attack. Rather, if an honest classical-PPT generator for this template uses only x and an independently chosen nonzero K, the generator plus the public search is an original-witness search algorithm from x alone. On a source distribution independently assumed hard to search, this contradicts simultaneous completeness, polynomial live-frontier bound and witness-independent PPT generation. If generation needs extra source-correlated information not available from x, this implication requires that information too; it cannot be used to claim hardness of that altered source distribution. There is no general lower bound here for arbitrary serialized hash-only evaluators with exponential implicit live frontiers. Equality-pruning is only a property of the explicit paired-state template.

This identifies a concrete attempted repair of the known-point construction: many live branches with dummy prefixes and delayed terminal testing. Polynomial sparse-frontier versions fail the stated hard-search premise, while allowing exponentially many implicit live prefixes avoids that particular public traversal but has not furnished the terminal correction generator above. Neither one-key FSS privacy nor the PRG security of an individual stream gives a simulation of both public root seeds and both complete evaluation states. In particular, a hybrid replacing just one seed stream by random cannot preserve their paired-output correlation on every hard-TRUE witness without proving a new joint statement. No QROM programming, concrete SHA claim, or QPT extractor has been established.

## 4. Handoff and unchanged original obligations

Do not rerun the known-point/sparse-frontier construction with a bigger tree, new seed lengths, branch-specific words, or more random dummy branches. The candidate mathematical change (full-prefix paired cancellation) was evaluated before implementing any fixture. The next useful direction would require an explicit witness-independent generator for a non-sparse joint correlation, where the hidden common output can be justified in the entire public view without assuming precisely that release property. Neither the paired evaluator nor a separately specified terminal correction oracle qualifies. A genuinely different carrier may be necessary.

All three original independently sufficient grounds stay unchanged, including actual qualifying Syscoin inconsistency/tag fault without greater Syscoin work; R316 remains only a coverage regression, not an LC flaw. No changes to maturity policy, authenticated burn refutation, source parsing or source admission, nor any claim of deployment. No change to the one-honest N-of-N boundary, R225 slot-global versus activation-bound native message, malicious setup correctness/DA before funding, network inclusion assumptions, or requirement that Bitcoin see only ordinary native signatures. A complete solution must still handle full joint QPT recovery and native forgery, auxiliary data, malicious source coin retention, sibling capsules/selective openings and the same fixed native capability for every qualifying witness. No complete Build_inc/Open_inc, full-public security, independent QPT theorem, or general impossibility claimed. Preservation is not progress.
