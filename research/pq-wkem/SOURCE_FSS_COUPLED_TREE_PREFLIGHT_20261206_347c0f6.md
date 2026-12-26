# Coupled public function-share tree — construction preflight, 2026-12-06

Status: NONQUALIFYING. Static construction/repair iteration; no implemented original-source release or QPT security theorem.

## Continuity and selection

Actual syscoin/PVUGC PR #1 open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start 347c0f6dd3b431b689ad624c39484de4313a7df6. Read exact head note SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md (blob 2f095d1ae5f00bd2ab94c3e9bda30e2f45492fe8) and substantive R225/R177/R176/R153 discussion. Scoped commit search for "function secret sharing" returned no matches; not evidence of novelty. No external literature/web, no full PR diff, no new Core source claims. Rechecked same head and unique note path absent (404).

Missing operation: serialize classical-PPT Build_inc(x,S) before future original witnesses, then public Open_inc(C,w)=S for EVERY qualifying original certificate, where S is the frozen safe native capability. Full-public FALSE and arbitrary hard-TRUE recovery/accepted native forgery security must hold.

Selection: try two coupled hash-PRG function shares for the complete ORIGINAL relation rather than independent garbled occurrence labels or special-soundness transcript transfer. The explicit intended change relative to R289's splice is one deterministic path driven by the entire serialized witness, with two share states advanced synchronously on each input bit; no independently selectable local truth-table labels. The output is the XOR of two terminal evaluations, not an optional check followed by access to S. Candidate compression would use correction words shared across prefixes. The preflight below locates the actual required correction and simulator before implementing any fixture. This is neither a proposed new generic FSS primitive nor an assertion of security of a known FSS construction with both keys public.

## 1. Target and exact cancellation-tree interface

Fix public statement x and a polynomial bound m on padded, canonically parsed evidence (length encoded, invalid encodings rejected). Write R_x(w) for the complete original OR relation, w in {0,1}^m. Use nonzero secret S in {0,1}^ell for exposition (a zero capability is not a secrecy challenge). Required two-share functionality:

    (k0,k1) <- Gen(x,S)
    F_0(k0,w) XOR F_1(k1,w) = S * R_x(w).

Both keys are PUBLIC, as are x, the native VK/message/context and other capsules. Rejecting inputs would return zero, accepting inputs S. Actual Open can parse and check as defense in depth, but this equality must itself hold without trusting that check. Standard single-share hiding is irrelevant; the joint view is the protected object. Hash-based two-server point functions with a privately selected known point do not supply Gen here: neither the accepting point nor the complete accepting set is known at Build. Replacing R by a point known at setup changes the every-original-witness requirement.

For each prefix p of length i, let state pair be (u_p,v_p), and let the residual r_p(z)=R_x(p||z). A candidate efficient two-share tree uses hash-derived expansion and per-level correction data, deriving a path without exposing independent occurrence labels. It would ideally compress each entirely rejecting subtree into a pair of cancellation-equivalent states and carry a noncanceling pair through other subtrees, with terminal difference exactly S for an accepting word.

This formulation is a restricted sufficient strategy for the release functionality, not a necessary property of all WKEMs.

## 2. Public cancellation-equivalence is the wrong invariant

Suppose a public efficiently computable test E_i(u,v,C) identifies exactly pairs whose two descendant outputs cancel for every suffix; equivalently E_i(u_p,v_p,C)=1 iff r_p is identically zero. The latter equivalence follows from the target equality and S != 0. Then the following is a straight-line classical algorithm, not an extractor assuming supplied query logs:

    p = empty
    if E_0(root0,root1,C): return no witness
    for i=0..m-1:
        derive pairs for p||0 and p||1
        if not E_(i+1)(pair for p||0,C): p = p||0
        else: p = p||1
    return p

Induction: at least one child of a nonempty residual has nonempty residual. Thus every step retains a nonempty residual, and the final p is an actual accepted original word. This takes O(m) public pair transitions and tests. It also distinguishes false from true at the root. If an approximation has only negligible error on adaptively visited pairs, the algorithm survives by a union bound; marginal correctness on independent random pairs is insufficient for that claim.

A literal tree representation with shared identical seed/control state on every rejecting residual and unequal state on every nonempty residual supplies E by equality, provided that equivalence is an exact invariant. This is not a claim about arbitrary DPFs or FSS: those may expose no such exact predicate, and a DPF generator may already know a point. It is specifically a failure of the proposed visible cancellation-state invariant for a hard original relation. Finding a real accepted witness would satisfy the syntactic recovery-or-witness disjunction, but would destroy the source's assumed practical hardness, so a proof that merely says "the attacker found an original witness" cannot justify this generator's usefulness. For arbitrary original instances where witnesses are hard to obtain, witness-free PPT Gen with this invariant would itself give a witness-finding algorithm. False-view simulability alone does not repair that.

One-sided equality (identical pair implies zero residual, not conversely) does not yield the above search; it could leave exponentially many unequal-but-zero residuals. That is the opening for a repair, not a proof that all branching-state constructions fail.

## 3. Attempted repair: never expose equal seeds; cancel only at outputs

Try separate salted hash expansions for two shares, so invalid prefixes need not have identical public states. A restricted correction scheme attempts to encode cancellation by a fixed layer/branch offset a_(i,b). Define normalized child states by

    u_(p||b) = G_0(i,b,u_p)
    v_(p||b) = G_1(i,b,v_p) XOR a_(i,b)

where the G values have lambda-bit output, G_0 and G_1 use independent domain-separated random-oracle inputs, and a is public. For the version that restores equality at the next layer on rejected subtrees, every such prefix p requires

    a_(i,b) = G_0(i,b,u_p) XOR G_1(i,b,v_p).

For two or more different prefix pairs with fresh distinct oracle inputs on both sides, these right sides are independent uniform lambda-bit strings in the ideal classical fresh-input experiment. For N such predetermined pairs, the probability that one shared correction works is 2^(-lambda*(N-1)). This is just the equality probability of independent strings; it does not extend to adaptively selected/programmed inputs or concrete SHA by assertion. Reusing inputs or constructing specially correlated states changes the experiment and requires its own correctness/security proof. This rules out treating independent salted expansions as though they automatically supported a common correction. Further, restoring recognizable equality on every rejecting residual returns to section 2.

The stronger proposed repair is to avoid equality at all internal layers and cancel only in the leaf output, using a public final correction selected by the actual source path. If each share has a terminal hash output, the precise missing correction function is

    T(C,w) = G_out,0(u_w) XOR G_out,1(v_w) XOR S*R_x(w).

One may set the second share's terminal output to G_out,1(v_w) XOR T(C,w). Correctness then follows, but merely specifying T is not constructing it. The builder could choose independently uniform terminal masks for rejecting paths and correlate them with S on accepting paths; materializing corrections per complete word takes exponential space and does not solve witness-free Gen. The honest evaluator can compute R_x(w) in polynomial time but cannot calculate the last term without a protected S. Giving it S in a public seed or using a publicly available S-dependent correction after a check is a bypass. Giving a concealed function that computes T from a witness is circular unless separately instantiated and jointly simulated. Treating hashes of independent seeds as correlated across all accepting and rejecting words is not a valid random-oracle proof.

An alternative is to merge residuals by the source verifier's syntactic circuit state. The builder can compile transition code, but a succinct description of possible verifier states is not a table of all reachable states. A final correction keyed only by the publicly named accept state can be evaluated directly unless possession of its actual hidden state is cryptographically tied to the complete original input. Publicly supplying both possible transition openings at each local gate to derive that hidden state returns to the R289 occurrence/label splice unless a joint whole-path invariant is separately established. Reject that implementation variant before fixtures. Merely hashing an opener-chosen full prefix into each local opening does not implement Build: the correction for a new prefix would need to be generated without a retained secret, and a freely computable correction must be checked against fabricated traces.

## 4. Simulator and next construction requirement

A successful version would need an independently justified coupled hash-state update with the following simultaneous properties: (a) witness-free generation of a compact public capsule, (b) cancellation for every rejecting full input without an efficient test for whether an arbitrary residual has any accepting extension, (c) the same nonzero S difference for all original accepting inputs, (d) security of the combined pair of keys and every correction under arbitrary joint evaluation, auxiliary inputs, native VK/message, selective openings and sibling capsules. Standard FSS single-key simulation says nothing about (d). In the public two-share case the adversary can run the share algorithms on different words, inspect seeds and derive arbitrary partial paths; proof must not restrict the adversary to synchronous evaluation. No simulator for these jointly correlated outputs was constructed. Neither hash PRG security nor a QROM fresh-input calculation implies it.

A possible next avenue only if a genuine new correlation is supplied: a hidden cancellation-equivalence invariant (not publicly decidable and not merely a private evaluator) with public state update and terminal correction, whose joint distribution can be simulated without S on false instances and yields an arbitrary-QPT recovery/forgery reduction on hard-true instances. The needed mathematical change is a concrete way of generating that correlation from the ORIGINAL source relation without knowing or enumerating witnesses. Do not dedicate another run to standard DPFs with known points, explicit residual tables, additional per-prefix corrections, larger PRGs, or ordinary one-key FSS security.

This iteration stops at construction preflight; no executable cryptographic checker, test, agent or new source audit was invoked. It is not a new impossibility theorem for source-specific hash release. No generic-NP claim. No production edits, qualifying notification or ordinary PR comment. All original three OR grounds, strict source relevance, R316 coverage-only correction, R225 endpoint scope, exact frozen capability, malicious setup/DA, one honest erased N-of-N and arbitrary full-public QPT conditions remain unchanged.
