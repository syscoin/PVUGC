# Joint-public distributed point-function cancellation carrier — 2026-12-03

NONQUALIFYING. Static construction and repair preflight only. No secure original-source Build/Open, native capability implementation, full-public QPT theorem, or ordinary PR comment.

## Selection and provenance

Actual PR #1 head a5fd6615826f361bce84b3c2d47846277f356e78, open/draft/unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments R176/R177/R225, exact head OPENER_GARBLING_TRANSPORT_PREFLIGHT_20261203.md (blob fa954dfcf36caca028ca6c5571e5c1aacbc05be6), and exact-head COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md and HASH_CONTINUATION_DIAMOND_PREFLIGHT_20261203.md. Narrow commit search "DPF" returned no matches; this is not proof of archival novelty. Destination returned 404 at head recheck. No web, external literature, agent, numerical fixture or new Core source claims.

Exact missing operation: Build without future ORIGINAL certificates, serialize both public evaluation lanes, and recover the same precommitted native cancellation capability S on every qualifying original certificate. Mathematical change from independent occurrence labels/R289: maintain two synchronous GGM-like seed states for the entire input prefix, with invalid subtrees canceled by exact equality of both complete states rather than by a sum of independently chosen intermediate labels. Unlike the preceding opener-garbling attempt, there is no later circuit translator. Test whether point-function correction words can be generalized to the original verifier without disclosing a prefix-search oracle, requiring witness enumeration, or leaving a hidden normalization evaluator. This is not an isolated DPF efficiency or packing exercise.

Grant a deterministic bounded complete verifier V_x of all three original independently sufficient OR grounds, on fixed-length canonically padded original witness encodings. This is a diagnostic interface, not an implemented BTC/SYS consensus circuit. No changes to work comparison, source relevance, LC depth, finite burn refutation, or malformed-wrapper authentication. All domains and final native message/VK bound to ctx.

## 1. Actual hash-only point carrier and joint exposure

For the diagnostic point case alone, Build knows target alpha in {0,1}^n. Start independent lambda-bit seeds s_0,s_1 and tags t_0=0,t_1=1. Let G(s) deterministically expand using domain-separated hashes into (s_L,t_L,s_R,t_R), with lambda-bit seeds and single-bit tags. Write (u_j^b,v_j^b) for the expansion in lane j, branch b. At the current live target prefix, let a be the next target bit and l=1-a. Store public corrections

    c_s = u_0^l XOR u_1^l
    c_t^b = v_0^b XOR v_1^b XOR [b=a].

Each lane updates on chosen branch b by

    s'_j = u_j^b XOR t_j*c_s
    t'_j = v_j^b XOR t_j*c_t^b,

where tag times a string means that string if 1 and zero if 0. Both updates use the old tag. Since the live parent tags differ, on branch l the new seed XOR is zero and the new tag XOR is zero. On branch a the new tag XOR is one. Once complete states match, the same deterministic expansion and same correction words keep them matched on every continuation. Continue Build on a. At depth n, let F(s)=Expand(H(final,ctx,s),len(S)), and publish W=S XOR F(s_0*) XOR F(s_1*) for the live terminal states. Each lane outputs F(s_j) XOR t_j*W. XOR the two lane outputs. This returns S on alpha and zero on every other n-bit input, exactly, without any independent intermediate-label selection. All operations are classical PPT in this point case.

However, if both evaluation keys (root seed/tag and all corrections) are public, an arbitrary reader evaluates both children at each live prefix. Exactly one has tag XOR one, so follows it, recovers alpha and evaluates to S in O(n) expansions. No independent hash break or QPT extraction assumption is needed. This is a joint-public property, not a break of single-key DPF privacy. If alpha itself is a qualifying ORIGINAL witness this search does output a certificate, rather than demonstrating recovery without one; the problem is that Build already required alpha. There is no witness-independent setup or future coverage. Do not implement the known-point case as a bridge candidate. If instead alpha encodes a setup-known synthetic proof, the extracted alpha is not ORIGINAL. Keeping one root key private would require the unavailable online lane.

## 2. Attempt a relation-dependent live-prefix tree

Replace the unique target by the set A_x={w: V_x(w)=1}. Ideally maintain unequal tags at each prefix having an accepting completion and equal complete states for prefixes with none. At any live parent p, let q_b(p) be whether child pb has an accepting completion. The tag equations become

    c_t^b(p) = v_0^b(p) XOR v_1^b(p) XOR q_b(p).

For every killed child q_b(p)=0, exact seed cancellation requires

    c_s(p) = u_0^b(p) XOR u_1^b(p).

Unlike the point case, both children can live, or both may die if live means an overapproximation of feasible prefixes. A single level correction generally cannot satisfy different parent-specific seed and tag equations. Even for a single overapproximate live parent with two dead children, one shared seed correction requires the two child seed XORs to coincide; in the diagnostic fresh independent expansion experiment that event has probability 2^(-lambda). This calculation is conditional on fixed distinct input seeds and independent unused G branches; it is not a bound on an adaptive malicious Build or concrete SHA. Separate per-branch corrections remove that narrow conflict, and separate per-prefix corrections remove conflicts between parents. Test that repair next instead of repeating seed/basis fixtures.

If live is EXACT existential completion, a capsule satisfying those semantics with both keys public gives a polynomial-time search on every true x: choose any child whose tag XOR is one, until a full valid witness is obtained. Rejecting a false root can be signaled separately; on true instances this deterministic traversal never hits a dead end. Thus an efficient witness-independent Build plus this live-prefix invariant would itself give an efficient search algorithm (including Build randomness and correctness failure probability) for the diagnostic relation. This is an obstruction under a hard-source search premise, not an unconditional complexity separation, and not an unauthorized-recovery counterexample when the traversal actually yields ORIGINAL evidence. The original future-source setting provides no trapdoor for such a prefix oracle.

Use a local admissibility overapproximation instead: a prefix can remain live even if no accepting completion exists, so finding a live terminal might genuinely require finding source evidence. At the terminal require exact V_x(w), including the complete original authentication checks, to determine whether to kill the pair. The public evaluator may compute q_b(p) from the prefix and both lane seeds; publishing both roots makes that information available, so ordinary public branch checks are implementable. Merely enforcing the checks in Open is not enough: all raw evaluation and final correction data are accessible. The remaining issue is the common secret terminal pad, not the prefix check.

## 3. Test common-pad repair

For every live valid terminal w, one common final word W requires

    F(s_0(w)) XOR F(s_1(w)) = P = S XOR W.

For two distinct unordered pairs of distinct terminal seeds fixed independently of fresh F, equality of these XORs has probability 2^(-len(S)) in the ideal independent uniform F experiment, even if they share one seed: XOR cancellation leaves two distinct independent values. If unordered pairs coincide, this calculation does not apply. No claim that adaptive Build cannot correlate terminal states or that a concrete hash is random is made. It identifies the exact common-pad condition the DPF point formula did not have to solve.

Try enforcing identical ordered terminal pairs via public per-prefix correction words. With branch-specific seed corrections and both old tags differing, one word fixes the XOR difference of the two children but cannot arbitrarily set both absolute child seeds: the lane with old tag 0 is unchanged. Add independent lane-specific masked transition rows to map each current seed into a predetermined successor pair. For example, for explicit public verifier states q and b, sample independent lane seeds K_j(q); set

    row_j(q,b) = K_j(delta(q,b)) XOR H(edge,ctx,j,q,b,K_j(q)).

Give the start seeds in both lanes, and a designated common accepting terminal state with a separate release pad derived from its seeds. Reaching that state via a complete deterministic path gives the same pad. This is a genuine algebraic normalization for an explicitly enumerated state graph, not a hidden converter. For rejecting states, do not issue a release row. But the table requires the set of relevant states and transitions; retaining full prefixes can require 2^n states, and retaining full verifier machine configurations has no demonstrated practical bound for original SHA/consensus/execution proofs. A polynomial explicit public deterministic graph, with edges representing unconstrained witness bits and exact accepted terminals, would also allow ordinary graph reachability search for a valid witness. This repair is rejected as an original compiler: it returns to the already excluded complete-state graph, not a new foundation. Do not implement a toy graph or enlarge a fixture.

Attempt instead to derive K_j(q) by a publicly evaluable keyed hash at arbitrary q, avoiding the table. If the seed for that derivation is public and the accepting terminal is designated/public, anyone directly evaluates its K_j and opens without ORIGINAL evidence, even on a false instance. If the derivation seed is secret, the public serialized evaluator for the masked rows, from just the previously reached seed and real transition input, is missing. A proof that q is a valid successor can be checked publicly but does not produce those rows without access to the hidden K_j. This is the exact next operation, not an allowed assumption of a proof-conditioned secret evaluator. Ordinary PRG security of a single lane gives no joint simulator.

A further variant could permit many different valid terminal seed pairs with a public compact correction normalizer, rather than one designated terminal. Its exact requirement is a function N(C,w,s_0,s_1) that returns P on actual reachable accepting pairs, with all public roots, corrections, native checking keys and auxiliary input, but cannot return P on fabricated pairs or prefixes. Computing it with a literal hidden P or assuming witness-conditioned evaluation simply restates the missing release. No implementation is supplied here.

## 4. Handoff

This preflight tested synchronized cancellation instead of occurrence-label reconstruction. Exact point-case correctness is easy, but both public keys reveal the selected point, exact existential-prefix generalization would provide source search, and local-prefix overapproximation needs a new compact terminal-pair normalization that is inaccessible through public roots/rows. The explicit state-graph repair reaches the already known state-enumeration boundary; stop before further implementation. This is neither a new impossibility theorem for hash-only WE nor a material correction to an accepted prior security claim.

No source certificate, actual native signature, useful malicious N-of-N setup or simulator was constructed. False full-public secrecy, arbitrary hard-TRUE recovery to ORIGINAL evidence or independent QPT break, same-message native forgery, retained source coins, sibling capsules/selective openings and useful pre-funding graph binding remain open. Preserve R316 coverage-only, R225 slot-global or genuinely activation-bound native message, all three OR branches and the original witness scope. No qualifying notification.
