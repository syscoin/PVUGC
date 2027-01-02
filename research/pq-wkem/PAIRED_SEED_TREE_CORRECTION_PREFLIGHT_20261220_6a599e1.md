# Paired-seed correction tree for the full source relation — pre-implementation research
2026-12-20. Research only. Actual starting head 6a599e1d6e9a2954dc27637c8e629ce890010a18, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read metadata and recent substantive PR comments, exact head file STREAMING_MACROEDGE_RELEASE_PREFLIGHT_20261220_4df5909.md (blob 09d9252b820959f6f7e3e68c37177a10afeb36f9), and REVERSIBLE_ROUTE_PREFIX_FIBER_PREFLIGHT_20261220_2427447.md at the actual head. Scoped commit searches for permutation and DPF returned empty lists; this is not proof of historical novelty. New path checked absent at start (404); metadata rechecked unchanged immediately before preservation. No web, new Core claims, agents, or executed computational checker. Analytic construction preflight only.

## Selection and change in mathematical premise

Retain the entire bounded original R_x(w): the three independent OR grounds, real source authentication, scope, work and LC conditions, deadlines, replay and frozen native endpoint. Canonical injective bounded encoding w of each original certificate does not impose a common witness. The missing operation is public derivation of one independent cancellation key K from every qualifying original w, with no secret issuer or independent puzzle. Build chooses K and E = sigma_cancel XOR Expand(ctx,K); the entire capsule and real native VK/message are public.

The immediate predecessor's explicit polynomial-width state graph can be searched by BFS; separately combinable intermediate labels also fail the R289 regression. Instead try an implicit binary tree of *paired* seed states. Its vertices are never serialized as an explicit finite graph; the canonical full witness determines one path. Each edge updates both states together, and a shared correction word can control the XOR of the terminal evaluations. Unlike a public polynomial-width label graph, implicit seeds can describe exponentially many distinct states with no list of outgoing state labels. Unlike the local garbling splice, the full path is the label context. The concrete question is whether tree correction techniques based only on a hash PRG can compress the necessary terminal correction for the actual verifier, with both root keys publicly visible. This is not assumed to be a secure FSS primitive.

## Candidate A: exact paired-state algebra

Let w be an n-bit canonical certificate encoding (include explicit length/branch/context as appropriate). Seed length lambda. For b in {0,1}, G(ctx,i,b,s) outputs (u,v) of lengths lambda and 1, in a seed-expansion domain separate from the source and output hashes. At a prefix p of length i, two states are (s_0,t_0),(s_1,t_1). Initialize two uniform roots with control bits 0 and 1. A common correction for child b is (c,d). Both states update by

    s'_j = u_j XOR (t_j * c)
    t'_j = v_j XOR (t_j AND d),
    (u_j,v_j) = G(ctx,i,b,s_j).

Multiplication by t_j means selection of an all-zero string or c. This is an explicit hash-based tree expansion, not a private evaluator. Equal seed/control pairs remain equal under *any common* future corrections. At a prefix with t_0 XOR t_1 = 1, the child differences are

    s'_0 XOR s'_1 = u_0 XOR u_1 XOR c
    t'_0 XOR t'_1 = v_0 XOR v_1 XOR d.

Thus a desired dead child is obtained by c=u_0 XOR u_1 and d=v_0 XOR v_1. An active child can keep control difference one by choosing d=1 XOR v_0 XOR v_1, with a seed correction selected as desired. These are exact finite identities. They show how to kill branches and retain live ones without independent switchable gate labels, if the necessary corrections can actually be generated.

Literal per-prefix Build would classify a child as live if it extends to an original qualifying certificate. This is an existential source-search problem and is not a PPT procedure merely because R_x is PPT on complete w. Also, publishing a table for every live prefix can be exponential. For a finite known support, the algebra above permits explicit per-prefix words but that is not the original problem. Do not implement a finite support fixture as a candidate advance.

## Candidate B: deferred activation and public on-demand correction

Repair the need to classify prefixes: keep *every* prefix active until a complete w is read, then use the actual public deterministic R_x(w) to choose whether the pair collapses. There is a literal polynomial-size encoding for this part. Publish both roots and the rule c=0, d=1 XOR v_0 XOR v_1 before the last edge. On that edge choose the same active rule if R_x(w)=1, and otherwise use the dead rule above. Open computes both states together at every step. All corrections are publicly computed from the actual pair, not supplied by a hypothetical hidden evaluator. This can be evaluated in O(n) hash expansions plus the verifier. Reject leaves have equal seed/control states. Active leaves have opposite control bits (but their seeds can coincide). Retain the full public path domain in the output hash:

    z_j(w) = H_out(ctx,w,s_j(w))
    Y_j(w) = z_j(w) XOR (t_j(w)*D)
    Y_0(w) XOR Y_1(w) = 0                  on reject
                        = z_0(w) XOR z_1(w) XOR D   on accept.

Here D is one published lambda-bit correction. Source verification determines the active bit but a correct cryptographic release additionally needs

    D = K XOR z_0(w) XOR z_1(w)          for EVERY qualifying w.       (1)

If (1) were realized, the final output could unmask E. Importantly, the evaluator is now given both public root keys and all formulas, and may run them with arbitrary control choices. Proof cannot assume an honest invocation or that the path-derived states are hidden. The pair-generator construction is concrete; the terminal correction is not yet a constructed solution.

Try to choose D by using the output-mask difference of one accepted leaf. This requires one accepted leaf in setup, and does not imply correctness on any other leaf. A public per-leaf correction table instead requires the builder to know all relevant differences (and it would have to enforce access to the row without exposing K to arbitrary users). This is precisely where a compact compiler needs to change the math, rather than attach the verifier to the clear output.

## Joint correction preflight, including adaptive table choice

The paired tree does not ensure that XORing its two seed-derived output masks removes their full-path dependence. Consider the above actual formula in a domain-separated ideal random oracle, with a classical PPT builder making q distinct H_out queries. Let the source relation and fixed canonical valid witnesses be independent of this output domain. Give the builder any seed/correction selection based on its oracle transcript and the public statement, plus arbitrary computation of the two terminal seeds from the capsule, w, and the separate seed domain. In the candidate being checked, the terminal seed computation never calls H_out and does not involve D; this is an explicit interface restriction, not a claim about other encodings.

Condition on the classical Build transcript and seed-domain oracle, and choose a qualifying w whose full-w field was not queried in the H_out domain. (For a fixed set of more than q distinct valid witnesses at least one exists; this is an analysis selection, not a witness-finding reduction.) The two terminal seeds are determined. If they are distinct, the two fresh output-oracle addresses are distinct and their XOR is uniform, including conditioned on D, K and the rest of the constructed view *not containing future oracle answers at those addresses*. Thus (1) holds for this leaf with probability exactly 2^(-lambda). If the seeds coincide, the mask difference is zero and the single correction must be D=K to work on this leaf; publishing that correction reveals K to everyone. This latter case is a bypass independent of R_x, not a source collision.

Even allowing the builder a polynomial table of m global correction words, and allowing Open to select any word after seeing the pair, does not fix correctness at a fresh distinct-seed leaf: the set of differences {K XOR D_j} has cardinality at most m and the probability that the fresh mask difference lands in it is at most m/2^lambda. This holds for the literal full-path output domain and the stated interface even if the correction words and root keys are chosen adaptively from all prior setup queries. It is a correctness preflight in the ideal oracle, not a QPT secrecy or extraction theorem. It does not assert that every real x has more than q qualifying witnesses, nor does it extrapolate to real SHA or output corrections whose computations are not restricted to a finite table. For original instances with numerous possible independently mined records, completeness cannot be replaced with completeness only on a setup-selected list. No concrete claim about the cardinality of actual BTC/SYS witness sets is made.

For a fixed set of q+1 valid witnesses with distinct seed pairs on unqueried leaves, the probability of simultaneous correctness at *all* these leaves is bounded above by m/2^lambda by selecting one unqueried leaf after setup. If one or more selected unqueried leaves has equal seeds, a correct table must contain K directly (a public list of polynomial candidates can be checked against the native message/VK for this cancellation capability). This is why identifying the two public seeds as two cryptographically secret shares is invalid. The actual original-source relation must control the mask; the t bit alone is not a secret.

## Repair decision

The full-path domain was the mathematical change protecting against occurrence switching. Dropping it and making every live terminal pair identical can give a shared correction, but a construction with publicly traversable polynomially many distinct complete pair states and constant branching returns to the predecessor's public BFS problem. That regression applies only if the complete future transition depends on the current pair/layer and next bit (not on some additional unrepresented prefix); adding an explicit prefix to the transition changes the state count and is not ruled out by BFS. Replacing the hash outputs with raw seed XOR and propagating a common difference via identical XOR offsets makes that difference public at the root. Neither is a new repair; no larger fixtures or parameter sweeps.

The still-unimplemented alternative is a compact public correction generator D(C,w) whose output on actual source-authenticated accepting paths is K XOR H_out(ctx,w,s_0(w)) XOR H_out(ctx,w,s_1(w)), without containing a public K or an obfuscated private evaluator assumed as a primitive. Computing the two H_out values is easy; encoding the correlated K translation cryptographically is not. A useful next selection must supply a concrete different output correlation or independent hash-based primitive and jointly simulate it with the publicly visible pair roots and native/sibling contexts; do not merely assume the function generator or replace it by an honest-code if. The full-path freshness proof does not exclude non-black-box concrete hash constructions with a different invariant.

No practical original-source Build/Open, full-public FALSE or hard-TRUE security, QPT extraction/forgery theorem, malicious setup or native endpoint binding result was obtained. No new claim about R316 or R225. No ordinary PR comment. No tests or agents invoked; this analytic preflight prevents implementing a known insufficient correction-table repair.
