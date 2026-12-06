# Paired seed-tree release preflight — 2026-12-04

NONQUALIFYING. Static construction/repair selection, not a complete WKEM or a general impossibility theorem.

## Continuity and selection

Actual PVUGC PR #1 read as open/draft/unmerged; head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 38d597e83b478bdcca7f26e60f6ff137cecb0235. Read recent substantive comments R153/R176/R177/R225 and the exact head file SOURCE_TRAPDOOR_EQUIVOCATION_PREFLIGHT_20261204_d71307a.md (blob 30741a7130864fc08b3af46e2261ad1bef089946), as well as FIXED_VIEW_COMPLETION_PREFLIGHT_20261204_0d7c760.md at the same head. Rechecked head and checked absence of the new path (404). No other repo or web reads, no new source-consensus claim.

The missing ORIGINAL operation is a serialized classical-PPT Build(x_W,S) before future evidence exists, and public Open(C,w)=S for every qualifying ORIGINAL w, with joint full-public FALSE/hard-TRUE security and accepted native forgery reduction. S denotes the same fixed cancellation capability. V_x denotes the complete original predicate, including all three independently sufficient OR grounds and actual relevance/admission/depth. No source relation weakened; no extra issuer, new on-chain predicate, or future witness assumed.

Try **paired hash-PRG function shares**, in which the public correlation is an XOR difference of two deterministic whole-input evaluations, rather than a collision with an arbitrary public output (previous preflight) or independently usable intermediate labels (R289). The mathematical change intended to address the earlier attacks is that the correction data depend on S and both evaluations process the exact same complete original input; there are no per-occurrence labels to select across witnesses. This is a concrete preflight for a particular paired seed-tree compiler; a publicly executable general-purpose function secret sharing or obfuscation primitive is NOT assumed.

## Candidate and preflight

Encode evidence injectively as a padded m-bit word w (length/type delimiters and actual verification remain in V_x). Try to publish two compact seed-tree descriptions K0,K1 with hash-PRG expansion of states. Write E_i(K_i,p) for the state reached on prefix p and O_i(K_i,q) for a terminal lambda-bit block on q of length m. Use enough blocks to cover S; in the analysis pick a nonzero block s of S (or an additional nonzero sentinel). The target equation is

    O_0(K0,w) XOR O_1(K1,w) = s * V_x(w).

An honest opener XORs outputs on the same w and recovers s on every valid ORIGINAL witness. Unlike the preceding conditional collision construction this equation would carry the hidden native value itself; unlike a separate public accept-bit gate, no externally supplied accept bit enters Open. Build must generate both compact descriptions without knowing an accepting w. A simulator must reproduce their **joint** public distribution, not just single-key hiding. A proof for independently hidden FSS keys is inapplicable since both are public.

Consider the specific constructive template of a common public hash-PRG branching rule on a pair of seeds/control states, with shared correction words, so that equal joint states propagate equality and equal states have equal outputs. Define a prefix live if some completion passes V_x. In an ordinary exact-cancellation tree one can try to enforce the following invariant:

    P(p) = (E_0(K0,p), E_1(K1,p))
    E_0(K0,p) = E_1(K1,p) iff prefix p is dead.

Inactive subtrees then cancel automatically, while live leaves have nonzero s encoded by their terminal correction. This is precisely the invariant needed by this simple recursive correction-word generation strategy, not a required property of all possible paired-output schemes. In particular it assumes equality of *complete* states, including any per-party public correction suffix needed to propagate equality.

This template has a direct preflight obstruction distinct from the previous arbitrary-output collision. Since both keys and states are public, the following deterministic extractor needs at most 2m child expansions:

    if root states equal: return NO_WITNESS
    p = empty
    repeat m times:
        compute the two child state pairs from P(p)
        choose either child whose states are unequal
        if neither exists: return INVALID_CAPSULE
        append that child bit to p
    return p if V_x(p)=1 else INVALID_CAPSULE

Under the exact invariant, induction proves this finds a qualifying ORIGINAL witness on every true instance, regardless of how many accepting words there are, and it uses no particular witness from the caller. Equality propagation is sufficient for the dead direction; the reverse direction must be separately established. This is not merely a security break: if such a capsule is correctly constructible by Build without a witness, the composition Build(x_W,S) then extractor is itself a classical-PPT algorithm finding a witness for any hard-TRUE instance in its scope (given the required setup context and native capability). The contradiction with hard-TRUE hardness is conditional on that hardness *even given the setup inputs*, not on a universal claim about the complexity of all source policies. On an ordinary known-witness instance it just explains why this tree offers no hidden search. No theorem here about arbitrary FSS, arbitrary source-specific hash functions, or generic NP.

Notice why this is different from the earlier rank or local-label attacks: no low-degree structure, linear probing, intermediate mixing, source hash preimage substitution, or collision search is needed. The failure is the publicly visible *state equality invariant* that makes the paired PRG cancellation cheap to construct. Reject this precise compiler before implementing a larger tree, more PRG rounds, extra control bits, or new seed sizes.

## Repair attempt: cancellation without state equality

Remove the iff invariant; permit independent unequal seeds on dead prefixes too. The desired exact terminal equation stays unchanged. Introduce a pair of masking functions M0(p),M1(p) to randomize the two states even in dead subtrees. If the masking transformations are publicly invertible and serialized, the extractor simply inverts them before each equality test; thus they do not help. If the dead states are independently seeded without corrections, for an independent ideal lambda-bit output pair the probability of XOR zero at a fixed dead leaf is 2^-lambda, so even pointwise correctness fails. This last statement is only for independent ideal outputs, not for correlated real SHA computations.

The constructive alternative to test is *output-equivalent but nonidentical state representations*. For a given depth d and a state a, let F_a denote the function on suffixes of length m-d induced by the public expansion and output rules. Seek a hash-only algorithm Twin(a;r) returning b != a with F_b(u)=F_a(u) for every suffix u, together with a compiler that selects live versus dead child pairs without ever computing a prefix-existence bit. Unlike a public reversible encoding, equality of the *functions* rather than equality of state bytes would be the cancellation invariant. A public evaluator could expand only the given w, not search for an accepting continuation. This changes the obstruction explicitly: unequal states no longer certify that a branch is live, so the above extractor no longer applies.

Two necessary equations for this repair are:

    for dead child p||j, F_{a_j} XOR F_{b_j} = zero function
    for live child p||j, F_{a_j} XOR F_{b_j} = s * V_x(p||j||.)

with a single polynomial-size serialized pair of descriptions constructed without an accepting-prefix oracle and without a hidden evaluator. If Twin is just a public re-randomization of a canonical seed, normalizing exposes dead states again; if Twin has independent PRG seeds the equality equation is not guaranteed. A compiler computing dead/live by solving existence on each prefix also does not meet Build. The required correlated family would have to produce function equivalence on rejection via the ORIGINAL verifier itself, while maintaining distinct states and jointly concealing any extractable native capability. No concrete hash-only construction of Twin with this property, or compiler for the second equation, was found. Neither defining F_a to run an inaccessible secret evaluator nor postchecking a public bare bit implements it. The next attempt must give an independently specified function-equivalence mechanism with public expansion and an actual joint simulator, not another ordinary seed-tree fixture or a primitive assumed to supply exactly the desired release.

## Scope

This was a static algebra/algorithm preflight, no executable checker (candidate rejected before implementation), no agents, no external literature. No original source operation implemented. Full-public proof must still include native checking data, context, source-coin retention, siblings/selective openings, arbitrary QPT use, exact signature recovery versus accepted forgery, and malicious setup/one-honest N-of-N, DA, useful completeness, native endpoint and network boundaries. No claim of deployment or of a new defect in the source light client. No ordinary PR progress comment; no notification-qualifying advance.
