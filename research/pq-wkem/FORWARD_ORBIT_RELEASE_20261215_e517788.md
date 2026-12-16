# Forward-orbit release and source-entry transport — 2026-12-15

NONQUALIFYING construction/repair iteration. Start syscoin/PVUGC PR #1 open/draft/unmerged, research/pq-wkem-validation-20260918, head e5177887a2101c263b53fb04cf5bfc80f425f06f. Read exact DUAL_KEY_PREFIX_RELEASE_20261215_133d476.md (blob acbd5fadebbcd21c4226ae6af48dc4049ad34155), OR_TRANSCRIPT_CHALLENGE_TRANSFER_20261215_1ec81dd.md at this head, and recent substantive discussion through R225; rechecked unchanged head and absence of this new path (contents 404). No external search, new Core source claim, or change to original relation.

## Selection

Missing original-source operation: given an arbitrary canonical qualifying ORIGINAL certificate w, enter a hidden setup-chosen forward trajectory at some witness-dependent position, then recover its one terminal secret. Use a single full-capability encryption, rather than independent per-bit or per-gate secret shares; the proposed mathematical change from the dual-key prefix and split-mask constructions is *forward coalescence of a single secret state*, not independent label selection or additive private coefficient evaluation. Different witnesses may enter at different positions or follow different public schedules. No assumption that an identical source preimage occurs in every certificate. This would remove the specific independent-output-coordinate splice if the entry algorithm actually existed and did not leak the terminal state. Test the feasibility of that entry transport before implementing the rest.

Retain the full fixed original R_x with all three OR grounds, authenticated source evidence, claim/maturity/deadline relevance and slot/native message scope. No new source checker implemented. S is the complete precommitted native capability (exact fixed bytes); assume honest Build receives it, not that S is programmable to match future source evidence.

## Concrete capsule skeleton and completeness equations

Use independent hash domains for the trajectory, terminal check and mask expansion. Let a_i be the unique public canonical address for step i, binding capsule and context. Choose K_0 uniformly, iterate

    K_(i+1) = H("trajectory", context, a_i, K_i), 0 <= i < L
    T = H("terminal", context, K_L)
    B = S XOR Expand(H("mask", context, K_L), len(S)).

L is polynomial, not a time-lock or resource race. Build can generate the trajectory, T and B in polynomial time. Publish (context,L,T,B,E) where E is the serialized *source-entry transport* to be constructed, not an oracle. The target Open algorithm on w evaluates Entry(E,w) -> (i,z), computes remaining trajectory steps, checks the terminal commitment, and unmasks S. The cryptographic entry, not an honest-code preliminary R_x check, must imply authorization. Entry must be total on qualifying w and satisfy z=K_i for each such w (or yield a distinct valid merging trajectory, discussed below). No public K_i may be exposed on its own. Entry must not reveal S via its public implementation or enable synthetic states outside R_x.

A public recovery algorithm using this skeleton is elementary once Entry is available. Giving it an ideal secret evaluator would merely assume the missing operation. The point of the iteration is to see whether forward hash coalescence itself can supply Entry.

## Repair A: many starting states and variable source schedules

Allow the i-th transition to use public data d_i(w), e.g. an authenticated source step or a digest of the complete canonical witness:

    z_(i+1) = H("trajectory", context, a_i, d_i(w), z_i).

Allow distinct source schedules to finish at the common terminal state K_L. These are not independent label readouts; they are genuinely different candidate trajectories. Suppose a setup-generated reference trajectory includes data d_i^*, and an opener trajectory starts at i and meets it at the terminal. If the two indexed trajectories differ at any input to a transition, take the latest differing transition input. Its outputs must be equal because all subsequent transition inputs agree (or it is the terminal transition). This supplies two distinct canonical hash inputs with equal output. If no differing input exists, then every suffix transition input agrees, including its starting state and all its tweaks. This argument also compares two arbitrary opening trajectories, aligning at the larger of their start indices. If one opener starts at L, it already has K_L. Canonical address and encoding are essential; this is an exact finite identity, not an appeal to independence of random hashes.

Thus, in this specific full-width direct-hash transport, variable schedules cannot furnish freely different merging source-dependent starts without a collision, or without joining a common hidden suffix already at an allowed entry position. Using source data as an actual hash tweak makes the convergence requirement *stronger*, not weaker: qualifying witnesses with distinct tweaks cannot be merged at a later step unless the last distinct transition causes a collision. This does not force a common original witness or preimage: Entry may map different w to different K_i. It does require a source-dependent map into a hidden polynomial-size indexed orbit. This is an explicit design constraint for the candidate, not a bound on all hash-only encryption or an impossibility of distinct witnesses. A computational collision reduction would need both trajectories and may run honest Entry on supplied witnesses; it is not an extractor from arbitrary terminal-key recovery.

The terminal check T alone does not change this: an opener with K'_L != K_L and the same T exhibits a collision when both terminal values are known. Hash-only output truncation or a different readout may invalidate that collision argument. Do not infer exact equality from a truncated or nonbinding check. A masked payload must also be context/native-message bound, and a different terminal state is not automatically an accepted native forgery.

## Repair B: make coalescence deliberate, without a hash collision

Try replacing the direct step with a hash-derived permutation and a public merging operation. A Feistel permutation with publicly specified hash round functions is computable in either direction (invert each round in reverse order); therefore it cannot merge distinct states at equal indexed positions. It can transport different indexed starts to the same terminal, but then the allowed starts are the unique inverse states at those indices. It does not derive any of them from original source evidence. No trapdoor is supplied by making Feistel round keys public.

For noninjective merging, consider the exact normal form:

    transition_i(z,w) = Merge_i(P_i(z,w)),

where P_i is a public total source-dependent transformation and Merge_i is a public many-to-one function. The desired preimage set at each step is now A_i = { (z,w) : Merge_i(P_i(z,w)) = K_(i+1) }. This avoids the direct collision constraint by allowing genuinely different states to merge at a public noninjective operation. It is not yet a public sampler of the needed A_i: setup knows the K values but future original certificates are unknown. If Merge_i uses a public constant to reset a state to K_(i+1), that constant is the secret state and the remaining suffix is public. If it instead resets to an independently public value, continuing public transitions cannot hide the terminal unless some later transition incorporates new hidden material. If the reset value is a public function of a claimed accept flag, an arbitrary caller can invoke it with that flag. A repair must hide the reset material and make the reset input *cryptographically* depend on the whole authentic original certificate. No hash-only algorithm generating this correlated input family from unknown future certificates is supplied by Merge_i.

This is why switching from hash steps to public permutations or deliberate coalescence does not on its own implement source entry. A conditional branch in Open does not protect a published reset value. A per-witness table of encrypted reset material would need setup to know and enumerate the witnesses; it is not PPT and does not cover the future original source. A per-index correction masked by a publicly computable function on unverified source summaries is the already-rejected source-pad family. Reject that variant at selection, without another fixture. Do not attempt to rescue it with more orbit positions, a different hash basis, or shorter terminal hashes.

## Security and handoff

A joint simulator would have to sample E jointly with T,B, native VK/message, source commitments and correlated auxiliary/sibling capsule data. Uniform K_0 does not imply that a terminal mask is pseudorandom conditional on E; E is expressly designed to correlate with trajectory states. Domain separation does not supply that joint simulation. A hypothetical collision reduction on two honest openings says nothing about an arbitrary attacker outputting S or an accepted same-message native alternative without producing an entry state or its derivation. Ordinary hash preimage security and native EUF alone are not an ORIGINAL-certificate extractor. No QROM programming is used or proved here.

The precise remaining equation for this route is a serialized hash-only sampler (K_0,E) and public algorithm Entry(E,w) that maps EVERY qualifying raw source certificate to an allowed hidden trajectory entry (or constructs an independently justified cryptographic merge), with full-public joint simulation and arbitrary hard-TRUE key recovery/forgery reduction. The attempted mathematical change removed independent output-coordinate sharing but did not implement this entry. A source-dependent hidden reset is the same missing operation in a different representation, not a primitive assumption to count as a result. There is no reason to implement forward-chain encryption alone or measure its speed.

No code, checker, agent, or benchmark invoked. Bounded mathematical construction/repair selection stopped before implementation because the required sampler remains unconstructed. No practical Build_inc/Open_inc, full-public QPT reduction, malicious setup/endpoint completion, or new source qualification claims. R316 stale-reference and R225 slot-scope corrections unchanged. No ordinary PR comment; this is an intermediate research handoff only.
