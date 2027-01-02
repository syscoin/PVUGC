# Dual-seed function-share cancellation preflight — 2026-12-22 (nonqualifying)

## Provenance and selection

Actual PR #1 start c3ddd7a793b47f68ac3b25e03e99853ca4b94d2a, syscoin/PVUGC, open/draft/unmerged, research/pq-wkem-validation-20260918. Read metadata, substantive discussion tail (R153/R176/R177/R225), exact head commit filename and SOURCE_PREFIX_KEY_TRANSPORT_PREFLIGHT_20261222_867091e.md at the start SHA (blob 9686bb0ccf1d2f0672d9a1eec5bb2cb7b4947bf8), and COMMITMENT_FIXED_RESPONSE_TRANSFER_PREFLIGHT_20261222_ecddbf5.md at 867091e9e2e33f693fd93ef67ad7254528988583. Narrow commit searches for "distributed point", "FSS", "DPF" returned no matches; not proof of historical novelty. Destination lookup at start returned NOT_FOUND HTTP 404; PR head rechecked. No external literature, whole PR diff, new Core source claim, source test or agent.

Exact missing ORIGINAL operation: compile the complete original authenticated source relation R_x into a serialized common-value release whose public representation can be given to a single arbitrary evaluator (including all shares), without knowing future witnesses and without exposing the frozen safe capability on rejected witnesses.

Mathematical change: instead of transporting a single secret prefix key toward an accepting sink, try two evolving seed/flag states whose *difference cancels* on rejecting subtrees. A distributed point-function style correction mechanism is nonlinear through seed expansion and binds cancellation to an entire prefix state pair. It does not assign independently selectable per-occurrence labels, so the precise R289 split-label splice is not assumed to carry over. Crucially, both evaluator keys must be public. Ordinary individual-key function-secret-sharing privacy cannot justify this joint distribution. Attempt the common correction and joint simulator equations before writing a checker. Do not assume a general function-sharing compiler or a secret evaluator.

## 1. Proposed dual-state compiler

Fix a polynomial maximum framed original certificate length L, including branch identity, length/end marker and canonical padding (one can equivalently use a binary tree with terminal markers). The predicate at leaves is exactly the bounded original relation with all three independent grounds and full source admission. No new verifier or altered branch predicate is proposed. Let ctx include all claim/native bindings. Use a hash-based deterministic expansion G(s) = ((u_0,v_0),(u_1,v_1)) where u_b is a lambda-bit seed and v_b a bit, with disjoint framed domains. For the same context and position use the same G for both sides so equal states can remain equal. Each evaluator i in {0,1} has state (s^i,t^i) consisting of a seed and flag. Build would publish two root states with independent seeds and distinct flags, plus shared correction words. For bit b at depth j define

    (u_b^i,v_b^i) = G_j(ctx,s^i)[b]
    s_b^i = u_b^i xor (t^i * c_{j,b})
    t_b^i = v_b^i xor (t^i * d_{j,b})

where c is a lambda-bit word, d a bit, and multiplication by a bit either preserves the word or zeros it. Any equal state pair is absorbing under any common corrections; hence a rejected subtree may be canceled permanently. This is a public executable transition formula, no private oracle. The intended final output is the XOR of the two share outputs

    y_i(w) = E(ctx,s^i_w) xor (t^i_w * z)
    Y(w) = y_0(w) xor y_1(w),

with E a disjoint-domain m-bit hash expansion and z an m-bit common payload correction. Goal Y(w)=S for all qualifying original w, Y(w)=0 for rejected w, where S is the frozen m-bit safe capability (or an independently sampled key masking it). This goal is stronger than just honest-code gating; if achieved with joint security, it would give a genuine release. The equations specify the attempted mechanism, not a completed Build.

## 2. Correction constraints across accepting branches

When t^0 xor t^1=1 at a prefix p, the exact child differences are

    Delta_s(p,b) = u_b^0 xor u_b^1 xor c_{j,b}
    Delta_t(p,b) = v_b^0 xor v_b^1 xor d_{j,b}.

To make child b absorbing, c_{j,b}=u_b^0 xor u_b^1 and d_{j,b}=v_b^0 xor v_b^1. To retain flag difference one, d_{j,b}=1 xor v_b^0 xor v_b^1. Unlike the single-path point construction, the original predicate can have qualifying completions on both sides of an input split. At a later depth there may be many live prefixes with differing seed pairs.

For a single shared correction word to cancel children at two live prefixes p,q, their respective uncorrected seed XORs must coincide, as must their flag XORs. For the same b, a live-child requirement and a canceled-child requirement at different prefixes also impose potentially incompatible flag equations. For fixed distinct independent seed inputs in an ideal random-function expansion domain (distinctness includes the two evaluators' inputs at both prefixes), equality of two seed XORs has probability 2^-lambda. This is a diagnostic for independent states, not a bound for adaptively correlated setup seeds or concrete SHA. The exact necessary equalities hold regardless. A per-prefix correction could always implement cancellation locally if Build knew the prefix states and which children to cancel, but the number of such prefixes is not bounded polynomially by L.

One could delay cancellation of rejecting prefixes until the last bit, avoiding an existential completion decision at each split. That is legitimate as a completeness idea, but moves the problem into the terminal equations below. Neither computing the set of all extendible prefixes nor enumerating all accepting leaves is an allowed setup operation. An explicit full truth tree with per-prefix correction words is only a reference construction, not a classical-PPT original Build. No assumption of generic NP hardness or universal branching-program lower bounds is needed here.

## 3. Terminal correction and the public joint-view problem

If rejected terminal pairs are equal then Y=0 for every z. For accepting terminal pairs with flag difference one, correctness requires

    E(ctx,s^0_w) xor E(ctx,s^1_w) = S xor z

for every accepting original w. Call the right-hand common value D. In the single-point case the builder can follow the selected point's path and choose z=S xor D. In the original relation the builder has no future qualifying point, and must arrange the same D across every qualifying certificate. If two accepted paths yield different expansion XORs, there is no single z satisfying both. Making the seed states equal on accepting paths while leaving differing flags would solve the equality with D=0, but then the public z equals S. Merely using the verified acceptance bit as the flag difference has the same problem if the public expansion difference is a known constant. A native verification check cannot repair a different payload value.

If the shared flag difference is zero on an accepting leaf, z drops out entirely; then the seed expansion difference itself must equal S. This alternative still requires a common secret difference across accepted leaves. Allowing z_w=S xor E(ctx,s^0_w) xor E(ctx,s^1_w) for each qualifying w gives exact correctness but requires a witness-indexed correction generator. A public unconditional generator for this equation, together with the public root keys and expansion, immediately yields S on an arbitrary input. A public verifier followed by an unprotected formula does not constrain it. A generator for independent pseudorandom words does not meet the equation. No hidden generator is supplied.

Could choose a correlated expansion G for which the seed differences at live prefixes evolve through a common public transformation instead of independent expansions. This would remove the independent-state diagnostic, but not by itself solve the terminal equation: any known common D immediately reveals S from public z; if the recurrence is a publicly derivable difference starting from the public root pair, D is available independently of actual source qualification. An expansion linear in the seeds with a public common difference update is therefore rejected without a new affine fixture. Nonlinear expansion with hidden source-dependent differences would need a public evaluator and proof of those correlations; ordinary hash expansion does not specify it.

For FALSE security, the joint public transcript must be simulatable without S (or without the hidden key) including both root seeds, correction words and z, native VK/message and auxiliary correlations. Individual key pseudorandomness is irrelevant to this requirement: both keys permit computing state differences on arbitrary prefixes. Even an exact functional representation with zero output on every rejected w might leak S through its correction words; an all-zero black-box function is not a simulator for its serialized implementation. For hard-TRUE security it might be acceptable for joint inspection to reveal a genuine qualifying original witness, but it must not reveal D or S without such a witness or independent justified break. There is no general extraction argument from a successful joint inspector. In particular, ordinary point-function key privacy (where one key is withheld) does not establish either game here. This is a new attempted dual-state construction, not a proposed impossibility theorem for all function sharing.

## 4. Disposition and next equation

The depth-shared correction version lacks simultaneous multi-prefix correction and common terminal difference. A per-prefix table is not PPT and the public-difference repair exposes the payload. Reject these instantiations at mathematical preflight; no larger synthetic tree, fixture or parameter sweep. Next candidate must give a compact, jointly secure correction mechanism for arbitrary original-source paths, generated before future witnesses exist, or replace the terminal difference equation with a different actual common-value decoding operation. A simulator must handle both public keys jointly, including native correlations, related capsules and arbitrary QPT attacks; it must not invoke individual-key privacy or rely on volunteered adversarial state. No checker executed: the incompatibilities above are exact algebraic constraints, and the independent expansion diagnostic is explicitly scoped. No actual original Build_inc/Open_inc, full-public FALSE or hard-TRUE theorem, malicious setup, source test, native signing, deployment or qualifying notification.

Preserve the original three independent grounds, actual LC maturity and ancestry correction in R316, native message scope in R225, separate one-honest N-of-N setup and observer assumptions, availability and enforceable inclusion, and large off-chain source evidence. No changes to these premises. No ordinary PR progress comment. Preservation is not research progress.
