# Nonlinear share-frame / assignment-indexed expansion preflight

2026-12-20. Research-only analytic construction/repair iteration. Actual starting PR #1 head 47b516f527c3640d5e8a0d212a3429335b41f96c, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read actual PR metadata, recent substantive comments (including R153/R176/R177/R225), head commit filename, and exact starting-head notes ROOT_BOUND_SHARE_CYCLE_PREFLIGHT_20261220_e8b14d3.md (blob ad05fc12800bc2b6ed8de0f037642ec3c8b038f6), DUAL_WITNESS_INVARIANT_RELEASE_PREFLIGHT_20261220_0f8c992.md, FRESH_GARBLER_OUTPUT_TRANSFER_PREFLIGHT_20261220_cfbec2e.md and PREFIX_FRONTIER_RELEASE_PREFLIGHT_20261220_f629001.md. New path lookup returned NOT_FOUND/404 at the starting SHA. No external literature or web research, no new Core source facts, no agents or executed prototype. This is a pre-implementation analytic check, not a test pass. No ordinary PR comment.

## Selection and mathematical change

The root-bound cycle's ideal same-root share distribution is not a public encoding. In particular distributing the constituent PRF masks gives more than the intended share interface. Try a different layout that requires neither a compact accepting/rejecting frontier nor order-commuting PRG transitions on secret root states: parallel, one-way share frames indexed by the complete trace, with a distinct namespace for each local satisfying assignment. The candidate deliberately does not use an invertible label rekey or low-degree additive private-coefficient evaluator. The exact missing operation is public combination of independently expanded nonlinear frames into the fixed native cancellation pad, only on a single complete original trace.

Retain the full original relation R_x (all three independently sufficient OR grounds, source authentication and relevance, exact work, burn/tag-fault typing, depth and deadline, claim/context bindings). Use an ordinary deterministic bounded trace compiler with n bits t and m constant-arity local constraints P_i(t|J_i), including all public-input, source verification, consistency and acceptance constraints. No claim that an actual source compiler was implemented here. The local arity d is constant; each local truth table can be enumerated in 2^d entries independently of the existence of a satisfying full trace. This does not enumerate future original witnesses.

## Concrete proposed frame generation

Let K be a uniformly random lambda-bit pad and sample s_1,...,s_m uniformly subject to XOR_i s_i=K. For each i and local satisfying pattern a on J_i, provision one token consisting of

    T_i,a[j,b] = H_frame(context, i, a, j, b, s_i)

for j in [n] and b in {0,1}, omitting rows incompatible with a at j in J_i. Use canonical, injective encodings of all coordinates, including the local pattern. Build can compute the entries without a full witness. The total number of hash values is at most 2mn*2^d. No source pad, hidden oracle evaluator or non-hash primitive is assumed for this table.

For any complete t with t|J_i=a, the token permits construction of

    E_i(s_i,t) = concat_(j=1)^n H_frame(context,i,t|J_i,j,t_j,s_i).

Including the *whole* local pattern in every frame row avoids simply substituting individual bit labels from other patterns into an otherwise identical namespace. There are no intermediate garbled wire labels. The whole t is used as the common evaluation coordinate; the expansion is one-way in s_i as a design goal, not a proven property of this correlated public distribution.

This achieves an honest expansion path for every local constraint of every valid t without requiring a fixed canonical witness. It does NOT enforce adversarial consistency or decode a share. In particular an adversary can independently choose different completions of different local patterns. A generic public combiner D(context,t,E_1,...,E_m) would need to recover K from matching frames and not allow release with such inconsistent data. The capsule would contain C0 = sigma_cancel XOR Expand(K,context), tokens, combiner representation and full public bindings. No completed Build/Open yet.

## Preflight the proposed nonlinear decoder

First try a reusable, setup-independent frame-decoding layer D which is correct for independently chosen share states, for all t (including invalid traces); a separate cryptographic access layer is supposed to supply only permitted frames. More precisely the decoder is required to satisfy

    D(context,t,E_1(z_1,t),...,E_m(z_m,t)) = XOR_i z_i

for every vector of independent lambda-bit z_i. D is public, does not depend on the secret sampled shares or their pad, and the frame map E_i(z,t) is public given z,t. The setup-independent premise is critical. This is an attempted modular combination architecture, not a necessary property of arbitrary witness KEM.

Unlike an affine rekey attack, direct inversion of individual H_frame outputs is not assumed. Nevertheless a public decoder with this functionality gives a chosen-frame inverse for each i:

    I_i(context,t,e) =
        D(context,t,E_1(0,t),...,E_(i-1)(0,t),e,
          E_(i+1)(0,t),...,E_m(0,t)).

By the stipulated correctness, I_i(context,t,E_i(z,t)) = z. This needs no hash collision or preimage search and works equally for nonlinear, length-expanding frames. An attacker chooses an arbitrary allowed local assignment a_i for each constraint having one, extends a_i to any complete t_i, derives e_i from the real serialized token, and computes I_i(context,t_i,e_i)=s_i. It then XORs the shares and decrypts C0, without any single qualifying trace. This applies in particular to FALSE instances with every local truth table nonempty, and hard-TRUE instances where finding a global witness is hard although finding each local assignment is trivial. A FALSE circuit with an individually unsatisfiable local table might not admit this attack; that special case does not rescue the general construction. All fake zero frames are computed by ordinary public hashing, not source simulation. A QPT adversary includes this classical algorithm. If D had uniform small correctness error on chosen share vectors, a union bound over the m decoding calls would suffice; average-case-only correctness under a different distribution does not establish the attack without further analysis.

The fact that the honest Open first checks R_x(t) does not protect a separate generic decoder. If D itself cryptographically restricts decoding to authentic valid t or only to the actual correlated secret state, its above generic functionality is no longer assumed; the argument does not apply unchanged. That is precisely the repair to investigate rather than claiming the local expansion solves release. This preflight is different from revealing adjacent PRF constituents in the root cycle and does not require undoing an invertible rekey. It shows why replacing a reversible frame by a one-way public expansion cannot be combined with this universal decoder. It is not a hash break, generic impossibility, or a reduction from arbitrary recovery for another design.

## Repair attempt: exact correlated correction only on the planted frame tuple

Eliminate universal decoding; permit D to depend on all actual secret shares. For a fixed trace coordinate t define

    e(t) = concat_i E_i(s_i,t)
    q(t) = K XOR H_comb(context,t,e(t)).

A concrete finite table Q of q(t) values gives a literal Open: on input a valid original certificate, compute t, select all permitted frames at that same t, retrieve q(t), and XOR H_comb(context,t,e(t)). This gives exact same-K completeness and does not provide a universal decoder on zero frames. It is a candidate correctness equation, not a full-public security proof: any public representation of Q must be included in the simulator, including malformed and incompatible frame combinations. The actual table requires 2^n entries, even if n is bounded by the policy. Filtering the table to accepted traces requires solving/enumerating them, which reintroduces the rejected frontier route.

For a polynomial representation one might publish per-constraint corrections q_i(t)=s_i XOR H_local(context,t,E_i(s_i,t)); their XOR is K XOR XOR_i H_local(...). This is not the global q(t) equation. For each i, exposing q_i(t) and enabling a local frame suffices to recover s_i at an arbitrary locally satisfying completion, so the old incompatible-state splice returns directly. Reject this repair without fixtures. A Merkle root of the full q table does not supply its openings to a source holder and does not reduce Build's enumeration. A public evaluator containing s_i as plain constants exposes the pad, and specifying an opaque evaluator of the correlated function would merely assume the missing primitive.

The remaining possible repair must jointly generate polynomial serialized correction data so that evaluating on one complete original trace yields the global correction, without supplying any separable share-opening path or independently hard preimage puzzle. The next concrete equation is a jointly simulated public representation of q(t) *or an alternative global combination rule* that is bound to the actual full source evidence, not to a caller's claimed coordinate. This representation and a QPT reduction from arbitrary native forgery or payload recovery remain absent; the frame table alone is neither a source KEM nor an advance meeting the gate. No QROM lifting or SHA security claim is inferred from the correctness calculation.

All three original grounds, corrected R316 LC coverage, R225 activation/slot scope, malicious setup and useful capsule correctness, auxiliary and sibling capsule composition remain unchanged. No qualifying result. No ordinary PR comment.
