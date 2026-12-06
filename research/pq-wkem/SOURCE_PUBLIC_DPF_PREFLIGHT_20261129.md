# Public two-key PRG tree carrier — 2026-11-29 UTC

Nonqualifying static construction/repair iteration. No completed ORIGINAL-source release.

## Selection and provenance

Actual starting syscoin/PVUGC PR #1 open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 747b991b39ce606ba77971abf9d47584e7b87706. Read PR metadata, recent substantive comments through R225, head commit metadata, exact head file SOURCE_SPECIAL_SOUNDNESS_ADAPTOR_PREFLIGHT_20261128.md (blob a4ca54db26e82e17970c1087ae823d7c073629bd), and SOURCE_SEPARATOR_RECTANGLE_PREFLIGHT_20261128.md at 1c75d35f829d2df14788a0a66e07d927455d9e72. Rechecked actual unchanged head and new path absent (404). No external web/literature, other repo access, agents, code execution tests or new Core source claims.

Missing operation: a pre-witness serialized classical-PPT Build must make the same frozen native safe cancellation capability accessible from any qualifying ORIGINAL witness, without releasing it to arbitrary public evaluation on nonqualifying evidence. All three original OR grounds and claim/maturity/source bindings stay unchanged.

Mathematical change attempted versus R289 independent intermediate-label splicing: replace the collection of gate labels with TWO complete prefix-dependent state chains, using the correction-word mechanism of a distributed-point-function-style PRG tree. A state is a seed and a control bit, and identical state pairs coalesce irreversibly. Thus there is no choice of a local intermediate label detached from the entire prefix. The proposed secret output comes from combining two evaluations at the SAME complete ORIGINAL certificate. Examine the full TWO-key public distribution, not ordinary single-key privacy. This is an implicit state-tree approach rather than another coefficient basis, exact-separator table or special-soundness proof adaptor.

## 1. Serialized candidate

Let W(x,w) be the unchanged bounded ORIGINAL deterministic verifier, including full authenticated relevant evidence. Fix an unambiguous padded encoding w in {0,1}^N, with a checked length and no acceptance of malformed padding. The tree consumes these bits in order. Let K be a fresh lambda-bit payload key, and the frozen native capability be sigma. Build publishes a domain-separated hash wrap of sigma under K, and attempts to generate two PRG-tree keys. Both are necessarily public. Any Open must compute the same K for every accepting w. The diagnostic target function for the tree is F(w)=K if W(x,w)=1, zero otherwise (take K nonzero).

A tree state for evaluator i in {0,1} is (s_i,t_i), a lambda-bit seed and a control bit. Start with two sampled seeds and t_0=0,t_1=1. A deterministic expansion G(s) yields left and right seed/control pairs. For prefix p and child b, apply a common correction word (u[p,b],v[p,b]) to both evaluations, gated by their respective control bits:

    (a_i,c_i) = G(s_i)[b]
    s_i' = a_i XOR (t_i * u[p,b])
    t_i' = c_i XOR (t_i * v[p,b]).

Here multiplication by a bit is selection of a string or zero, and all encodings are canonical. Corrections are public data or the output of a serialized public evaluator Q(C,p,b); they cannot be computed by a retained secret service. Hash/PRG domains include complete context, capsule, depth, branch and purpose. The diagnostic allows prefix-dependent corrections, a stronger interface than ordinary level-only correction words. A common terminal correction word Z, with public hash H_out, gives

    y_i(w) = H_out(ctx,s_i(w)) XOR (t_i(w) * Z)
    F_C(w) = y_0(w) XOR y_1(w).

One can instead use terminal words Z(C,w); that variant is considered below. If the two complete states ever coincide, the same expansion and correction make their children coincide, so all descendant outputs are zero. No intermediate label mixing is needed or assumed.

For a *known single target leaf*, Build can set the off-path correction to make its two child states coincide, because the parent controls differ. Explicitly choose u_off=a_0 XOR a_1, v_off=c_0 XOR c_1. Choose v_on=c_0 XOR c_1 XOR 1 on the target child to keep controls different, and any u_on. Follow the target prefix to the leaf. With Delta=H_out(ctx,s_0) XOR H_out(ctx,s_1), choose Z=K XOR Delta. This is an explicit O(N) level-table construction for that known point, using one off/on pair of corrections at each depth. Equal states off-path stay equal even when subsequent corrections are shared with the live path. At the target, F_C=K. Ordinary single-key DPF-style security is not being asserted here. For the ORIGINAL source problem Build does not know a single target point, and must open for all future qualifying leaves. The single-point algorithm is only a diagnostic starting operation, not a replacement source relation.

## 2. Attempted all-source extension using exact coalescence

Try to encode an implicit tree of all accepting ORIGINAL witnesses, enforcing the global invariant:

    if prefix p has no accepting descendant: the two states coincide;
    if prefix p has an accepting descendant: the two states differ.

This is a genuine global consistency condition rather than a local syntactic gate-validity check. At a live prefix with different controls, the preceding correction formulas allow collapsing either dead child independently or maintaining different controls for either live child. This removes the local split-label issue in the explicit representation; Build would need to determine which children are live (already an expensive existential query), and generate correction words without revealing K. Grant even an efficient serialized Q producing all needed words with this invariant. Its full-public behavior itself defeats hard-TRUE security:

    Start with both public initial states.
    For depth j=0..N-1:
        compute the two child state pairs for b=0 and b=1;
        choose any b where the states differ;
        retain the chosen pair and append b.
    At depth N return w.

On every TRUE instance the induction starts live, at least one child is live, and the chosen child is live by the exact invariant. At the leaf this gives W(x,w)=1. The algorithm uses at most 2N public correction-word computations, 4N expansions, equality checks and no attacker internal state, advice, source coins, preimage search or rewinding. If there is no accepting descendant and the root invariant is enforced, root equality itself reveals FALSE; relaxing just the root does not affect extraction on TRUE. This is a straight-line classical algorithm, hence also available to a QPT adversary. In the known-point diagnostic it recovers the target leaf from the two public keys in O(N), independent of the strength of G. In the all-source case the result contradicts the intended hard-TRUE source premise whenever the public compiler is efficient on such a family. This is not a general impossibility of FSS, hash-based WE or this bridge relation. In a family where source witnesses are already easy, this particular observation does not establish an unauthorized recovery attack.

The key contrast with the usual two-server use is that here neither key can be kept private or separated from the other. Single-key hybrids cannot be pasted together: the exact state comparison depends on the joint correction-word correlations. The exact invariant is also stronger than required for correctness; thus next try to remove that invariant rather than improve the PRG or table encoding.

## 3. Repair attempt: allow dead but noncoalesced decoy prefixes

Keep pairs noncoalesced at some or all dead prefixes. This defeats the greedy extractor in section 2: a differing child is no longer a certificate of an accepting continuation. Do not demand a public live-state oracle. This is the relevant mathematical change to the attempted repair, not another parameter sweep.

Now let d(w)=t_0(w) XOR t_1(w) and Delta(w)=H_out(ctx,s_0(w)) XOR H_out(ctx,s_1(w)). The exact terminal condition is

    Delta(w) XOR d(w)*Z = K*W(x,w).

For d=0, correctness requires Delta=0 on rejects and Delta=K on accepts. For d=1, it requires Z=Delta on rejects and Z=K XOR Delta on accepts. In particular a SINGLE common terminal word demands all d=1 rejecting leaves have exactly the same Delta and all d=1 accepting leaves have exactly the same Delta, with their two values differing by K whenever both classes occur. A noncoalesced state pair on a rejecting leaf with equal controls also needs Delta=0. These are joint restrictions, not marginal pseudorandomness claims.

The known-point compiler sets Z from one pair and makes every off-path pair identical; it has no operation to enforce the new equalities across independently evolving decoy and accepting paths. In a deliberately limited ideal diagnostic, fix two distinct disjoint terminal seed pairs before sampling the independent H_out outputs, with d=1 for both and the same required class. Their two Delta values are independent uniform lambda-bit strings; the necessary equality holds with probability 2^-lambda even if Z is selected afterward. This exact probability does NOT apply to a fully adaptive compiler that chooses states using H_out, reuses seed pairs, or constructs correlated terminal corrections; it only rules out relying on uncorrelated terminal seeds. If one reuses an identical terminal state pair (including its controls) across an accept and a reject, their outputs are identical, contradicting nonzero K. This is why merely forcing terminal normalization by merging all paths is not a repair.

Attempt to use a public terminal word evaluator Q_term(C,w) instead. For the simple all-d=1 design the necessary and sufficient equation becomes

    Q_term(C,w) = Delta(w) XOR K*W(x,w).

Delta(w) is computable from BOTH public tree keys for arbitrary input, including malformed source strings. Therefore given a purported Q_term one obtains a public program for K*W(x,w) by XORing out Delta(w), with no secret state. Conversely any such serialized public program suffices to implement Q_term. This is an exact two-way transformation at the algorithm level, not a security reduction and not an independently justified primitive. The repair has relocated the original release operation to the terminal word. Ordinary PRG expansion and correction words supply no such program. With arbitrary d, accepting leaves having d=0 would require the tree itself to implement the secret-dependent Delta. Leaving that case to an unspecified private state generator is equally incomplete.

One can enumerate all leaves and set individual corrections by checking W; this would produce an exponential public function table and trivially allow search in its explicit representation. It is not a PPT Build on original certificate length. Do not substitute a fixed source preimage, known challenge witness, newly invented source token, or externally evaluated secret terminal function for the actual future source relation.

## 4. Joint simulator status and disposition

For the exact-coalescence candidate, the joint keys reveal the live-prefix predicate to an explicit public evaluator; a simulator for the hard-TRUE full view cannot use ordinary single-key privacy to remove that predicate while retaining the real joint distribution. No general simulation impossibility is claimed. For the decoy variant, the terminal correlation needed for honest every-witness opening has not been constructed. A proposed simulator that replaces the terminal word by independent uniform bits would have to preserve the displayed deterministic equalities at all valid leaves; those equalities are efficiently testable given a valid witness as auxiliary input. In the restricted independent-pair diagnostic they are not preserved. No extraction from adversary internals or QROM-to-concrete-SHA lifting has been used.

Reject the exact-coalescence public DPF tree on hard-TRUE source instances. Do not repeat with larger PRG states, more tree keys, correction word compression, or point-target fixtures. The decoy-tree continuation would need an independently constructed jointly secure, succinct terminal normalization of two prefix-dependent public evaluations: all authentic ORIGINAL accepts yield the same K, all other inputs cannot reveal K, while the joint public keys expose neither a greedy reachability oracle nor a separate public coefficient for K. A terminal program assumed to implement K*W is not that construction. No such normalization obtained.

The original three OR branches, authenticated source and relevant LC maturity, R316 coverage-only correction, R225 slot/activation binding, malicious setup, multi-capsule security and native signature recovery/forgery remain unchanged. No practical original Build/Open, arbitrary full-public QPT argument, qualifying missing advance, ordinary PR comment or completion.
