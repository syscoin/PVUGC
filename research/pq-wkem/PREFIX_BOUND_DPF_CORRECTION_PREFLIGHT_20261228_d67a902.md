# Prefix-bound distributed-function correction preflight

2026-12-28 UTC. PVUGC PR #1, actual starting head d67a90234588d392e8baebe035808cdbb44e7e48, branch research/pq-wkem-validation-20260918, head repository syscoin/PVUGC, open/draft/unmerged. Read PR metadata and recent substantive comments (including R153/R176/R177/R225), head commit's changed-file name and exact head WITNESS_FIBER_LIST_RECOVERY_PREFLIGHT_20261228_1751ee8.md (blob b5861307b951598993fc62caa6c85e0a3b6079a8); also read OR_TRANSCRIPT_SWITCH_PREFLIGHT_20261228_da3b033.md at 1751ee869839b4c77c12b7b47c3af5a773e53531. Rechecked head and confirmed new path absent (contents API NOT_FOUND, HTTP 404). No web/external literature, no new Core source claims. Symbolic construction selection, no implementation or test run.

## Operation and selection before implementation

Keep V_x(w) as the original complete bounded verifier, with all three independently sufficient OR grounds and full claim/source/LC/maturity binding. For a padded canonical witness encoding w of length n, seek a polynomial-size pair of hash-based distributed function keys whose PUBLIC joint evaluation on w returns one fixed encapsulation key K on every V_x(w)=1. A symmetric authenticated encryption of the fixed native capability s under K would then be a candidate capsule component. Its context includes all original bindings and VK/message, and the native forgery obligation remains separate. The builder does not know the future witnesses.

The explicit mathematical change from R289 is to use two prefix-dependent seed trees, not independently reusable local wire shares: every expansion includes the whole witness prefix, and rejection is absorbing when the two states coincide. The change from R327 is to use nonlinear hash expansion and conditional seed corrections, not an additive low-degree evaluator over invalid traces. The full tree can have exponential width but only one path is followed per Open, so the preceding explicit finite-state projected-list algorithm is not assumed applicable. This preflight tests whether a compact distributed-point-function-style correction mechanism can make that exponential implicit state space usable. Both keys must be public; ordinary security against a holder of only one function-share key is irrelevant.

## Concrete candidate

Work in a domain-separated classical random-oracle model for the candidate hash expansion; this is not a claim about concrete SHA. Let the two public root states be (a_j,t_j), j=0,1, with a_j a lambda-bit seed and t_j a bit. Let p be the exact bit prefix already traversed. For the next bit b, independently expand each seed into (u_j,v_j) using H_expand(ctx,p,b,a_j), where u_j is lambda bits and v_j is a bit. A common correction pair c=(c_s,c_t) for the current level and branch updates the state by

    a'_j = u_j XOR (t_j * c_s)
    t'_j = v_j XOR (t_j * c_t).

Here multiplication by the bit is selection of zero or the correction, not field multiplication. Build would publish roots, polynomially many corrections, and the final correction table, plus the encrypted s. Open follows the whole actual source-witness bit string, retaining both states. This is a concrete evaluation format but not yet a Build algorithm for V_x. An identical pair of states remains identical on every extension under the same correction schedule. The hoped-for format gives an identical pair (zero output difference) on rejecting leaves, and a nonzero pair on qualifying leaves. No enumeration of all states is allowed in Build.

In the usual nondegenerate active pair with unequal seeds and opposite control bits, to make a child pair equal one must satisfy BOTH

    c_s = u_0 XOR u_1,
    c_t = v_0 XOR v_1.

The first is necessary regardless of what happens in the control-bit rule. If parent control bits are equal the common correction cancels in the seed difference, so it cannot force seed equality unless the two fresh expansions already coincide. If the seeds are identical with opposite control bits, the necessary seed correction for equality is zero; that degenerate case must be treated separately, not counted as four independent hash inputs.

### Correction reuse calculation

Consider two distinct active prefixes p and q at the same depth whose same next-bit branch b is required to become inactive, and suppose a single branch-specific correction c_s is reused. Assume each pair has unequal seeds and opposite control bits. Because the full prefix and branch are hashed, the four expansion inputs are distinct, even if seeds repeat across the two prefixes. Thus both equalizations require

    H_seed(ctx,p,b,a_0(p)) XOR H_seed(ctx,p,b,a_1(p))
      = H_seed(ctx,q,b,a_0(q)) XOR H_seed(ctx,q,b,a_1(q)).

The same necessary equation arises for pruning both children of a single nondegenerate active prefix if the correction word is shared across its two child branches. For any four distinct fresh lambda-bit random-oracle outputs this has probability 2^(-lambda). More generally, for a classical adaptive transcript with Q distinct expansion-domain queries, the probability that any four distinct queried inputs satisfy such a zero-XOR relation is at most binom(Q,4) / 2^lambda: at the time the last member of any fixed set of four query indices is first queried, its output is fresh uniform conditional on the previous outputs. The event that the transcript stops early can only remove candidate index sets. This bound includes classical grinding during Build and the particular honest Opens under consideration, provided all relevant expansion queries are counted and there is no hidden correlated oracle-query advice. A larger transcript containing both earlier source queries and capsule queries is harmless under true domain separation and the same classical query accounting; no quantum query bound is claimed.

Consequently compact corrections that are reused at independently prefix-bound nondegenerate pruning sites do not generically implement the desired source prefix tree. This is not a theorem that the actual ORIGINAL witness tree has a particular number of pruning sites, nor a theorem about arbitrary corrections generated by an implicit algorithm. It identifies the constraint on this proposed format if it needs multiple such sites in the same correction class. Conventional point-function correction can be chosen along one known active path; that case does not construct Build for future unknown certificates.

## Attempted repair: no internal pruning, terminal nonlinear binding

Avoid the internal correction conflict entirely by retaining exponentially many active prefixes, with polynomial work on any single path. Allow public terminal checking of the entire source witness, rather than trying to represent the set of extendible prefixes. Let the two final seeds be A_j(w). Form independent terminal hashes

    Y_j(w) = H_final(ctx,w,A_j(w)),
    D(w) = Y_0(w) XOR Y_1(w).

Try a common final correction word F (or F_i for a public polynomial-size terminal class index i(w)) with Open output K = D(w) XOR F_i(w). This is a nonlinear prefix-bound differential pad rather than a sum of independently selectable wire masks. For every qualifying ORIGINAL witness it must satisfy

    F_i(w) = K XOR D(w).

Take two distinct qualifying witness strings w,w' assigned to the same terminal class. If both terminal seed pairs are unequal, the four H_final inputs are distinct because the complete w is included, so correctness for both requires a zero-XOR relation among four fresh terminal hashes. The preceding adaptive classical bound applies separately to terminal-domain queries. For two fixed admissible witnesses, independent of capsule-domain random-oracle answers, correctness for both in the same class cannot hold with high probability under polynomial classical query bounds in this format. If both seeds coincide at a qualifying leaf, D(w)=0 and the corresponding F_i is literally K; since F_i is public, the adversary can try each of the polynomial number of published corrections against the public native verification condition after decryption. If only one of the two pairs coincides, correctness for the other requires its two distinct terminal hashes to collide; the classical union bound is binom(Q,2)/2^lambda, and the zero-difference leaf still publishes K. Public t-bit selectors or sign changes that only decide whether to XOR the single shared correction do not repair these equalities in this stated XOR format: when no correction is applied the same-capability condition is directly D(w)=K. This analysis concerns this explicit candidate, not all possible functions of terminal seeds.

Thus even granting a way to classify/prune every original-source witness, the prefix-domain binding proposed to prevent label mixing conflicts with compact reused output corrections for multiple qualifying witnesses in a class. Allocating independent correction words for every possible full witness changes setup complexity and requires knowing the corresponding states; the number of qualifying witnesses/classes for the actual bridge relation was not measured and is not asserted here. The proposed repair is not to force one canonical witness. Removing the prefix from H_final would remove the distinct-input argument, but would also discard the exact new binding mechanism; it would require a fresh joint consistency proof, not transfer the argument for prefix-bound hashes. Do not sweep seed sizes or change XOR bases for this variant.

### Dynamic correction alternative

Consider publishing an algorithm rather than a static final table. Given both public roots and an arbitrary supplied prefix, anyone can compute both seed states. A dynamic pruning correction computed as the XOR of the fresh expansions is therefore possible when the public verifier tells it to prune. This solves the *local equalization* equation but not the same-capability equation. At a qualifying leaf the dynamic final correction algorithm must compute K XOR H_final(ctx,w,A_0(w)) XOR H_final(ctx,w,A_1(w)) without access to K, except through the public capsule. Both terminal hashes are already public-computable given w; hence the public dynamic correction plus these hashes is itself an original-source release of K. Giving the algorithm K as a public constant or merely an honest-code validity check makes it bypassable; retaining a private correction key leaves the required public evaluator unconstructed. A standard single-key distributed-function simulation cannot justify publishing both correlated keys or such a correction producer. One would need a noncircular joint simulation of those public values, not just independent pseudorandomness of seed expansions.

The genuine next construction task in this direction is to generate a prefix-dependent terminal correlation without a public K and without assigning independent entries to all accepting leaves. A possible new design would have to depart from the fresh independent terminal-hash XOR model, e.g. supply a different nonlinear decoder with an explicit Build and simulator; neither an assumed source-conditioned correction oracle nor a witness-independent terminal mask is that design.

## Scope and composition

This preflight intentionally does not implement the rejected candidate. No runtime tests, native signature, measured QPT security, or successful original release are claimed. The correctness calculation is classical random-oracle idealization only; it does not lift to an arbitrary QPT recovery extractor. It grants authentic qualifying w for the terminal equation rather than substituting a toy source or making new claims about the actual chain rules. It does not show all DPF, distributed function sharing, hash-based encryption, or witness-KEM schemes impossible. Full-public FALSE and hard-TRUE security, source-coin/auxiliary correlations, related capsules and selective openings, same-message native forgery, malicious setup/correctness and all native contributions remain unsolved. The R225 activation-bound versus slot-global endpoint decision is unchanged. No ordinary PR comment or user notification.
