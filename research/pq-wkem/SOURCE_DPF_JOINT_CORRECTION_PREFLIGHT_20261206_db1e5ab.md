# Joint correction-word source release preflight — 2026-12-06

NONQUALIFYING. Static construction/repair iteration, not a PQ security proof, original-source WKEM, or new consensus result.

## Continuity and selection

Actual syscoin/PVUGC PR #1 at start db1e5ab18b75a870f9cdd656c5193364a9ff5342, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion (R153, R176, R177, R225), head commit metadata, and exact-head SOURCE_WITNESS_ACTION_CENTRALIZER_PREFLIGHT_20261206_b8d438b.md, blob a6946d8f3edd187ce4f9902be5b279cf604b56bd. Scoped commit searches for prefix cover, punctur, branching program, oblivious transfer, distributed point, secret sharing, DPF, function secret sharing, correction word, distributed point function returned no hits; not an archive-wide novelty claim. Initial metadata call failed field-name schema validation; corrected read succeeded. Rechecked PR head unchanged and destination absent (404). No external web, literature, other repo, agents or new Core claims. A longer local draft was written; this published note is a separately composed preservation of its complete mathematical derivation, not a byte-for-byte claim about the local draft.

Missing original operation: witness-free classical-PPT Build(x,S) before future evidence exists and serialized public Open(C,w)=S for every qualifying ORIGINAL certificate, for the same fixed native safe cancellation capability S, with full-public arbitrary QPT recovery/accepted-forgery reduction. Retain all three independently sufficient grounds and every source typing, authentication, maturity, claim/native binding constraint. Let V_x be the actual bounded original verifier, not a smaller substitute predicate. Canonically and injectively encode witnesses at length n including type/length (valid padding checked by V_x). Any distinct qualifying witness must open. No new source rules assumed.

Reject beforehand: another affine coefficient representation (R327), source-independent garbled label recombination (R289), public reference-action conjugation (immediately previous note), and DCF on numeric work/difference summary (raw summary can be fabricated, as in R176). No fixtures or parameter sweeps for them.

Distinct mathematical change: release mask as joint differential of two hash-expanded root-to-leaf states, rather than a single source label, private coefficients, or a commuting action. Control-bit equality makes dead branches coalesce and prevents independent intermediate-label recombination in the proposed honest evaluation. A shared final correction word would carry the same native capability for every live full witness. Investigate whether a DPF-like correction schedule can be generated before knowing ANY accepting leaf, directly from V_x. Unlike ordinary private distributed point functions, both keys and all correction words must be public. The joint state, not either marginal, is the security object.

## 1. Exact candidate and correctness obligation

Let H be domain separated. G(s,a)=(g(s,a),h(s,a)) is hash expansion on seed s and next bit a, with g lambda bits and h one bit. States of party b in {0,1} at prefix p are (s_b(p),t_b(p)). Sample independent roots with t_0(empty)=0,t_1(empty)=1. All roots public. At level j, branch a, use correction words (c^s_{j,a},c^t_{j,a}) and update:

    s_b(pa) = g(s_b(p),a) XOR (t_b(p) * c^s_{j,a})
    t_b(pa) = h(s_b(p),a) XOR (t_b(p) * c^t_{j,a})

Bit-times-string is zero or the string. If pair states equal they remain equal under every common next bit. With opposite controls at p the exact differences at child are

    D_s(pa)=g(s_0(p),a) XOR g(s_1(p),a) XOR c^s_{j,a}
    D_t(pa)=h(s_0(p),a) XOR h(s_1(p),a) XOR c^t_{j,a}.

Let F(s)=ExpandHash("terminal",ctx,s,len(S)). Candidate Open processes one complete canonical w and returns

    Y(w)=F(s_0(w)) XOR F(s_1(w)) XOR ((t_0(w) XOR t_1(w)) * E),

where E is a single final correction word. It can run V_x as an honest diagnostic, not a secrecy gate. Dead leaves require equal states (then Y=0). All accepted leaves require opposite controls and

    F(s_0(w)) XOR F(s_1(w)) = Delta,       (1)
    E = S XOR Delta.                       (2)

Delta must not be recoverable from public setup except through an actual qualifying original certificate (or independent justified break). Roots, V_x, correction schedule, E, ctx, VK/message, auxiliary/sibling views public. Native verification detects wrong Y but does not create the gate. The intended simulator must sample roots/words/E jointly without protected S and maintain their necessary correlations, not independently hide two key shares.

Open's state operations are explicitly specified; Build is unconstructed: need correction schedule and (1) before future leaves. Ordinary singleton DPF setup computes correction words by tracing a known point and siblings; cannot use an unknown accepting witness.

## 2. Attempted repair A: single correction per depth/branch derived from existential extension

Define live(p)=exists z of length n-|p| with V_x(p||z)=1. At every live p controls opposite; at dead child both differences zero. A shared c^s_{j,a} must satisfy simultaneously for every live p of depth j with dead a-child:

    c^s_{j,a}=g(s_0(p),a) XOR g(s_1(p),a).    (3)

Shared c^t_{j,a} similarly equals h(s_0(p),a) XOR h(s_1(p),a) XOR live(pa) for every live p. Exact expansion, not a rank theorem or independent-label hybrid.

First obstacle: live(p) is search/extension, not efficiently computed completed-certificate verification. Cannot simply invoke it in Build. Even granting an oracle for it would not solve shared-word compatibility. For two distinct live prefixes with four distinct seeds at level j, condition on the seeds and fresh untouched branch-a hash queries. In a classical random-function idealization the two right sides of (3) are independent uniform lambda-bit values; shared correction exists with probability 2^-lambda. This is conditional on independence, not an adaptive bound or concrete SHA claim. Exact algebra holds without idealization; a deliberately correlated seed family could evade the premise. The proposed independent expansion plus per-level correction has no mechanism to enforce those constraints.

## 3. Attempted repair B: correction at each prefix instead of each level

Allow succinct correction circuit C_x(p,s_0,t_0,s_1,t_1,a) returning words for its joint state. Both roots public, every prefix state computed publicly. At any reached parent with opposite controls, setting

    c^s(p,a)=g(s_0(p),a) XOR g(s_1(p),a) XOR d(p,a)
    c^t(p,a)=h(s_0(p),a) XOR h(s_1(p),a) XOR b(p,a)

forces D_s(pa)=d(p,a), D_t(pa)=b(p,a), exactly. If b=0,d=0 pair coalesces; if b=1 can retain active differential. This direct local correlation repair needs no independent hidden labels. Could defer dead-path recognition until terminal verifier bit instead of existential extension. But if d public and terminal F hash expansion, specifying seed XOR differential does not specify output XOR differential in (1). In independent random-function diagnostic at a fresh distinct pair, output difference uniform. Secret offset does not yield a common hash difference.

Try making output itself corrected state (F identity, lambda-bit S or fixed key K wrapped around longer S). Removes nonlinear mismatch. Set b(p,a)=V_x(pa) at terminal depth and seek d(p,a)=Delta when accepted, zero otherwise. Correctness now exact and no separate source-summary witness. But public C_x at terminal must return g(s_0(p),a) XOR g(s_1(p),a) XOR Delta on EVERY accepted full w. First two terms public. Thus required terminal correction is precisely

    C_x^s(...) XOR g(s_0(p),a) XOR g(s_1(p),a) = V_x(w) * Delta.   (4)

If Delta clear in C_x (even behind V_x check), attacker extracts it and obtains S=E XOR Delta without witness. If a public global constant E0 allows computing Delta at fabricated active state, same bypass. Keeping Delta as unavailable private circuit input makes (4) not publicly executable. Public hash of Delta supplies no inverse map at accepted leaf. Encoding (4) via ordinary DPF needs specifying all accepted points or new succinct function family with precisely desired full-public property. Calling its output a correction word rather than capability is not an independent foundation. The exact missing operation is joint active-output differential, not local seed transport or label consistency.

Explicit prefix table not practical: Build needs all relevant prefixes/accepting points before future evidence. Explicit polynomial complete-state graph likewise does not give hard witness relation: reachability gives original accepted input by following edge labels if graph preserves full V_x. Implicit graph with private correction values needs new public correction evaluator. These are rejected historical complete-state graph fallbacks, not experimental candidates.

## 4. Joint-view simulator and handoff

Honest algorithm sequential along one full bitstring, not arbitrary independent per-wire openings. Public roots expose both seed states for any chosen prefix. Standard DPF one-key privacy unavailable. A simulator of one root/word marginal cannot program different terminal difference in other marginal: (1) joint equality, an observer with valid witness can test together with E and native checking. Need joint root/word distribution simulation and hard-TRUE recovery reduction without adversary query log. Clear-Delta repair breaks FALSE and hard-TRUE confidentiality without quantum computation, preimage finding, or source forgery. Original per-depth candidate lacks correctness. No QPT claim.

Reject direct DPF generalization and terminal public-constant repair before execution. If pursuing differential correction, need actual classical-PPT sampler of public roots, compact correction schedule and hidden common Delta, with public evaluation of original witness paths satisfying (1) at every accepting leaf and no public reference/clear-offset extraction; jointly simulatable with correlated native key/context, malicious source coins, auxiliary data and sibling capsules. Equation (4) identifies why normalizing terminal state with public joint roots does not supply that operation. A new construction cannot call an assumed predicate-dependent correction evaluator. Do not spend runs on seed length, PRG rounds, DPF depth, one-key privacy proofs or state-graph packing.

Static algebra only; no executable cryptographic tests or new consensus claims. Preserve R316 coverage-only correction, R225 slot-global versus activation-bound scope, all three grounds, one-honest N-of-N erasure, same exact fixed contributions, DA and timely inclusion. No qualifying notification or PR comment.
