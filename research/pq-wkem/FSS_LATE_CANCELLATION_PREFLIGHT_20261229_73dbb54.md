# Joint-key FSS with late cancellation — construction preflight

Date 2026-12-29. Actual start: syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918, 73dbb54ef6cde8cd0c5844f7b7faf71db21499b5. Read PR metadata, recent substantive discussion (R153, R176, R177, R225), head commit filename, and exact OR_PROOF_NATIVE_WITNESS_SWITCH_PREFLIGHT_20261229_3d0cd1d.md (blob b111700a5950b0821259c4f812603fa511464c47). Destination absent (404) at start ref; head reconfirmed before write. No external web, new Core claims, agents or numerical tests.

## Selection before implementation

The missing operation is a sender-generated, serialized public pair of nonlinear seed-walk programs that jointly yields the same fixed native capability on every qualifying ORIGINAL witness and is secure when BOTH programs, their correction words and all auxiliary data are available. Let R(x,w) denote the actual bounded original three-ground relation, not a new puzzle or an easier relation. Let w be a canonically encoded bounded witness (including length, padding and type checked by R). The proposed change is from R327's additive private-coefficient evaluator to two hash-tree state walks with correction at terminal states, and from R289's occurrence-wise independent labels to one walk indexed by the entire witness prefix. In particular, investigate whether a *late cancellation* FSS-style encoding, in which inactive prefixes remain indistinguishable from active prefixes even when both keys are public, can remove the ordinary joint-key traversal problem. This is a preflight of that proposed repair, not an assertion of a public FSS primitive. Do not assume one-key privacy implies full-public privacy.

## First candidate: joint-key prefix cancellation

Consider a binary depth-L seed tree, with public seeds and control bits in two serialized keys K0,K1 and public per-level correction words. From a prefix p each key deterministically computes its state S_j(p), and the public transition on bit b gives S_j(pb). Hash expansion may be domain-separated by claim, level and branch. Suppose a compressed distributed-point-function-style encoder preserves the strong cancellation invariant

    S_0(p) = S_1(p)  iff  no accepting witness extends p.

States here include every control field needed for public evaluation. Allow any number of accepting leaves, not just a planted point. If state representations are different, replace equality by a public cancellation test with the same iff guarantee. Suppose at a leaf the public outputs F_0(w) xor F_1(w) equal sigma on R=1 and zero otherwise.

Joint-key search is then immediate. Check the root; if live, expand both children using both keys, apply the cancellation test, and choose a live child. Repeat L times. By induction a live prefix has an accepting extension; the selected full leaf is an actual R witness. Complexity is at most 2L paired transitions plus tests; no special representation of an attacker is needed. It does not depend on collision finding or on the choice of hash. Build followed by this public algorithm itself finds an original witness on every true input for which correctness and the invariant hold. This cannot be a construction for hard-TRUE statements unless the original witness search is already easy under the same inputs and oracle access. In particular this is not a reduction rescuing the capsule by calling the found witness authorization: the honest witnessless Build has now become a witness finder.

The iff is essential. Mere equality of inactive states at some positions, or arbitrary FSS, does not imply this search. Standard single-key security is not contradicted. A single-point DPF also requires the point at setup, unavailable here; its efficient generation cannot be imported as an original relation compiler. Reject prefix cancellation before implementing.

## Repair: defer all observable cancellation to the terminal

Change the invariant rather than modify coefficient bases. Let both seed states remain distinct at internal nodes independently of whether the prefix admits a completion. At a leaf, compute a public terminal tag

    P(w) = H("joint-terminal" || ctx || S_0(w) || S_1(w))

with injectively framed states. A candidate Build chooses public root seeds, generates a public correction program T (no unknown witness), and publishes its native capability masked by a terminal correction. Open follows both full-prefix walks, computes P(w) and a correction derived from T, and decodes. The new necessary equation is a concrete polynomial-size T such that the final pad is constant and hidden across *all* accepting leaves but not recoverable on arbitrary fabricated paths.

First try a single terminal word D with D xor P(w) = sigma on every accepted witness. This gives P(w)=D xor sigma for every such w. For two fixed valid w,w' and distinct terminal oracle inputs, an independently sampled random oracle's fresh outputs agree with probability 2^(-lambda). More generally for m distinct fresh inputs the probability of equality is 2^(-lambda*(m-1)). These are conditional elementary correctness calculations only, not adaptive QROM security; they require fresh independently distributed hash answers, and do not hold by assertion for states intentionally correlated by setup. A capsule generated by independent seed walks and a single terminal word has no correctness argument. No parameter sweep or source-pad fixture is warranted.

The plausible mathematical repair is to have paired seed corrections transport a hidden common pad only at accepting leaves, without exposing any internal live-prefix test. This would preserve the full-prefix consistency of the walk and avoid the immediate greedy traversal. However the standard DPF correction generation uses the known target prefix and its two concrete seed states at every level. For R, neither that prefix nor the set of accepting leaves is available. Publicly XORing the two terminal states to zero on accept makes a fixed xor-masked terminal word directly public, not secret. Publishing a distinct terminal correction indexed by the full prefix requires generating the accepting-path state pads; the explicit tree has 2^L leaves. A public correction rule of the form D(w)=sigma xor P(w) after evaluating R is not serialized secret-free code: sigma is a retained constant. Omitting the check makes D(w) an unrestricted decryption. Ordinary hash expansion gives no identity for computing a correction at an unknown full-prefix state from corrections at other states.

An alternate implementation using a small verifier branching program would assign shared corrections to its public configurations rather than prefixes. The whole-prefix argument then no longer proves correctness of consistency: a branching program that rereads witness bits must authenticate the same witness at each read, and a full-state table that retains all previous bits is the previously excluded exponential construction. A compressed correction keyed by a full-prefix hash would require actual public label migration to the new configuration, not just a hash tag attached to a reusable row. Reject this alternate before implementing: it restores the already recorded occurrence-switching or complete-state issue rather than repairing it.

## Exact handoff

The candidate genuinely different from R327 is a *late-cancelling* pair of state programs (both public), with no public prefix liveness signal. A next constructive step would need an explicit hash-only generator of the paired corrections, independent of future witnesses, with full-prefix consistency and terminal common-pad recovery. In equations, for all R(x,w)=1:

    (K0,K1,T,D) <- Build(x,ctx,sigma)
    (s0,s1) <- Walk(K0,K1,w)
    P(s0,s1,T,w) = D xor sigma

where the final evaluator is fully serialized, has no secret sigma or private evaluator, and admits a simulator of the entire joint view. The simulator must address both public keys and correction correlations, native checking key/message, source coins, auxiliary input, other capsules, selective openings and arbitrary coherent QPT recovery/forgery; single-key FSS privacy or distributional independence of terminal hashes does not suffice. No such generator or simulator obtained. Do not revisit single-target DPF tables, prefix-equality search, independent-terminal pads, or reusable per-configuration rows as a purported advance.

Nonqualifying symbolic repair preflight. No code or checker execution claimed: the initial candidate has the exact joint traversal, and the concrete late-terminal word repair fails its necessary correctness equation. No generic impossibility claim, no new source verifier result, no change to R316 correction or R225 endpoint scope, no weakening of any of the three independent original grounds or malicious setup/network obligations. No ordinary PR comment.
