# Paired hash-expansion correction keys for original-source release — preflight, 2026-12-03

NONQUALIFYING. No original-source WKEM or full-public QPT/native forgery proof. No ordinary PR comment.

## Provenance and selection

Actual syscoin/PVUGC PR #1 start/rechecked head 9a83d82fbae75391df237793c5def769eaf03857; open/draft/unmerged; branch research/pq-wkem-validation-20260918. Read PR metadata and recent substantive discussion (R176/R177/R225), exact head commit file metadata, SECRET_FINGERPRINT_STREAM_RELEASE_PREFLIGHT_20261203.md (blob 7b8b2dfdec60a08372f2f0d108da82c806d89519), and the authenticated-frontier, dual-mode hash gate, conditional transcript sampling and commuting-action preflights at that head. Narrow commit searches for witness-indexed, universal circuit, randomized encoding, distributed point function, functional encryption, secret-sharing, constrained PRF and program garbling returned no matches; not a claim of archival novelty. Destination absent (404). Static algebra only; no executed checker, new Core-source claim, web or unrelated repository.

Exact missing operation: witness-free classical-PPT Build(x,S) and public Open(C,w) yielding the SAME frozen native cancel capability S for EVERY qualifying ORIGINAL certificate. Preserve the complete three-way OR (relevant greater exact BTC cumulative work, finite authenticated burn refutation, qualified mature SYS inconsistency/tag fault), all original relevance and source authentication, and the full public/native auxiliary experiment. The question is whether paired hash-expansion correction keys (a function-secret-sharing-style mechanism) can achieve source-conditioned output hiding even though BOTH keys are public.

Selection: unlike R289 independent occurrence masks, force both evaluations along the SAME canonical input path and use correlated seed/control-bit updates with inactive states permanently equal. Unlike the preceding explicit-state machine, this is an implicit exponentially wide binary trie represented by seeds and compact correction words. Unlike R327 no low-degree coefficient oracle is used. Test a second mathematical change too: allow divergent dummy prefixes that become inactive only later, so a greedy live-prefix search is not automatically complete. Neither a two-server noncollusion assumption nor an ideal FSS for S*R is acceptable.

## 1. Concrete paired expansion and terminal correction

All encodings canonical. Context ctx binds the original chain/protocol/claim/outpoint/withdrawal/burn/amount/recipient/reserve/authorization/replay/baseline/anchors/window/LC depth/relevant height/reset/deadline/native message and VK/capsule identity. Let G(s)=(s_L,t_L,s_R,t_R) be domain-separated hash expansion, lambda-bit seed children and one-bit controls. Let Hout expand to |S| bits in a separate domain. Fix canonical finite original certificate bit length L (with parsing and padding included in R_x).

Begin with independently sampled root seeds s0,s1 and controls t0=0,t1=1. Both keys are published. At a paired node with states (s_j,t_j), define the correction word CW=(a,b_L,b_R). For chosen input bit c, each key computes:

    (u_j,v_j) := G(s_j)_c
    s'_j := u_j XOR (t_j * a)
    t'_j := v_j XOR (t_j * b_c).

Here multiplication by a control bit selects either the all-zero vector or the supplied word. If the pair states are identical, their children remain identical for any common CW, regardless of the input bit. For unequal controls at an active node, one can cancel a designated child c_bad exactly by setting

    a := u_0(c_bad) XOR u_1(c_bad)
    b_c_bad := v_0(c_bad) XOR v_1(c_bad).

For the other child c_good set b_c_good so the control XOR is 1. This is the ordinary paired correction invariant; no assumption of point privacy with both keys given. For a SINGLE designated L-bit target alpha known to Build, choose one word per layer from its active pair and cancel the other child. All other prefixes remain inactive. At the target leaf compute

    D := S XOR Hout(ctx,s0_alpha) XOR Hout(ctx,s1_alpha).

Publish both root seeds, control convention, all correction words, D, x and ctx. The public evaluator processes the input bits and outputs

    Z := Hout(ctx,s0_leaf) XOR Hout(ctx,s1_leaf)
         XOR ((t0_leaf XOR t1_leaf)*D).

At a non-target leaf Z=0; at alpha Z=S. This exact XOR construction is a diagnostic instantiation only; setup knows alpha here, unlike the ORIGINAL problem. It does not assume a trusted server, hidden key, or inaccessible evaluator.

## 2. Full-public pair reveals the point in L steps, even for an exponential trie

At each active pair compute both children from the published seeds and CW. The bad child has control XOR zero; the designated child has control XOR one. Follow the latter. After L steps the target alpha and exact S are obtained. This does not enumerate the exponentially many leaf paths or require a collision, query transcript, forged source atom, internal representation or label splice. It is polynomial even when the implicit trie width is exponential. In the diagnostic point relation the algorithm learns the point; this is NOT recovery without a witness if that point is an actual qualifying original certificate. Rather, the proposed hidden-point use of this compiler makes the point public to a PPT algorithm. Single-key pseudorandomness says nothing about the actual two-key public experiment.

For a many-witness variant, suppose unequal control parity means that at least one qualifying original completion exists, and at each live prefix at least one child is live. The same greedy descent finds a qualifying original certificate in L steps, regardless of how the common correction was formed. This conditional search observation applies only if such a prefix invariant holds exactly and the transitions are serialized PPT. It is not a claim that general implicit machines can be searched efficiently. Build also lacks the needed existence-of-completion decisions for future original source atoms; a public R_x checking a complete certificate is not an algorithm for these decisions.

## 3. Repair attempt: divergent dummy prefixes plus source-conditioned terminal merge

To avoid the live-prefix assumption, allow arbitrary inactive-language prefixes to remain divergent until their last bit. Thus a child with unequal control need not contain any accepting completion, and greedy descent can be trapped. This really changes the preceding attack premise. Try one common public correction word per layer as in section 1; grant that some alternative control schedule makes t0_leaf XOR t1_leaf equal the full original R_x(w) on every completed path. This is a substantial unconstructed condition, not something achieved by checking R_x after output recovery.

Even with this grant, the usual paired correction has an additional exact constraint. At every active prefix p, if one child c(p) is to become inactive immediately, the required same layer seed correction is

    a_i = G_seed(s0(p),c(p)) XOR G_seed(s1(p),c(p)).

At TWO such prefixes with distinct unordered expansion inputs, these are generally distinct values. Under a separate ideal random expansion at fresh inputs, their equality has probability 2^-lambda, not certainty. The exact constraint holds without any random-oracle premise; the probability statement is only for fresh distinct inputs with no adaptation. In particular the single-target construction's one-word-per-layer property relies on there being only one divergent active pair per layer. It does not implement arbitrary branching and late cancellation.

A natural repair is prefix-specific CW_i(p), generated by the actual current pair rather than published exponentially. Given both public pair states, an opener CAN compute a cancellation correction for a chosen branch. But then the generator also needs to know which branch to cancel while preserving all original-valid leaves. Choosing using a purported acceptance bit supplied by the caller is insufficient: the caller can choose both control trajectories and access the raw terminal output. Deriving the choice from the actual complete R_x(w) does not by itself solve the terminal capability equation below. We can defer all cancellation to the terminal, but then we still need an authenticated source-dependent merge with one common D.

For the terminal equation, grant any exact control predicate and write K(w)=Hout(ctx,s0(w)) XOR Hout(ctx,s1(w)). Correctness on all qualifying witnesses requires

    K(w) = S XOR D   for EVERY w with R_x(w)=1.

There is no such guarantee from individual-key FSS privacy or from parity correctness. A distinct pair of seed endpoints need not yield the same pad. One direct way to enforce equality is to merge all valid trajectories to one setup-known ordered or unordered seed pair; the setup then computes the single D exactly. This is the missing source-dependent *common pair merge*, not a property of ordinary hash expansion. Making the merge an ordinary public routine accepting a Boolean success flag does not protect the terminal pair against a fabricated flag. Giving the merge two hidden seeds that appear in serialized public keys also exposes the pair without an original witness. Giving the merge no way to compute the seeds leaves Open incomplete. A public generator operating on the actual certificate and complete state might evade these particular failures, but must implement the merge cryptographically, not assume it.

To see the raw-recovery condition precisely, if an adversary can compute the two actual terminal seeds for ANY path whose pair matches that of an accepting path, it obtains S from D XOR Hout(ctx,s0) XOR Hout(ctx,s1), regardless of the parity on the path or an honest-code R_x test. This uses BOTH key evaluations jointly and requires no guess of an intermediate bit label. Thus late dummy cancellation must hide the common accepting pair (or more generally the common output pad), not merely mask the final acceptance bit. This is a necessary design check for this attempted architecture, not an impossibility for all computational FSS or all hash-only WKEM.

A prefix-specific terminal D(w) calculated at Open could make the outputs agree by definition only if the serialized generator can itself compute S XOR K(w) for all valid w and prevent raw recovery on invalid paths; it is exactly the original missing operation again. A polynomial explicit table of corrections for future witnesses sacrifices every-witness completeness. No fixture expansion or parameter sweep is warranted.

## 4. Simulator and handoff

There is no candidate whose full-public simulator can be constructed here: the point instantiation visibly leaks the target and capability, and the dummy-prefix generalization lacks actual source-conditioned common-pair generation. Single-key simulation cannot be composed by independently replacing the two keys, since their joint correction correlations are precisely what public Open uses. Do not infer QPT security from classical per-key marginal privacy. The static algebra did not construct any original source-specific evaluation, native signature, or false/hard-true reduction; the fresh-expansion diagnostic is not a concrete SHA theorem.

Next genuine direction must change the common-pair merge equation itself or use a different output-carrier architecture. No repeat of explicit bit-edge graphs, one-active-point paired expansion, or final acceptance-bit correction alone. If using paired keys, begin with actual serialized generation of a hidden setup-known terminal value from EVERY authenticated ORIGINAL certificate and a jointly simulated two-key view; do not assume a payload-hiding FSS as an independent primitive. All three OR branches, actual source maturity and typed tag/burn refutation, slot-global versus activation-bound endpoint (R225), one-honest N-of-N erasure/setup completeness, source retention, sibling and selective openings, same-message native forgery and cancellation safety remain unchanged. R316 remains only stale-reference/coverage. No deployment claim. Publication, if verified, preserves this preflight only.
