# Public paired-seed trie for source-conditioned release — 2026-11-29 UTC

Nonqualifying static construction/repair iteration; no practical original WKEM.

## Selection and provenance

Read actual syscoin/PVUGC PR #1: open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start SHA 5cc442cb764e54a4e1ad9f41b0e5d03c140ae493. Read recent substantive PR comments through R225, head commit metadata and exact-version SOURCE_ONE_WAY_KEY_SWITCH_PREFLIGHT_20261129.md (blob 1a6d77e353f518a6f0c5fc89509f35f471e77172), SOURCE_AUTHENTICATED_MPC_PREPROCESSING_PREFLIGHT_20261129.md and SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md. Rechecked unchanged head and new path absent (404). No external web or literature, other repository, new Core conclusions, agents, native signatures or executed crypto tests. This is a static derivation.

Missing operation: a compact public capsule generated without future source evidence that evaluates to one hidden fixed cancellation capability on every full qualifying ORIGINAL trace. Investigate a hash-PRG paired-seed trie (the point-function-sharing mechanism) rather than a private-coefficient response or separately selectable local gate labels. The intended change is synchronized evaluation on a single prefix: two seed states are either identical (their contributions cancel on the entire subtree) or have distinct control bits. Both seeds are public for offline evaluation; no inaccessible party runs an ideal evaluator. Evaluate whether the compact correction-word mechanism can be adapted from a known point to the full source predicate without leaking the target or needing a future witness. This is not ordinary privacy of one function-share key.

Let V(x,w) be the unchanged full original verifier, with all three independently sufficient OR branches, exact authentication, relevance, context, maturity, ancestry, deadline/reset and claim binding. Assume a bounded padded canonical bit encoding of a witness, of length N, for this diagnostic. Its accepting language is L_x. No weaker threshold or invented source labels are substituted. A prefix is live if some suffix extends it to an element of L_x. Build knows x and the fixed sigma_cancel, not future w.

## 1. Exact known-point public algorithm

Use a domain-separated hash expansion G_i(s) giving pairs (s_j,u_j) of a lambda-bit seed and a bit for j=0,1. Two initial states (s^0,t^0),(s^1,t^1) have random independent seeds and control bits 0,1. At depth i use the shared correction word (D_i,d_i0,d_i1). State update for party b and chosen input bit j:

    s'^b = G_i(s^b).s_j XOR (t^b * D_i)
    t'^b = G_i(s^b).u_j XOR (t^b * d_ij).

Products by bits denote selection of a bitstring or zero. If the two states are identical then all descendants are identical, for any correction words shared by both evaluations at each prefix. This exact invariant requires neither randomness nor an attacker's internal representation.

For a known target point a in {0,1}^N, generate the depth-i correction word at its prefix. Since the two current control bits differ, choose

    D_i = G_i(s^0).s_(1-a_i) XOR G_i(s^1).s_(1-a_i)
    d_ij = G_i(s^0).u_j XOR G_i(s^1).u_j XOR [j=a_i].

The losing child has equal seeds and equal controls; the target child has different controls. The next depth can be generated on the target child; the other subtrees stay equal by induction. For any fixed key K, define terminal correction

    D_* = K XOR H("leaf",ctx,s^0_a) XOR H("leaf",ctx,s^1_a).

The public combined evaluation is

    F(w) = H("leaf",ctx,s^0_w) XOR H("leaf",ctx,s^1_w)
           XOR ((t^0_w XOR t^1_w)*D_*).

This equals K at a, and zero elsewhere. Build could additionally wrap sigma_cancel under K. Thus this particular point function has an actual serialized classical evaluation; it does not require R327-style private coefficients or R289-style independently selected gate labels. But its Build needs a, and joint public evaluation exposes the target directly: expand both children at each prefix and follow the unique one with unequal control bits. This yields a in N steps, then K. Ordinary individual-key privacy of a point-function share has no relevance once both shares are public. If a were a complete original witness, recovery of it is not an unauthorized-without-witness attack; it demonstrates that this key format does not hide the future witness from the public and that an efficient Build would be a witness finder. If a is only an accepting label or an artificial point known at Build, it is not an original certificate. Reject those substitutions.

## 2. Attempt to extend the synchronization invariant to the entire original language

The strongest direct extension would assign each prefix the same paired-state transition but enforce:

    dead prefix -> equal paired states
    live prefix -> distinct controls.

Then any accepting leaf reaches the common payload correction, while every rejecting leaf cancels. Even allowing correction words to depend on the prefix through a compact public evaluation, the two-child inspection now finds an actual witness whenever the root is live: choose any child with differing controls, until depth N. A live prefix has a live child by definition. If a root is dead, its state equality also makes the emptiness detectable immediately. If the two roots are always initially different, the dead-root part of the invariant is already impossible on false statements; making the root conditional on liveness requires deciding whether L_x is empty.

Consequently the exact live/dead invariant plus efficient public Build/Open would give efficient search on hard-TRUE instances without waiting for qualifying source evidence. This is a structural feasibility problem for this trie format, not a generic hash-only impossibility theorem or a new claim about the hardness of every actual bridge instance. There is also no need to assume QPT extraction: the inspection is a direct classical algorithm on public strings. It does not break security when its output really is an original certificate, but in a setting with hard-TRUE witnesses it contradicts the requirement of efficient witness-free setup. In particular it cannot be imported from the known-point algorithm by calling the verifier on a prefix: deciding if a prefix has any accepting completion is not running V on a complete witness.

## 3. Decoy branches as a genuine repair attempt

Instead of certifying live/dead prefixes, allow differing controls in dead subtrees and let the public verifier kill them only at depth N. This removes the greedy-prefix inference, and does not require solving the prefix extension problem at Build. We need a real terminal correction that preserves global witness consistency and releases K on all accepting leaves, not a software conditional applied to K already accessible from public state.

Consider a single correction D_* and a public prefix-dependent trie evaluator. Set the control difference at terminal depth to 1 for all candidate leaves that reached a nontrivial pair; it may be 0 on other leaves. For a complete rejecting decoy with control difference 1 and F(w)=0, the required identity is

    D_* = H("leaf",ctx,s^0_w) XOR H("leaf",ctx,s^1_w).

For an accepting leaf w', the required identity is instead

    K XOR D_* = H("leaf",ctx,s^0_w') XOR H("leaf",ctx,s^1_w').

If all rejecting decoys instead have equal paired states or control difference zero and identical leaf hashes, the first identity need not hold; the second still must hold for EVERY accepting leaf. Thus adding decoy branches repairs the search invariant but does not instantiate multi-witness terminal normalization.

One might try merging all accepting paths into a fixed terminal seed pair. This avoids the independent-pad mismatch in principle: the two seed hashes would really be equal across accepting paths. Investigate whether the standard shared-correction update can produce such a merge. At a divergent parent with controls 0,1 (renumber parties locally), let the raw expanded child seeds be a_0,a_1 and let the desired target pair be q_0,q_1. The shared correction only acts on the party with control 1:

    a_0 = q_0,
    D = a_1 XOR q_1.

It cannot freely map both arbitrary incoming seeds to the same fixed pair. If the fixed pair may depend on which party has control 0, the uncorrected-seed constraint remains. In particular changing only the terminal shared word does not merge independently varying uncorrected seed states. A new both-party transformation could force equality to fixed target seeds, but if it publishes both targets (or public formulas for their hashes without needing a genuine witness), it exposes K through the public terminal correction directly. If instead it keeps them hidden, the missing operation is their joint delivery along any accepting full path. A public conditional that checks V before reading a published target pair does not accomplish this.

For arbitrary public prefix-dependent leaf corrections, the necessary equation is

    D_*(w) = K XOR H("leaf",ctx,s^0_w) XOR H("leaf",ctx,s^1_w)

on accepting paths. The two leaf hashes are computable by the public evaluator. Supplying this function as an unexplained private-key evaluator again leaves the exact release function unconstructed. Calibrating a common correction to independent terminal pairs is the already-known independent-pad mismatch: reject without a larger fixture or a new random-hash bound. Enumerating all future accepting paths and corrections is not a classical-PPT Build with unknown witnesses. Setting all paths to a known common terminal pair makes the two leaf hash values public regardless of validity and hence cannot gate recovery.

This leaves open genuinely correlated seed transitions that achieve a hidden common accepting terminal pair without exact live-prefix indicators and without requiring Build to know a witness; no such serialized transition is obtained here. This is a narrower conclusion than ruling out arbitrary function-sharing or branching-program encodings.

## 4. Simulation and exact handoff

The relevant simulator must generate BOTH keys, all correction words, the native verification context, sibling capsules and auxiliary information. Simulating each key separately is not joint simulation: equality of paired states and the control difference are publicly checkable correlations. The exact live-prefix version provides a public witness finder, whereas a decoy simulation that independently resamples leaf seed pairs does not preserve the terminal common-value equations. The standard known-point simulator or pseudorandomness of G cannot be cited for this distinct interface. No assumption on concrete SHA is promoted to a programmed-QROM theorem.

A future paired-seed route needs a compact Build for the full original predicate, with decoys preventing prefix extension inference and an actual hidden common terminal-pair normalization that retains full public simulation. Do not spend more runs on exact live-prefix tries, a known artificial target, standard single-key DPF privacy, public accepting terminal seeds, independent terminal corrections or an unimplemented normalization oracle. No FALSE/hard-TRUE QPT reduction, native forgery proof, malicious setup/DA, source certification or endpoint change is supplied. R225 slot-global versus native activation binding remains separate; R316 remains coverage-only. No qualifying advance or ordinary PR comment.
