# Atomic streaming fingerprint and label-translation preflight — 2026-12-07 UTC

NONQUALIFYING. Algebraic construction/repair preflight, not a practical original WKEM or a full-public QPT theorem.

## Provenance and selection

Actual syscoin/PVUGC PR #1 was open, draft, unmerged, with head c66073d236a36cdeba5dbbcff187f1deec9e7cbb on research/pq-wkem-validation-20260918. Read the recent substantive comments through R225 and exact head file JOINT_FSS_ZERO_COVER_PREFLIGHT_20261207_b4a4183.md (blob 7ae306ab4b875389e2a15739320d2ff9f40711b1). Narrow commit searches for Feistel and state translation returned no results; this does not establish novelty. No external browsing, fresh Core claims, source changes, agent invocations, code execution, or tests.

Missing original operation: Build a serialized public release capsule before the future qualifying original BTC/SYS/burn certificate is known, then let every qualifying certificate recover the same frozen native cancellation capability without allowing nonqualifying recovery. Retain the full three-branch OR and all original admission/context bindings, represented below by the deterministic bounded predicate R_x. Do not replace it by a different source relation.

Selection before implementation: R289's independently exposed wire labels let incompatible traces contribute different pieces. Try an atomic label for the entire verifier configuration at each stage, not a collection of independently selectable wire/occurrence labels. To make this potentially compact for a large source verifier, use a streaming polynomial fingerprint of gate-occurrence consistency, then try a hash-tree translation for the full fingerprint state. This is a different representation from the prior low-degree secret-coefficient evaluator (R327) and the joint FSS zero-cover preflight: a single reachable label carries the entire running verifier state, and the proposed compression is of transitions, not of individual source-dependent pads. Check the adaptive full-public game before implementing. Pointwise randomized trace soundness alone is not sufficient.

## 1. Stream an actual complete source-verifier trace

For any fixed public x and polynomial bound on the original padded evidence, compile the full R_x into a Boolean circuit with fan-in at most two. This is a conceptual circuit conversion, not a newly inspected Core circuit. Include canonical encodings and all required source, claim, window, depth and endpoint checks inside R_x. Do not infer source semantics from the algebra below.

Topologically order gates. A tape z supplies the original witness bits, each producer's output bit, and a bit for each consumer input occurrence. Local gate checks compare the supplied gate output to the gate function of its supplied input bits; also check public constants and final accept. Let j=0,...,m-1 enumerate edges (consumer occurrences, including all fan-out copies), u_j the value asserted by the producer, v_j the value asserted by the consumer. For binary bits define

    D_z(X) = sum_j (u_j XOR v_j) X^j over F = GF(2^ell).

A valid trace has D_z=0 as a formal polynomial. Conversely, if the local checks hold and D_z=0 as a formal polynomial, all edge occurrences agree, the witness bits determine the unique consistent gate outputs, and R_x(w)=1. In particular the original evidence is explicitly present in z, not synthesized from an easier relation.

Choose r uniformly in F once in Build. For each producer, when reading its bit u, add u times the sum of r^j over its consumer occurrences; for each consumer input occurrence add v_j r^j. Addition is XOR. The running accumulator a starts at 0 and equals D_z(r) at the end. The coefficients are determined by the public circuit wiring and the hidden r, and could be precomputed in polynomial time. At most a constant number of local gate bits need to persist beyond the accumulator at a stage; stage counters are public, not stored in the secret state. Final acceptance requires the local checks and a=0. For any fixed inconsistent tape z independent of r, Pr_r[D_z(r)=0] <= (m-1)/2^ell (capped at 1). This is a pointwise field root bound, not adaptive cryptographic soundness. A fully consistent qualifying original witness always yields an accepting tape for every r.

## 2. Atomic state capsules, and the adaptive preflight

Here is the candidate serialized hash-only machine for small ell. Let S_i be the configurations at stage i of this deterministic machine after fixing r. The width is O(2^ell) (constant local gate flags). Independently sample a lambda-bit label K_{i,s} for each (i,s). Reject transitions may be omitted. For each allowed input bit b and transition s'=Next_i(s,b) publish a row containing

    I = H("index",context,i,K_{i,s})
    E = K_{i+1,s'} XOR H("edge",context,i,b,K_{i,s}).

The row is indexed by (i,I,b); domain separation and appropriate output length are explicit, and a negligible label/index collision event can be handled by rejection at setup. Publish the initial label, and for each accepted terminal state publish the native-capability ciphertext

    J = H("terminal-index",context,K_{L,s})
    B = Encode(sigma_cancel) XOR XOF("terminal",context,K_{L,s}).

All accepted rows use the exact same precommitted capability and context. Honest Open computes the actual trace from the original w and follows its labels; correctness follows by induction on the stage. There is no separate plaintext raw-recovery routine followed by a trusted if-check. The gate conditions are intended to control the available transitions. This is a concrete serialized *candidate* for the fingerprint machine, not a secure or implemented original-source algorithm.

The closest R289 per-wire splice is absent from this encoding: a reached label denotes one entire machine configuration, and each transition is a single next configuration. Nevertheless arbitrary public inspection has a distinct and fatal search strategy at polynomial width. From the initial label, enumerate reachable labels stage by stage, trying both b values for each label, following published rows and deduplicating labels within a stage. Save one predecessor per reached label. At the terminal stage try the terminal index and recover the capability for any accepting label. If desired verify the result against the actual native checking key/message. This deterministic public attack needs O(L*2^ell) label transitions and storage of that order including predecessors (O(2^ell) live frontier). No adversarial internal state, representation promise, ideal oracle extraction or quantum rewinding is required. It explores the actual serialized rows.

For ell=O(log lambda) and polynomial circuit/tape length this is PPT, just like Build's explicit row enumeration. For any hard-TRUE original x, useful completeness forces some reachable accepting terminal; the search therefore recovers the capability without being supplied original evidence. If its trace happens to give a real qualifying w, the search has itself solved the assumed hard original relation from independently generated public setup. If the trace is inconsistent, merely passing the fingerprint does not give such a certificate. More precisely: on an independently hard source-search distribution with native context/setup generated without a witness, an arbitrary-recovery reduction for this PPT attack would contradict the assumed hard source search unless it invokes an independent hash/native break (none is needed to perform the attack). This is not a claim that every actual source distribution is hard. Nor does it prove that every FALSE instance has an accepting inconsistent trace for every r. It rejects the proposed polynomial-width implementation even if all FALSE instances were rejected. The pointwise root bound cannot imply full-public security of the machine.

A repair using many independent small-field machines with separately encrypted shares of the capability reintroduces the closest split/occurrence-splice premise: an adversary may use different tapes on different machines, and the root bound does not apply to those adaptive tapes as though they were one tape independent of r. Do not implement independent repetition or assume an external transcript digest is binding unless the release logic checks the digest against each actual tape. Checking only a caller-supplied digest permits the caller to reuse that digest while changing its tape. A native digest state carried in the explicit state table has potentially 2^lambda values. A succinct authenticated transition for that state would itself need construction; no general lower bound on all possible verifier implementations is asserted.

## 3. Repair attempt: large-field atomic label translation by hash-tree automorphisms

Keep one accumulator with ell large enough for the pointwise bound (this still does NOT establish adaptive soundness). Instead of enumerating its 2^ell states, exploit the algebraic structure of each streaming update

    a' = a XOR delta_i(b),

where delta_i(b) is the appropriate field contribution encoded as ell bits. For this subproblem even grant the evaluator the deltas, which is only a relaxation for studying translation, not a security assumption for the original release. Hold local gate state fixed, or consider a layer with only an accumulator update. Need a compact public string P_i and atomic tokens T_i(a) such that

    Translate(P_i,T_i(a),b) = T_{i+1}(a XOR delta_i(b))

for all states and permitted bits, with final zero-state token protected from arbitrary public inspection except through globally consistent accepting evidence. Build must serialize P_i without enumerating a. It must also be possible to couple this token translation to the local gate checks and original-source soundness; a token algebra by itself is not a release solution.

Use a GGM-style hash tree of depth ell indexed by the accumulator bit string; T_i(a) is the leaf seed. Translation by a fixed XOR constant delta is a binary-tree automorphism (swap children according to the bits of delta). One branch can therefore be implemented by re-indexing the same tree, with no independent per-wire labels:

    T_{i+1}(a XOR delta) = T_i(a).

But simultaneously imposing this identity for both allowed branches with delta_0 != delta_1 gives

    T_i(a) = T_i(a XOR delta_0 XOR delta_1)

for every a. Thus it fails the intended distinct-state-label invariant. At a stage where the residual accept conditions distinguish these paired states, collapsing them would also collapse their authorization, e.g. a final zero versus nonzero test. This is a failure of the proposed identity-based translation, not a theorem excluding all token schemes.

Attempt branch-specific child trees with independently hashed transitions:

    U_b(a) = H("branch",context,i,b,T_i(a)).

This avoids the direct equality above but must now merge the two incoming paths at each next accumulator state, because the terminal key is indexed by semantic state, not by path. Exact merge requires, writing Delta=delta_0 XOR delta_1,

    U_0(a) XOR C_0(a) = U_1(a XOR Delta) XOR C_1(a XOR Delta)
                      = T_{i+1}(a XOR delta_0).

A literal leaf correction table meets correctness (Build knows all leaves), but has exponential size. For a single global XOR correction per branch and independent fresh RO outputs at distinct branch/token inputs, the pairwise differences on the left are independent uniform lambda-bit strings conditioned on distinct labels. For N distinct tested pairs, after satisfying the first pair, the probability of satisfying all others with the same difference of global corrections is 2^(-lambda*(N-1)). This analysis is of the explicit independent-hash construction in the ideal random-oracle model; it is not a lower bound on arbitrary correlated PRG encodings or concrete SHA.

Try instead correction at common internal tree prefixes: for a prefix p and its translated p XOR delta_prefix, wrap the destination subtree seed under the input subtree seed, so one row can translate an entire suffix subtree. A caller holding just a full leaf token cannot evaluate such a row: it lacks the input prefix seed. Giving it that seed instead authorizes generation of every leaf in the subtree, including other accumulator states not reached by its transcript. That is not the required atomic state token. For a subtree containing zero at the terminal stage this can expose the zero-state key directly. Keeping branch-specific trees forever avoids the merge equation but replaces the semantic-state label by path-specific labels; without another compact join operation, wrapping the same frozen capability for all accepting paths reintroduces the unknown accepting-leaf release problem. This is why the tree automorphism trick does not implement the large-field repair.

A genuinely different next mathematical step would have to supply compact *leaf-to-leaf*, branching and merging public translation with independently protected terminal tokens, without giving a prefix derivation capability or an accessible seed for the whole target tree. Then it would still need adaptive soundness against arbitrary tapes (not the pointwise fingerprint bound), coupling to the full R_x, and a joint simulation in the native/auxiliary/multi-capsule game. Do not treat opaque Translate as an independent assumption or merely increase field size, vary a basis, repeat the small-field machines, or implement more GGM prefix fixtures. This attempt did not construct Translate.

## 4. Handoff

No original Build/Open, QPT simulator, native signature, or malicious setup instantiated. No tests were run: the two concrete serialization/translation proposals were rejected at algebraic preflight rather than spending computation on restricted fixtures. Keep the whole-state-label distinction as a regression against split labels, but do not treat it as a solved release gate. The finite graph search argument is limited to explicit publicly navigable machines of polynomial reachable width; the tree calculations are limited to the specified label operations.

Preserve the original independent BTC greater-work, authenticated finite burn-refutation, and qualified SYS inconsistency/tag-fault grounds, not weaker predicates. Keep R316 coverage-only, genuine source admission and claim relevance, actual LC depth, one-notary/anyone-challenges semantics and no online source issuer. N-of-N one-honest setup, useful completeness before funding, native VK/message correlation, exact signature versus accepted forgery, erasure, and R225 slot-global veto or genuinely activation-bound native message all remain obligations. No on-chain source verifier or deployment claim. No ordinary PR comment or user notification for this nonqualifying iteration.
