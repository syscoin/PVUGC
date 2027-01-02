# Native hash-chain completion preflight — 2026-12-04

NONQUALIFYING research selection; not a secure construction, a source-consensus finding, or a claim of a deployed native endpoint.

## Continuity and selected change

PVUGC #1 actually read as open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 798664c10fec466d51f33175460f728c59c5db82. Read recent substantive discussion including R153/R176/R177/R225, and exact head PAIRED_SEED_TREE_RELEASE_PREFLIGHT_20261204_38d597e.md (blob 63ff9097701f854c2f4915002cfec8c34c8fecf4), SOURCE_TRAPDOOR_EQUIVOCATION_PREFLIGHT_20261204_d71307a.md, and FIXED_VIEW_COMPLETION_PREFLIGHT_20261204_0d7c760.md. Rechecked actual head and absence of this new path (404). No source changes, external web, other repositories or new consensus claims.

Missing original operation: a classical-PPT serialized Build(x_W,S) before future evidence exists, and public Open(C,w)=S for EVERY qualifying ORIGINAL w, where S is the exact same safe precommitted native cancellation capability. Need joint full-public FALSE/hard-TRUE security and accepted native forgery reduction. All three independently sufficient original OR grounds, actual relevance and maturity, source authentication, endpoint scope and context remain unchanged.

Try a different direction from paired PRG-state equality, fixed transcript completion, and intermediate garbled-label assembly: target an actual **missing coordinate of the frozen native signature** rather than an independent symmetric pad. Use the irreversible native hash-chain operations themselves as the proposed shared-value convergence mechanism. The intended mathematical change is that the opener follows one entire evidence-derived chain state to a fixed native signature coordinate, not a choice of independently usable labels at each verifier occurrence. There is no hidden function-evaluator oracle, or acceptance bit supplied by the caller. Assess the completion equation before implementing any chain fixture. This is only a model of one hash-based signature chain, not a claim about a concrete SLH implementation.

## Candidate and exact completion equation

Let the relevant native signature coordinate be t at index j of a tweaked hash chain, with public message, key and address context fixed. Write F_i for the native forward operation at index i; T_{a,b}=F_{b-1} composed with ... composed with F_a, for a<=b. For a WOTS-like chain j is bounded by the native chain length. The native signature consists of t plus all other required bytes S_rest. Assume S_rest public for this candidate; if more secret coordinates are needed, that is a different candidate and not addressed by the direct predecessor argument below.

Build creates the honest signature, retains t in the test experiment, and publishes S_rest and a description of a source-to-native-chain routing rule. For the complete ORIGINAL witness w, the proposed Open obtains a starting state r(w,C) at some index a(w,C)<=j, then performs

    t_w = T_{a(w,C),j}(r(w,C)).
    S_w = Insert(S_rest,t_w).

Correctness requires t_w=t for every valid original w, not merely equality of terminal chain endpoints at a later index, and not just success of the external verifier on some alternate signature. The intended opening mechanism uses the actual full witness as the seed to a native chain path. Computing the actual predicate V_x(w) as an ordinary postcheck is not a security mechanism; an implementation has to make r or routing cryptographically depend on valid ORIGINAL evidence.

### First realization: publish native predecessor states and choose index by evidence

If C contains any actual predecessor r_i at an index i<=j, with no further cryptographic restriction, an adversary computes all forward states through j and inserts the result into S_rest. Even if i or j were not separately provided, bounded enumeration of native chain indices and testing the full native signature finds an accepted candidate. For known correct indices this recovers the exact t. The entire native path is polynomial, not a witness search. One accepted public predecessor suffices. Source-dependent selection of indices or ordering of public predecessor states does not repair this. This is a native-capability attack, not a rank/label-splice or a forgery against the native signature scheme in isolation. No new hash assumption is invoked. Reject this realization.

### Second realization: derive the predecessor from the complete original evidence

Remove all public predecessor states. Try to set

    r(w,C) = H_route(ctx, C_public_salt, Encode(w))
    a(w,C) in a bounded set of native chain positions.

Here Encode(w) injectively includes the actual complete original evidence, and H_route is domain-separated from native chain operations. An opener can evaluate all of these operations publicly. Since the predecessor is not directly in C, the previous forward-enumeration attack no longer applies unchanged. The obstacle instead is correctness of convergence to t for different admissible original witnesses.

Analyze a restricted independent-oracle experiment: H_route and each F_i are independent lambda-bit random functions, with all context fixed. Classical Build makes q_B queries, generates t, and publishes salts; the original evidence is selected/generated without depending on hidden native values or seeking a favorable H_route/native-chain coincidence. Consider a qualifying w whose route query is fresh relative to Build. If the witness generator performs native/routing queries, count those in the post-Build budget. For completeness testing retain Build's oracle-query inputs/outputs and t (not available to the real opener). Mark all lambda-bit chain-input/output values seen in Build plus t; at most 2q_B+1 values, for this single fixed chain/context. A fresh route output is uniform conditional on the prior oracle transcript. Every new independent chain query on a state outside the marked set is also uniform conditional on the transcript. If the opening path reaches t, at some first step it must enter the marked set: either the fresh route output is in it, or a later chain response is in it. A repeated chain query cannot be the first entry unless its previously returned value already entered the set. Thus for at most q fresh routing/chain responses after Build (including generation if needed), the probability of first entry is at most

    min(1, q*(2q_B+1)/2^lambda).

This deliberately coarse classical honest-correctness bound is by lazy sampling and a union bound. It includes all permitted indices and any polynomial number of candidate routes in q. It is not a QPT security theorem or a statement about concrete SHA/SLH hash functions. It does not cover a capsule with an actual secret-correlated transform of the route output, a witness that was among Build's programmed/queried route inputs, a relation deliberately designed to force a native oracle hit, or a generator conditioned on such a hit. Actual ORIGINAL source acceptance has not been shown to imply any such native oracle hit. The necessary every-witness correctness cannot be justified from random route seeds and a native hash chain alone. Retaining Build test coins is only for the analysis; it is not an operational setup assumption.

### Repair considered: source-to-native hash alignment without a random start

Instead of a random seed, try extracting a hash-chain predecessor from an actual source-authentication path. This would eliminate the independent random-start premise. The required equation becomes

    T_{a(w),j}(ExtractNativePredecessor(C,w)) = t

for all original grounds and every qualifying witness, with no public predecessor recoverable on arbitrary input. The source computation must supply an actual predecessor in the fixed *native* address/domain/index, not just an equal-looking source hash, and Build must establish the same t before w exists. The same native coordinate cannot be changed by a later source history without changing S. A native signature endpoint cannot be replaced by an arbitrary Bitcoin/Syscoin header or Merkle root without demonstrating compatibility with the exact unchanged native verification algorithm. Different original witnesses need not share any secret value. Even sharing a public source anchor would not provide a hidden predecessor. Mapping a source hash to a native predecessor using an ordinary public XOR correction is not a solution: for each qualifying witness the correction must itself implement the missing secret-dependent normalization, or the corrected predecessor is public.

For a real repair, specify a serialized P with a source-authentication-dependent transform G(P,w) that computes the appropriate native predecessor without exposing it through public path data; prove joint simulation of P and native verification data. No such G was constructed. A source-dependent transform that merely calls a public evaluator on V_x(w)=1 reinstates the bare-bit problem; a private evaluator with retained secret state violates offline release. Do not spend further runs changing chain length, hash placement, or enumerating independent route seeds. The independent-oracle bound is a selection check, not an impossibility proof for a correlated, non-chain hash-only source compiler.

## Handoff and scope

A worthwhile native-specific continuation would need an independently justified way to transport actual source authentication into the native signature's precommitted hash-domain input, without requiring a common future preimage or changing the native verifier. It must work for all three ORIGINAL grounds and all qualifying witnesses, not just one particular fixed-header preimage. Otherwise return to a fundamentally different source compiler, rather than further native-chain fixtures.

No executable checker: both concrete realizations rejected before implementation; derivation static. No agents or external literature. No source verifier or signature implementation tested. No full-public simulator, arbitrary QPT extraction/native forgery theorem, malicious N-of-N setup, useful completeness, DA, endpoint binding or network proof. No claim about concrete SHA security, deployment, or a new light-client defect. No ordinary PR comment; no notification-qualifying advance.
