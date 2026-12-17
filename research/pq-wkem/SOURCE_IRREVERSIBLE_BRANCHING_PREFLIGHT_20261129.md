# Irreversible affine branching-state release preflight — 2026-11-29 UTC

Nonqualifying construction/repair iteration; no ORIGINAL-source WKEM.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start SHA 4df2c153676d67e6a5420b786f885a01e666557f. Read PR metadata, recent substantive comments through R225, exact head commit metadata and SOURCE_OFFLINE_MPC_RESPONSE_PREFLIGHT_20261129.md (blob 3d57c6e6a670f564b9f056147599a881fc14d032), SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md, and SOURCE_MERKLE_VISITED_SET_PREFLIGHT_20261129.md at that head. Rechecked unchanged head and this new path absent (404). No web/literature, other repository access, new Core claims, agents, native signature generation or executed cryptographic tests. Static construction preflight only.

Missing operation: serialize public classical-PPT source-dependent evaluation for the unchanged full V(x,w), with one frozen cancellation capability for every qualifying original witness. Preserve all three OR grounds, claim and source authenticity, relevant ancestry/work/burn typing, maturity, window/deadline, replay/reset, native context and setup boundaries.

Mathematical change: use *irreversible*, possibly singular affine state transitions along a complete witness transcript, rather than reversible frame cancellation or separate wire/vertex credentials. A final state is a pair of independently sampled encodings U_0,U_1 of the reject/accept bit, not the affine-related openings e_0,e_1 in the preceding offline MPC note. No inverse transition or exposed translation between these two labels is provided. The entire consistency state must advance with the transcript, not just one local gate label. This specifically attempts to avoid the reversible-frame and accepting-row translation attacks; it is not a higher-degree hidden coefficient evaluator. The question is whether the proposed public irreversible transition representation can support both compactness and hard source qualification. A second variant changes the reject output from a fixed label to a witness-dependent state.

## 1. Proposed serialization

Fix a finite field F (GF(2) suffices), width D and L input steps, each with a polynomial-sized choice alphabet A_i. A choice sequence describes original witness bytes or an expanded trace with a polynomial decoder. If auxiliary choices encode a trace, acceptance must ensure consistency with one actual qualifying original certificate. Build samples unrelated terminal states U_0,U_1, and proposes to serialize:

    C = (ctx, s_initial, {M_(i,a), b_(i,a)}_(i,a), W)
    s_i = M_(i,a_i) s_(i-1) + b_(i,a_i)
    W = sigma_cancel XOR Expand(H("finish",ctx,U_1)).

All matrices and affine offsets are public. Individual matrices may be singular; no group-action or discrete-log assumption. Correctness target is that every sequence decoding to a qualifying original certificate reaches U_1 and every other sequence reaches U_0 (or a rejecting dead state). A public hash confirmation for U_1 is optional; native verification of the exact unwrapped message suffices to recognize a usable cancellation capability. If a rejecting state itself gives an accepted native cancellation, the proposed interface has already failed.

The intended hidden construction would use singular transitions to discard invalid paths and carry full verifier consistency. This is a serialization candidate, not a claim that an efficient compiler for the original V is available. In particular, no assumption that the original verifier has a polynomial-width branching program is warranted. Test the stronger premise that such a compiler exists before attempting one. State size, number of layers, field representation and alphabet size must all be polynomial in security parameter and bounded source input size. Public decoding of the actual witness from a successful choice sequence is mandatory. A different valid choice sequence may describe a different witness.

## 2. Forward path search without inverses, exposed labels or hidden coefficients

Homogenize state as z=(s,1) and lift each affine transition to the linear map

    A_(i,a) = [ M_(i,a)  b_(i,a) ]
              [    0         1   ].

Let S_i be the set of lifted states actually reachable by all length-i choice sequences, and B_i a basis chosen FROM S_i, carrying one real prefix for each basis vector. Initially B_0={z_initial}. For each layer, calculate the vectors A_(i,a) v for every a in A_i and v in B_(i-1); choose a linearly independent subset of these actual vectors by ordinary elimination, retaining their extended prefixes. Then

    span(S_i) = span({A_(i,a) v : a in A_i, v in B_(i-1)}).

Proof by induction: each candidate is actually reachable using the retained prefix. Conversely, for each reachable preceding state z, write it as a linear combination of B_(i-1). Applying any fixed next linear map gives the same linear combination of that map's images of the basis. The equality holds for arbitrary singular matrices and affine offsets. No inverse transitions, reversible frames, individual probe-bias estimates, or adversarial representation assumption are involved. The algorithm constructs the basis and its path witnesses itself from the exact public capsule. It uses at most D+1 retained prefixes per layer, O(L max_i|A_i| (D+1)^3) elementary field operations with straightforward incremental elimination, and polynomial storage. The same argument applies to a layered public DAG by keeping a separate basis at each explicit vertex and merging incoming candidates.

If U_0 and U_1 are distinct, their lifted vectors (U_0,1) and (U_1,1) are linearly independent over ANY field: a proportionality constant must equal one by the last coordinate. Therefore if both outcomes are reachable and the terminal range is exactly these two labels, B_L must contain an actual prefix for each terminal label. If only one outcome occurs, its lifted vector is itself retained. The evaluator tries the terminal basis vectors in the published hash wrap and validates against the public native message/VK; at least one genuine accepting path is found whenever one exists. If the native signature check happens to accept an unauthorized unwrapping, that is already an accepted-native-forgery case to address, not a reason to trust the first successful output blindly.

An absorbing zero reject state works the same way (either use the unlifted nonzero-span test for strictly linear transitions or homogenize). Multiple publicly specified dead states can instead be tested with a public linear terminal readout if one exists; the general arbitrary nonlinear reject predicate is NOT covered by this argument.

Important distinction: if the compiler really enforces whole-source consistency, this is an efficient algorithm for obtaining an actual ORIGINAL witness, not an unauthorized recovery lacking one. It does not contradict a recovery-to-witness implication. Rather, it rules out using the proposed compact two-output public affine representation on a hard-TRUE original-source distribution where the legal builder can independently produce the capsule without the witness and no PPT finder can obtain such a witness given the full public context. Composing that builder with this search would be a PPT witness finder. If the compiler instead admits inconsistent local choice sequences to U_1, those sequences are directly unauthorized recovery cases, not a legitimate weakening of source qualification. No claim is made that every real bridge statement is hard-TRUE, nor an unconditional lower bound for all source-specific encodings.

The nearest reversible-frame attack is not needed here; irreversibility and independently sampled terminal labels are both granted. The issue is public forward closure with a TWO-POINT terminal range. This is a preflight of that exact proposed Build/Open interface, not a result about all private linear maps or general nonlinear public algorithms.

## 3. Stronger repair: diffuse rejecting outputs instead of a common U_0

Try to retain common U_1 for every qualifying original witness while allowing each invalid path to terminate in a different pseudorandom rejecting state. In that case basis search need NOT retain any accepting path even if U_1 is reachable: U_1 may be in the span of many rejecting states, and hashing basis vectors does not recover a hidden vector in their span. Do not claim the preceding attack extends to this interface.

A first explicit compiler attempt uses public affine state for a Boolean verdict v, a witness-specific randomizing state r, and a terminal selection

    u(w) = v U_1 + (1-v) r(w).

One can compute products of independently updated affine state components using a tensor-product lift: if p'=A p, q'=B q then (p' tensor q')=(A tensor B)(p tensor q). This can implement the displayed terminal multiplication if the needed state dimensions and publicly supplied matrices remain polynomial and the secret coefficient is actually available. But if the capsule also exposes a linear verdict readout l(z)=v before or during that lift, the original path search applies to the joint reachable span. Whenever an accepting state exists, some actual retained vector has l(z) nonzero, since otherwise the entire span has zero readout. That vector has v=1 by the Boolean range and its recorded path is an original witness under the stipulated compiler. Hiding the verdict with an independent pair of terminal encodings again yields the two-point argument when a public affine projection to those encodings exists. Publicly hashing the verdict before using it in the output does not undo the public readout.

The stronger target, not constructed here, is a transition representation with NO exposed linear projection that distinguishes accept from reject, whose terminal state equals one secret U_1 on ALL qualifying original witnesses and a sufficiently diffuse collection of states on invalid witnesses. It must implement the original-source computation and this correlation jointly. A separate public verifier can of course compute v on w, but using it only to select or unmask a secret-dependent terminal update is the missing cryptographic operation. Public r(w) alone cannot make such an update source-selective. Enumerating complete source states is not polynomial Build. Publishing an opaque secret-dependent nonlinear transition is not an implementation. No theorem excludes the diffuse-output variant in general; no explicit compiler or simulator was obtained.

## 4. Disposition and exact handoff

Reject the compact public affine irreversible two-terminal-state candidate, and the diffuse-reject repair with exposed affine verdict readout, before implementation. No new matrix dimension sweep, coefficient basis, rank certificate, toy source verifier or test count. Do not revisit this candidate merely by making transitions singular or using unrelated labels; the forward search already allows both. A genuinely different candidate would have to realize the common hidden accepting state without a public two-point affine projection, with the public serialization and simulator specified together. In particular the diffuse-output case cannot be rejected solely by the span argument: it needs a real source-selective hidden correlation or an independently justified attack on a concrete proposed representation.

Full-public QPT secrecy, hard-TRUE arbitrary recovery/accepted native forgery, auxiliary and sibling capsule correlations, malicious setup and independent native endpoint obligations remain unproved. This analysis uses deterministic classical algorithms, no QROM programming or extraction from quantum state; it does not justify any concrete SHA security inference. No change to R316 coverage-only status or R225 native activation/slot scope. No qualifying missing advance or ordinary PR comment.
