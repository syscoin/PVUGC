# Original-source proof-ensemble classifier preflight — 2026-11-29

Nonqualifying static construction/repair iteration. No completed WKEM, new source-consensus claim or deployment claim.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start a2fc330d5c25fb9ce06529f6f4cae337e60cb74b. Read actual metadata, recent substantive comments including R153/R176/R177/R225, exact head SOURCE_SIMULATOR_TAPE_INVERSION_PREFLIGHT_20261129.md (blob 8d57a3015393aa7da17e11db25bd02a8fb781e44) and SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md. Rechecked unchanged head and this new path returned NOT_FOUND/404. No web, external literature, other-repo access, new Core claims, code execution for cryptographic tests or subagents. Static algorithm selection and derivation.

Missing operation remains serialized offline classical-PPT Build(x,sigma_cancel) and public Open(C,w)=sigma_cancel for EVERY qualifying original certificate, plus arbitrary QPT full-public recovery/forgery security. V(x,w) is the complete original three-ground OR predicate, including source admission and relevance, not a simplified proof relation.

Mathematical change: encode the frozen capability in the **choice of distribution of an entire public proof ensemble**, with an original witness as a classifier rather than as a recovered hidden tape, label set or extracted native proof witness. Unlike R327 no private coefficient evaluator is requested; unlike the preceding tape-inversion attempt no common seed, fixed input share, or inversion of a commitment is necessary. This is worth a preflight because the opener could classify a sample without learning any dealer randomness. The key questions are whether Build can sample both distributions without a future original witness and whether the classifier can distinguish them with ANY qualifying original witness. Do not assume a witness-conditioned classifier as a primitive.

## 1. Explicit bit-encoding attempt using a known setup witness

For each capsule context ctx, choose fresh native verification material vk and an actual frozen safe cancellation capability sigma (or use the given precommitted capability). The context includes the exact native verification message and claim/slot binding; this is not a proposal to publish a cancellation witness. The hypothetical bit carrier is a proof relation

    T((x,ctx,vk,u0,u1), (type,z)) =
        (type=source AND V(x,z))
        OR (type=setup0 AND R0(u0,z))
        OR (type=setup1 AND R1(u1,z)).

For a concrete hash-only setup branch take independent uniform lambda-bit r0,r1, u_i=H_commit(ctx,i,r_i), R_i(u_i,z)=[H_commit(ctx,i,z)=u_i], with separate domains. These are diagnostic setup witnesses only, never original evidence and never admitted to native cancellation. Their sole intended purpose is to make both proof samplers executable without an original witness. Grant a public hash-based witness-indistinguishable proof system for this OR relation in the diagnostic model (do not assert a concrete QROM proof compiler exists with these parameters). Statement and proof verification do not depend on the payload bit. Given m=|sigma| polynomial, sample a public proof for each sigma_j using setup witness (setup0,r0) or (setup1,r1), with fresh independent prover randomness per proof. Public capsule contains the common statement, proof system material, ordered proof tuple, ctx and native vk/message. Erase r0,r1 and proof coins.

Intended Open: a deterministic or randomized classifier D(ctx,x,w,pi_j,public data) outputs sigma_j. It must work for any genuine w, not necessarily one known by the builder. No claim is made that D can be implemented merely by calling Verify; both kinds of proof verify. A final native check does not gate the raw recovered bits.

This Build is executable conditional on the proof system, but the intended classifier cannot be obtained from ordinary witness-indistinguishability. In the standard auxiliary-input WI experiment the distinguisher can already know both setup witnesses, the source witness w, and the common statement. Even a single-bit classifier having correctness 1-epsilon on each bit class yields

    Pr[D(pi_1,w)=1] - Pr[D(pi_0,w)=1] >= 1-2epsilon.

Here pi_i is the proof distribution using setup branch i. For every fixed true instance and qualifying w, auxiliary data can include w. A classical PPT D is also a QPT distinguisher. This is a direct contradiction to QPT WI with such auxiliary input, if epsilon is negligible. There is no need to recover proof randomness, a private tape, or the native witness. In this diagnostic experiment the setup secrets can even be supplied to the WI adversary, but they are not supplied to the actual opener. This shows why invoking WI as the security justification for this exact carrier is incompatible with its requested completeness, not that WE contradicts WI in general.

Fresh independent proof repetitions do not resolve the incompatibility: a hybrid replaces each proof distribution in the polynomial tuple with the other, holding all public context and all other independently generated proofs fixed. A distinguisher of two tuples using w reduces to a single-proof WI distinguisher with known witnesses, by generating the other proofs locally and choosing the hybrid position. For a native signature encoded as a whole, the native vk/message may correlate with sigma; the WI diagnostic holds when both are fixed and the two hypothetical bit encodings are compared with that exact public context, not by comparing native signatures drawn from different keys. No full-public security reduction for native signature recovery is claimed.

## 2. Attempted repair: correlated proof ensembles rather than independent WI samples

Individual WI is only a marginal property. Replace independent proofs by two correlated proofs under the same statement, derived using a common first-message random tape, so that their joint correlation could encode the bit even when each marginal hides its branch. This is a genuine change to the proposed distributions and removes the independent-proof hybrid premise.

For a standard public-coin special-sound three-message protocol, try publishing the pair (a,e0,z0),(a,e1,z1) with e0 != e1 for the bit-one class and independent first messages for bit-zero. In the literal construction equality of a is publicly visible, giving immediate classification without any original evidence. If one instead always shares a, while attempting to encode the bit in response-branch selection or challenge split, the ordinary two-transcript OR extractor is publicly executable. Because the actual sampler knows a setup-branch witness, the extracted witness can be that setup witness, not an original source certificate. This is exactly the prior OR-extraction branch-selection defect; no larger fixture or modified transcript encoding was run. If the native secret is put into the setup-branch extracted witness, raw extraction exposes it without source evidence. If the setup branch is unrelated to the native secret, extraction does not implement the required classifier.

A different correlated sampler is not ruled out by either argument. It would need explicit public sample bytes and a witness-assisted classifier whose input is the ENTIRE original evidence, with no publicly observable branch-selection marker and no setup-only extractor path. Hiding a shared first message with a hash commitment would require an executable way for every qualifying source witness to compare the hidden first messages without a setup witness; public commitment equality or disclosed openings do not achieve that, and a private comparison service changes the model.

## 3. Handoff: the exact distribution-sampling target

For a useful alternative to the prior common-key normalization approach, construct two classical samplers S_0(x,ctx), S_1(x,ctx) that need neither a future original witness nor an online authority, and a single public classical classifier D(x,ctx,w,y) such that

    Pr_{y <- S_b(x,ctx)}[D(x,ctx,w,y)=b] >= 1-negl(lambda)

for each b and every qualifying original w, with full context fixed. For arbitrary QPT classification without an original witness, need a justified reduction from nonnegligible advantage in the actual full-public experiment to qualifying ORIGINAL evidence or an independent hash/native break. For full native recovery, further require a joint sampler and reduction handling all m bits, native VK/message correlation, repeated/sibling capsules, retained source coins, adaptive auxiliary input and setup correctness before funding. A bit-indistinguishability game with unrelated native VK is insufficient; a classifier on ideal hidden samples is not serialized Build/Open. This formulation is an attempted algorithm design direction, not an independently justified assumption or solution. Ordinary WI does not give the desired classifier; weakening WI to exclude every qualifying witness just states the missing property. No implementation of a new correlated sampler/classifier has been found here.

Do not continue with independent WI repetitions, larger transcript counts, alternate commitment hash placement, or ordinary OR special-soundness extraction. A next candidate must specify a genuinely different executable joint correlation and its simulator before implementation. No generic impossibility claim. No standalone proof or test claimed as a missing-advance result. Original source admission and three independently sufficient OR grounds, R316 coverage-only correction, R225 endpoint scope, malicious setup/erasure, deadline and network obligations unchanged. No ordinary PR comment.
