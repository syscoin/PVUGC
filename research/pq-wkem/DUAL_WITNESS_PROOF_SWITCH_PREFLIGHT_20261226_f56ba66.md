# Dual-witness proof switching: preflight (nonqualifying)

## Selection and provenance

2026-12-26 UTC. Read actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start f56ba668a32183744a39772c2b8993334291449c. Read substantive discussion tail R153/R176/R177/R225, R327 blob ab7602bfc54403bf68294034557206f62d69a5dc, and exact-head SIMULATED_TRANSCRIPT_RESPONSE_RELEASE_PREFLIGHT_20261226_a544501.md (blob 4edbcf71c6a96fd34eca7bccfde637de9af225e6). No new claims about Core, no external research, source fixtures, native signature execution or agents. This is a bounded analytical construction preflight, not a cryptographic implementation. Re-read head and checked this new path absent (NOT_FOUND/404).

Missing operation: a public capsule that uses an arbitrary original authenticated challenge to recover one fixed native cancellation capability. Candidate change: instead of fixing a first proof message or transporting local labels, try generating a complete proof using the native capability as an alternative witness, then transporting to the other proof branch using original evidence. The intended benefit is global proof-relation consistency with no dependence on a particular future certificate, and no low-degree arithmetic or shared intermediate-label interface. The previous fixed-first-message special-soundness attack does not directly apply: this candidate uses independently generated complete proof objects and does not demand colliding first messages. Check whether the desired transport is compatible with the independent proof-security property before implementing.

## 1. Candidate serialization and required public operation

Let x be the fully framed original withdrawal statement and R(x,w) its complete three-ground verifier. Let (vk,m) be the target native checking key and fixed safe cancellation message, with fresh signing capability not yet disclosed. Define y=(x,vk,m,ctx) where ctx includes claim, protocol, source and capsule bindings. The proposed OR proof relation is

    T(y,(b,t)) = [(b=0 AND VerifyNative(vk,m,t)=1)
                  OR (b=1 AND R(x,t)=1)].

Build has sigma, the chosen native signature, but no original witness. Sample any public proof parameters pp independently of sigma. Sample pi <- Prove(pp,y,(0,sigma);r). Publish C=(pp,y,pi). If desired include jointly generated auxiliary proof material A in pi, provided the whole object obeys the claimed witness indistinguishability property. The proposal is to implement

    Open(C,w) = Transport(pp,y,pi,w) = sigma

for every qualifying original w. No fixed first message, no proof forgery, no independent source puzzle, and no software-only accept check are intended. Transport must operate directly on a full public proof object generated using the other witness. A normal OR proof verifier only confirms T; it does not perform Transport.

## 2. Joint-distribution preflight: ordinary witness indistinguishability is the wrong property

Consider an ensemble of true original statements with efficient generation of admissible w independently of a freshly generated target native signing key. The context may include the fresh public key and message, but generation of w and the full public proof parameters must not require a native signature under that key. It is enough to consider such an ensemble for this compatibility test; the real source relation has not been implemented here. The intended protocol cannot rely on the qualifying certificate already containing a native cancellation signature. Fix any allowed auxiliary input z generated independently of the secret target signature given public key/context and original witness. Define two experiments with the SAME pp,y,w,z:

    Real:     pi0 <- Prove(pp,y,(0,sigma)); C0=(pp,y,pi0).
    Switched: pi1 <- Prove(pp,y,(1,w));     C1=(pp,y,pi1).

Use the following QPT distinguishing test (even a classical test if Transport is classical):

    t <- Transport(Cb,w)
    return VerifyNative(vk,m,t).

No attempt to recover the native witness used to form pi is needed for the test, and no secret state, rewind, proof transcript collision or volunteered representation is involved. Native signature recovery is stronger than this acceptance predicate. By every-witness completeness, the test accepts in Real with probability at least 1-epsilon. In Switched, a reduction given the native verification key and no signatures can generate y,w,pp,z and pi1 and run the test, returning its output t on message m. Consequently Switched acceptance is at most the native unforgeability advantage in the zero-signing-query experiment for that ensemble. This does not invoke strong unforgeability: the reduction never received a signature on m (or on any other message). It is not a proof of native UF in the real bridge with arbitrary signing-key reuse; the fresh-key ensemble isolates the incompatibility.

Thus auxiliary-input QPT WI for the *whole* proof object, where the test may know the original witness, would require

    1 - epsilon - Adv_nativeUF <= Adv_WI.

The usual WI experiment can choose both witnesses and give the distinguisher auxiliary knowledge of w; the test does not even need sigma. Setup that depends on sigma, or extra non-WI secret-dependent capsule material, falls outside the claimed hybrid. A proof system with a trapdoor that simulates pi1 but requires sigma or a signing oracle to do so also falls outside the above generation premise. The result therefore rejects only the use of an ordinary jointly WI proof as the complete release carrier, not witness encryption in general or a proof that the original relation is impossible.

This preflight applies even if the Transport output only needs to be some accepted native signature rather than the exact frozen signature. Giving up exact recovery in favor of native acceptance does not fix this incompatibility. For exact recovery the completeness claim would remain stronger still.

## 3. Repair direction considered: asymmetric proof distributions

Change the premise instead of varying the OR-proof challenge or commitment. Require public proof distributions to be computationally indistinguishable from a source-branch distribution only to observers lacking an admissible original witness. For a holder of any original witness, the distributions must be distinguishable in the very strong form of native-capability transport. Standard witness hiding (not extracting a proof witness from a transcript) is insufficient: it does not specify how the holder computes Transport. Ordinary WI is too strong for the entire object by section 2.

One possible explicit serialization would add public auxiliary data A_sigma computed by Build alongside an ordinary WI proof pi0. If the distribution of (pi0,A_sigma) is jointly simulatable by a PPT source-branch generator knowing only y,w, then the identical acceptance test above still produces a fresh native forgery. Individual simulators for pi0 and A_sigma do not justify this joint replacement. Therefore a repair must deliberately retain a non-simulatable correlation in the joint object even to the holder of w, and implement its use without exposing it to an arbitrary raw caller. A public branch-dependent pad H(pi0) fails immediately because pi0 is public. A source-derived pad H(w) would need Build to correlate A_sigma with every possible original w without knowing w, which is the missing release operation and not a proposed implementation. Reject these variants at preflight; no fixtures, parameter sweeps or proof backend implementation.

The specific next construction target in this direction is a proof-branch transducer with a witness-independent classical-PPT generator of asymmetric correlated auxiliary bytes and an explicit source-witness-dependent public decoding algorithm. An assumed transducer that already returns the native capability is not an independent primitive. A successful proof must be about the full correlated object including native public key/message, source commitments, malicious source coins, sibling capsules and selective openings, with FALSE security and arbitrary hard-TRUE recovery/native forgery reduction, not merely proof soundness or zero knowledge. No QROM programming claim or concrete hash-security theorem is made here.

## 4. Handoff and scope

No actual serialized Transport, full-public simulator, or original Build/Open was obtained. Do not implement ordinary WI OR proofs solely to scale the above incompatible interface; do not infer an impossibility for source-specific hash-only release. A genuinely different repair needs a mechanism for the asymmetric correlation in section 3 rather than replacing proof-system details or reintroducing fixed first messages. Preserve all three independent original grounds, source relevance and actual LC depth, strict source/claim binding (R316 is coverage only), no greater Syscoin work on inconsistency, one honest N-of-N setup distinct from challenge authority, R225 slot-global versus activation-specific native message decision, malicious capsule correctness and DA before funding, and timely enforceable inclusion. No production, source, deployment or automation change. No qualifying advance and no ordinary PR comment.
