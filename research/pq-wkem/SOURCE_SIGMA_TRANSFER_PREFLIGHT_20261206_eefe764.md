# Source/native transcript challenge-transfer preflight — 2026-12-06

NONQUALIFYING static construction/repair attempt. No complete Build/Open or full-public security theorem.

## Continuity and candidate selection

Actual PVUGC PR #1 open/draft/unmerged; same head repository, branch research/pq-wkem-validation-20260918, start eefe76476371949b0005da0c37b998dc2b1eb41a. Read exact prior note SOURCE_NATIVE_FORWARD_PREFLIGHT_20261206_50699ab.md, blob ac9231c3e097f16550b82be3012bfa272192016f; recent substantive comments R225, R177, R176, R153. Scoped commit searches sigma, special soundness, Fiat-Shamir, OR proof returned no hits (not evidence of novelty). No entire PR diff, external literature, web search or new Core claim. Rechecked PR head and new path absent (404).

Missing operation: witness-free serialized PPT Build_inc(x,S), public Open_inc(C,w)=S for every ORIGINAL qualifying witness, with full-public FALSE and arbitrary hard-TRUE recovery/accepted native forgery security. S is the precommitted safe native cancellation capability. R_x(w) denotes the complete original three-way relation. Let y bind S and the native message/VK; a proof-of-possession relation T_y(s) may additionally bind H(S) to distinguish exact recovery from alternative native signatures.

Selection before implementation: instead of independently garbled occurrence labels (R289/R303) or the immediately prior native forward-chain predecessor alignment, try transferring a source proof challenge into a native proof challenge and deriving the same frozen S by public straight-line special-soundness extraction from two transcripts. This would use one globally authenticated source proof rather than affine sums of source bits or independent occurrence labels. A successful construction must create a native second accepting transcript from every original w, not merely certify that w is valid. Use only hash-commitment-based public-coin protocols as candidate building blocks; no group/lattice fallback. The following symbolic preflight rejects this route before any implementation or synthetic fixtures.

## 1. Two-transcript interface

Write a public-coin proof transcript as (a,e,z) and its predicate as P_R(x,a,e,z). Special soundness is an algorithm Ext_R(x,a,e0,z0,e1,z1) yielding an R-witness from two accepting responses under different challenges to the SAME first message a. For the diagnostic assume ordinary two-special soundness with straight-line public extractor (some hash-only protocols need more transcripts; that only adds obligations here). This assumption concerns given transcripts, not QPT rewinding/extraction of an arbitrary adversary.

Build knows S; can publish a native-proof first message b and one honest native response v0 to challenge f0. It must not publish a second accepted response v1 under f1 != f0, since the public Ext_T then extracts the native witness independently of source evidence. If T is designed to extract exact S, publishing two is immediate key recovery; if T accepts any safe native signature, publishing two may instead release a different accepted capability. To use extraction for release, require actual public G(C,w)=(f1,v1) with f1 != f0 and P_T(y,b,f1,v1)=1. Build publishes b before future source witnesses exist. G must be a source-controlled transcript transfer, not a private evaluator or an optional honest-code test. Exact S requires an appropriate binding predicate and extractor; native proof-of-possession is not itself native authorization.

## 2. OR challenge transfer: the missing response is on the wrong side

Try standard challenge-splitting composition over an additive finite challenge group Q (XOR is the binary special case). Build simulates a source transcript (a,e0,z0) for the known statement x and supplies a genuine native transcript (b,f0,v0), publishing outer challenge E0=e0+f0. A verifier checks the two local predicates and the sum.

Give the candidate its strongest helpful assumption, stronger than ordinary sigma simulation: every actual source witness w can publicly produce another accepting response z1 to ANY challenge e1 at the exact simulated first message a. This assumption is not implemented and is not implied by zero knowledge.

Case A: keep E0 fixed. Setting e1 != e0 forces f1=E0-e1 != f0. The published v0 is a response for f0; no OR-proof operation supplies v1 for f1. Indeed this is exactly G. If P_T(y,b,f1,v0)=1 too, the two accepted native transcripts already exist in public: f1 can be tested without original w (or with a public challenge chosen from the same range), and Ext_T releases the capability. Merely using the source response as a random pad for v0 is not a valid native proof response equation.

Case B: keep the native transcript unchanged, allow E1=e1+f0 to vary. The new transcript is a valid OR transcript, but the native challenge has not changed. Ext_R can extract an R-witness from (a,e0,z0),(a,e1,z1). It cannot use these as two T-transcripts; extraction of the OR relation is satisfied by the original source witness. This yields no S.

For Fiat-Shamir E=H(ctx,a,b), with fixed first messages the outer challenge is fixed; Case A applies. If E depends on source response, changing E changes the proof protocol but does not generate the required v1. If changing b to accommodate f1, the native first messages no longer match, so special soundness does not apply. Publishing a response for every native challenge gives native extraction without the source. Increasing challenge space does not repair either equation.

The AND composition with shared challenge also fails: it requires G to supply the new native response as well as a source response. If the proof system extracted S from two such public transcripts, those would be the protected release object. A source proof alone does not instantiate it.

## 3. Concrete hash-commitment issue in the source branch

Even the helpful assumption in section 2 does not follow from hash-only sigma proofs. As an illustrative hash-commitment interface, commit to views m_i via c_i=H("proof-view",ctx,i,r_i,m_i) with independent salts r_i. Simulation can produce a chosen challenge and its opened views, but typically leaves unopened commitments bound to concrete simulated views. Changing challenge can require opening one of those commitments to a view consistent with the actual original witness and its circuit trace. If the committed bytes differ, a second valid opening violates binding (or needs a preimage when the simulator did not retain an opening). A simulator that programs a random oracle is not an honest concrete-hash Build.

One might instead commit to witness-independent preprocessing, then publicly derive witness-dependent views. This changes the committed object from actual view to a function on possible witnesses. The output is not a valid original hash-commitment opening unless its bytes satisfy the original commitment equality. A function commitment does not authenticate its evaluation without another mechanism, and evaluation authentication still does not provide the native response G.

A classical public construction which publishes salts and both possible openings to each local gate to let any source witness select a consistent transcript must separately prevent label/occurrence switching. The previous splice attacks apply to independent opening labels unchanged. Do not implement that variant. There is no claim that all hash-based proof protocols have the illustrated commitment structure, nor any new impossibility for source-specific witness encryption.

## 4. Possible correlated-response repair and exact remaining equation

Suppose we try to couple the two relations by defining native response v1=J(C,z1,e1), with a public hash-only J. For each original w, source transcript A_w=(a,e_w,z_w) would need to satisfy

    P_R(x,a,e_w,z_w)=1,
    f_w=E0-e_w != f0,
    P_T(y,b,f_w,J(C,z_w,e_w))=1,
    Ext_T(y,b,f0,v0,f_w,J(C,z_w,e_w))=S.

This is a specific interface for the proposed repair, not an algorithm. Neither source simulation nor native special soundness supplies the second predicate. An unconditional public J that answers native challenges without source proof would expose S. A public if-check followed by a publicly available native response is bypassable. A J evaluated on unknown original proof responses needs actual setup-created source/native correlation; no such correlation is constructed. Coupling the two relations by requiring the source proof to include S merely changes the original witness; it fails completeness. Allowing Ext to output either source witness or S proves the wrong security property.

The full-public simulator must jointly produce (C,a,b,e0,z0,f0,v0,y), context, checking keys, other capsules and related auxiliary input including malicious source-coin retention. Treating the source response as a fresh independent random token is not justified: adversaries know source coins, can vary witness representation and can choose inconsistent proof fragments. Even a classical extraction theorem about supplied transcripts does not convert arbitrary QPT key recovery or accepted native forgery into those transcripts. If the full native public view is simulatable independently of the desired signature, hardwire a qualifying (x,w) as nonuniform advice and test whether G recovers an accepted native capability in that simulated experiment; any positive claim needs to explain this correlation rather than assume it. No general QROM or concrete SHA reduction follows.

## 5. Handoff

This path was selected for its globally bound transcript and forward extraction, not another coefficient basis, source pad or rank theorem. It fails at construction preflight: special soundness supplies extraction only AFTER the protected second native response is available. Do not spend another run on larger proof systems, challenge lengths, OR/AND formula variants or Fiat-Shamir encodings unless an actual source-controlled native-response correlation and joint simulator are supplied. No cryptographic test, agent, or implementation was invoked; static derivation only. A different promising route would need an independently justified hash primitive that gives correlated response generation without assuming the desired common-value release.

All original constraints remain: independently sufficient work, finite burn refutation, and authentic LC-qualified inconsistency/tag fault; every witness opens all frozen contributions; one-honest offline N-of-N with no online issuer; R316 coverage-only; R225 explicit slot-global veto or truly activation-bound message; malicious setup/abort and availability; exact and same-message accepted native forgery events; selective openings and arbitrary full-public QPT correlations. No production changes, ordinary PR comment or qualifying notification.
