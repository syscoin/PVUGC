# Special-soundness challenge routing preflight — 2026-11-30

Nonqualifying static construction attempt, rejected before implementation. Not a WKEM, proof-of-knowledge construction, or deployment claim.

## Selection / exact missing operation

Actual PVUGC PR #1 start acd53c95d47a4d03c2ef1de37becb8b4d03ceb7f, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read metadata, recent relevant substantive discussion (including R225), exact start commit metadata and SOURCE_INVERSE_TRANSCRIPT_GATE_PREFLIGHT_20261130.md (blob 75fe5ab54dc08befc76066ba1ddb554918fca1de). No source-consensus claims changed. The proposed path was checked absent (NOT_FOUND 404) at the same head. The connector's PR read bundles the diff; it was not used as a historical sweep or as a research dependency. No external search, other repository access, agents, executable cryptographic tests, or quantum experiments.

The missing operation remains serialized classical PPT Build(x_W,sigma_cancel) and public Open(C,w) returning the identical safe capability for every qualifying original source certificate of any of the three OR grounds, with a full-public QPT argument for false and hard-true security and native accepted forgery. Write R(x,w) for the entire original verifier, including contextual/claim binding; do not weaken to a tag-bit predicate.

Try replacing the R289 split-mask/local label machinery and the immediately preceding fixed-missing-view inverse simulation with a different release path: **extract a setup witness from two accepting transcripts of a secret-knowledge proof, using an original-source proof to route its second challenge**. Unlike the previous proposal, the intended pad is the extracted secret itself, rather than a salt opening the missing source view. Use a single whole-source proof transcript, not independently addressable wire labels; the candidate therefore does not require any of the previously spliceable intermediate source labels. Test the actual public response-routing equation before investing in proof implementation.

## 1. Explicit candidate interface and Build

Use uniform independent lambda-bit K, D=H("pad-image",ctx,K), E=sigma_cancel XOR XOF("release",ctx,K). First test a uniform payload in place of sigma_cancel; do not assume entropy of a native signature conditioned on its checking key. Let P_K be the public relation H("pad-image",ctx,k)=D. For this static preflight grant both branches classical public-coin three-message proof protocols with a deterministic two-transcript special-soundness extractor at a fixed first message: SS_K(D,a_K,e,z,e',z') outputs a valid pad preimage for two accepting transcripts with distinct challenges. This is an optimistic interface for the candidate, not a theorem about arbitrary hash-only Sigma protocols or QPT proof extraction. If extraction gives an alternative preimage, it either equals K or yields a collision against the actual K; a reduction knowing K can check. Use a common finite challenge group G (XOR or additive), domain separated.

Build knows K, runs the pad prover to obtain first message a_K and state t_K, chooses challenge e_K, and computes z_K=Respond_K(K,t_K,e_K). Choose source challenge e_R independently; simulate the original-source transcript (a_R,e_R,z_R) as in the standard OR-proof recipe. Grant successful simulation on false x, since lack of such a simulator only makes this candidate harder. Let global challenge e=e_R+e_K. Publish x,ctx,D,E,a_R,a_K,e_R,z_R,e_K,z_K; the proof and verifier can be included in the capsule. No hidden issuer, online signer, or verifier-only conditional release is allowed.

Proposed Open must produce a second accepted secret transcript (a_K,e'_K,z'_K) with e'_K != e_K from any actual original w, then compute K*=SS_K(D,a_K,e_K,z_K,e'_K,z'_K) and unmask E. For the strongest test, also grant that a valid w enables the opener to generate an arbitrary alternate source response z'_R for the SAME a_R and a chosen e'_R; ordinary honest-verifier simulation does not imply this, but we will not rely on that earlier obstruction.

## 2. Challenge conservation exposes the missing response, not the pad

There are two choices for the global challenge.

* If the new global challenge e' can vary, Open can change the source challenge e'_R=e'+(-e_K), keep e'_K=e_K and z'_K=z_K. Thus two accepted OR transcripts with different global challenges can contain identical pad transcripts. The pair extractor has no second pad response; even an extractor for the OR relation need only extract an original source witness. It need not recover the precommitted K. This is true even granting the optimistic source response algorithm.

* Fixing the global challenge e instead makes e'_K=e-e'_R. Any e'_R != e_R now forces a different pad challenge. This fixes challenge routing at the level of public values. But the honest pad response z'_K=Respond_K(K,t_K,e-e'_R) is not given by this equation. The source response z'_R proves acceptance of another relation and does not give t_K or K. The proposed extractor works only after this missing response exists. In particular, the extractor cannot be called on a challenge value in place of an accepting response. The public fixed challenge is not a hidden entropy source.

This is a failure of the proposed algorithm, not a general impossibility for proof-based witness encryption. No classical rewinding or QPT extraction is presumed. The extractor here is applied to already explicit classical transcripts, so invoking it in honest Open would be well defined if the missing transcript were supplied.

## 3. Concrete response-transfer repair

Let Build privately compute a second pad response z_K1 on challenge e_K1 != e_K with the same a_K. Define e_R1=e-e_K1. Try a whole-transcript mask instead of per-wire corrections:

    T1 = Encode(z_K1) XOR XOF("route",ctx,a_R,a_K,e_R1,u1).

A serialized Open could take u(w) derived from a complete original proof, unmask T1, check the pad transcript, extract K, and decrypt E. Correctness for every original w requires that u(w) produce the same mask as u1 (or an encoding equivalent under the pad verifier that still extracts the same K). Build knows u1, chosen before future evidence; u(w) must be publicly computable with the original certificate but not otherwise. The actual repair question is whether proof routing provides such a common hidden value.

- Setting u1=e_R1 or using the source verification bit, first message, statement, or publicly fixed global challenge makes the entire mask public: run the two-transcript extractor without original evidence. This is a direct false-instance attack and a classical subset of QPT.
- Computing u1 from a simulator's private alternate source response z_R1 and using u(w)=H(z'_R) is an actual Build operation (assuming simulation). It does NOT provide a matching opening algorithm. Correctness requires the source-witness-generated response to match the simulator-derived pad. If the commitment fixes hidden source shares, two different witnesses generally give different responses or require new commitments. This reduces to the prior inverse-transcript defect; do not repeat the salt/commitment implementation. If instead a response normalizer collapses all valid alternate responses to a public invariant, its hash is public and the above false attack returns.
- More generally, one could try different masks for distinct valid responses that unmask T1 to different *accepting* z'_K on e_K1. Ordinary two-transcript special soundness guarantees a common extracted preimage up to a collision, but does not supply a way to construct these masks. For hash-commitment-based view-opening protocols the missing response includes committed strings and opening coins; an arbitrary public XOR transformation has no reason to preserve acceptance. Treating the pad verifier as a projection oracle that repairs malformed openings would assume the missing witness-dependent evaluator.

An explicit preflight of the public challenge table variant: for each supported e_Rj != e_R, Build generates z_Kj on e-e_Rj. If any such response is accessible solely from public routing inputs, use that row and SS_K directly on a false statement. If every row is encrypted under its own independent secret, an original w has no specified relation to those secrets. A compressed challenge tree does not alter either observation. The original-source verifier as an honest-code precondition to table access is not a cryptographic restriction: anyone can read the rows or invoke the unmasking computation directly. No larger challenge-table fixture is warranted.

## 4. Joint simulation and handoff

On the public-response variants, the false full-public simulation is contradicted by a straight-line distinguisher for the diagnostic KEM: use the published original pad transcript plus the publicly recoverable alternate transcript to extract K*, then compare H("pad-image",ctx,K*) to D and K* to the test KEM key. If genuine alternate preimages rather than K appear with nonnegligible probability, a reduction with actual K obtains a hash collision. For an independent uniformly random test key the equality probability is 2^(-lambda). This attack needs neither witness, quantum rewinding, oracle programming, source secret retention, nor native forgery. It holds even with the optimistic protocol assumptions above. For the hidden-response variants, no actual full-public simulator can be proposed until matching source-dependent response transfer exists; we do not claim that their hiding property is impossible.

Next exact missing equation for this direction is a *serialized* public response translator:

    Transfer(C,w,e_R1,z'_R) -> z'_K
    Verify_K(D,a_K,e-e_R1,z'_K)=1
    e_R1 != e_R.

Build must prepare C with no future witness, and Transfer must work for every original witness. It must not be callable with independently fabricated source responses/merely public challenge values. Its joint simulator must handle the original public transcript, pad transcript, D, E, native VK/message, malicious source-coin retention, correlated auxiliary input, and sibling capsules/selective opening. Merely assuming Transfer or a proof whose extraction returns the desired common value is circular. The source response itself cannot be fixed to a particular witness. No independent reason for this Transfer has emerged from special soundness or OR-proof challenge conservation.

Reject this candidate at preflight: changing the extraction target avoids the specific fixed hidden source-share pad construction in form, but the proposed challenge routing does not transfer an accepting secret response. The whole-transcript masked repair returns to the already-recorded inverse-simulation requirement; no implementation or parameter sweep. Do not promote source proof verification, extractability from two externally supplied transcripts, or this diagnostic attack to a positive missing advance. All three original grounds, R225 endpoint scope, malicious setup, every-witness release, arbitrary unauthorized hard-TRUE recovery and native same-message forgery remain required; R316 correction unchanged. No ordinary PR comment.
