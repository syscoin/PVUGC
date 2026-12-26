# Fixed-commitment OR proof response-switch preflight — 2026-12-10

Nonqualifying symbolic construction/repair iteration; no ordinary PR comment.

## Continuity and selection

syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 4d0e4b04f05fd2648848905b55086464d81479f8. Read PR metadata and recent substantive comments through R225; read head commit metadata and SOURCE_PUBLIC_FSS_DECOY_PREFLIGHT_20261210_10acb68.md at the exact head (blob e92139f7e7130d603040dafb4e2907ba0167ea6b). No external literature, web, new Core claims, full historical sweep, or PR diff analysis. This append-only note path returned NOT_FOUND/404 at that head. Contents create has no expected-head parameter; head was checked again before write.

Missing operation: any qualifying ORIGINAL authenticated source transcript w, across all three independent OR grounds, must enable public recovery of a single precommitted native cancellation capability without any retained sender. Closest previous candidates: R289 mixed labels and recent two-public-key FSS attempted full-path merging; latest note identified the missing state-dependent terminal-pair correction. Here the explicit mathematical change is to replace path/label merging with fixed-commitment special-soundness response extraction. A single setup transcript and an accepting second transcript would yield a fixed hidden setup key by a deterministic extractor. This avoids selectable per-wire labels and affine evaluator representations in the proposed interface. It does not assume any special soundness for the source chain itself.

## Candidate: OR proof with a frozen key-branch commitment

Let R_x(w) be the entire original verifier, with all required context and scope; let K_y(k) mean H(domain,ctx,k)=y for a uniform lambda-bit key k. Use a domain-separated hash expansion F(ctx,k) of payload width. The following is a conditional symbolic design, even granting appropriate classical three-move public-coin proof systems for R and K with explicit special soundness. No claim that an efficient concrete hash-only protocol with these properties was supplied. For the clean calculation assume a two-transcript extractor on each component, a common challenge space {0,1}^t and exact challenge simulation in the original branch. If a concrete hash-only protocol needs more than two responses, it requires its own analysis; no automatic composition theorem is assumed.

Notation: each component transcript is (a_i,e_i,z_i), acceptance V_i(a_i,e_i,z_i)=1. OR verification uses e=e_R XOR e_K with both component checks. Fix context and statement in both commitments, including a capsule domain identifier and native message/VK. Build knows k but not w.

1. Sample k; publish y and E=sigma_cancel XOR F(ctx,k).
2. Pick e_R and simulate an accepting original-branch transcript (a_R,e_R,z_R). This is the usual conditional simulator, not an actual original certificate.
3. Generate a_K with the honest key-branch prover using k and fresh private randomness. Select challenge e_K, compute z_K with that randomness and k. Publish a_R,a_K,e_R,e_K,z_R,z_K, and the top-level challenge e=e_R XOR e_K. All values are public. Erase k, proof coins and native preauthorization secrets under the stipulated setup assumptions. This produces a polynomial-size capsule under the conditional protocol assumptions.
4. Candidate Open(w): produce a second accepted OR transcript sharing BOTH fixed first messages a_R,a_K, with e_K' != e_K. Apply the deterministic special-soundness extractor Ext_K(a_K,e_K,z_K,e_K',z_K') to get a key k' with K_y(k')=1. Return E XOR F(ctx,k'). Native verification checks the result, not an assumed cryptographic barrier.

For correctness, k'=k is required (or the derived pad must be identical). Distinct preimages of y would be a collision in H for the pair k,k', but that only gives a computational conclusion for efficient successful honest evaluation, not absolute every-witness completeness. A concrete design would need to address this distinction. No extraction from adversarial internal state or QROM rewinding appears in this proposed explicit transcript-pair operation.

## Attempted repair: move the challenge difference to the real-original branch

The natural proposal is to let an arbitrary original witness generate the missing response using the other branch of the OR proof, so it need not know k. This is NOT provided by the ordinary OR proof construction.

For a second transcript with the two fixed first messages, let Delta_R=e_R XOR e_R', Delta_K=e_K XOR e_K'. The top-level challenge change is Delta=Delta_R XOR Delta_K.

Case A: Delta_K=0. Even if the real original witness could produce a different accepting original response for the fixed a_R, the two key-branch transcripts have the same challenge. No key extraction follows from special soundness; only the original branch may be extractable when Delta_R!=0. This does not recover the frozen capability. In fact, the simulated a_R generated at Build may not be compatible with the arbitrary real witness's response-generation coins in the first place.

Case B: Delta_K!=0. An accepting response z_K' for the fixed a_K is sufficient BY ITSELF, together with the public setup transcript, to run Ext_K. No additional original-branch response or even an accepted overall OR transcript is needed for that extraction. Thus any public procedure generating such a z_K' on a surrogate choice bit instead of actual evidence gives premature recovery. The missing original-dependent operation is exactly

    ResponseSwitch(C,w) -> (e_K',z_K')
    with e_K' != e_K and V_K(a_K,e_K',z_K')=1

for every qualifying w, with security against all unauthorized public algorithms producing any accepted key response or recovering the key. Its necessity is independent of whether the OR verifier is called after extraction.

The attempted repair was to generate the key branch by simulation with a freely chosen challenge e_K', as the holder of w ordinarily does in the OR prover. But simulation outputs a NEW first message a_K^sim. It does not accept an arbitrary previously fixed a_K as input and produce an alternate accepting response there. If a purported simulator could do that for the public a_K without a real original witness, the public two-transcript extractor would recover a preimage of y. Conversely, supplying the original witness to the simulator does not on its own give the simulator a trapdoor for the independent K statement. That witness-to-fixed-response operation would be new cryptography, not a consequence of witness indistinguishability or honest-verifier zero knowledge.

Changing the top-level Fiat-Shamir challenge to H(ctx,a_R,a_K,w) can bind a transcript to source data but does not compute a response to the resulting key challenge. Keeping the key challenge fixed and solving for the original challenge yields case A; changing it yields case B. Publishing a second accepting key-branch response at the fixed commitment also releases the key immediately even on false R_x. Generating fresh commitments per w avoids the fixed-response restriction but invalidates special soundness across the two commitments; setup cannot apply the extractor to a_K and a_K^sim as if identical. An exponentially enumerated prepublished set of first messages is outside PPT setup and does not by itself enforce evidence-dependent access.

One might instead use a commitment to a public seed for generating a fresh key-branch transcript per w. If the seed determines the actual key branch coins and honest response algorithm without k, then producing two accepting challenges for that commitment is already a key recovery procedure independent of R_x. If only a simulated one-challenge transcript is generated per seed, there is no special-soundness pair. If generation requires a hidden seed-derived correction conditional on original admission, the missing protected evaluator has returned. These are checks of the proposed algorithm, not an impossibility theorem for unrelated interactive-proof or extractable-commitment techniques.

## Simulator and continuation

A real security proof would have to simulate the joint public OR proof commitments and responses together with y,E, native VK/message, original source commitments, all related capsules and auxiliary information. The conditional OR proof simulator is a proof-transcript simulator, not a release-capsule simulator; it does not show that the public key-branch response correlation for all future original witnesses exists or is simulatable. Nor does ordinary special soundness imply arbitrary QPT payload recovery or native forgery produces an explicit second transcript. A proof that reduces all such successes to a justified hash/native break or qualifying ORIGINAL certificate remains necessary. No concrete QROM, concrete SHA or QPT security result is asserted.

Do not continue by changing the challenge encoding, raising its length, or publishing multiple challenge responses on the same fixed key commitment. The useful next equation is a real witness-flexible fixed-commitment response mechanism in which a complete original certificate is needed to compute an alternate accepting key response, and the mechanism is constructed and jointly simulated using independent hash assumptions. This response equation is a candidate interface and not a new assumption to be counted as a solution. A new direction should avoid requiring it as an unimplemented subroutine. This analysis is separate from fixed-degree additive carriers and FSS terminal merging; it uses the exact two-transcript extraction condition rather than label/rank arguments.

No native signature, actual Core verifier, local checker, proof protocol implementation, agent or benchmark was run. This was a symbolic attempt to build and repair the release correlation using OR-proof challenge splitting. All original OR grounds, R225 endpoint scope, R316 coverage clarification, timing/network constraints and N-of-N erasure remain unchanged. No qualifying missing advance.
