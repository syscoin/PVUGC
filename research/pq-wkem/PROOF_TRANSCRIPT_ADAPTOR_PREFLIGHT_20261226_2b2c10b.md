# Fixed-first-message proof transcript adaptor — construction preflight (nonqualifying)

2026-12-26 UTC. Actual syscoin/PVUGC PR #1 open, draft, unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 2b2c10baece5f8a7e6c1e7f7c11a6f59e48eca72, base tree 78ac9f0b699b883f89b1501877fbc1fe3879b220. Read PR metadata, substantive discussion tail including R153/R176/R177/R225, exact-head WHOLE_INSTANCE_BRANCH_SELECTION_PREFLIGHT_20261226_e548f14.md (blob 4e15197564cc7edefa031fec2b5206fdcaa707a7), R327 blob ab7602bfc54403bf68294034557206f62d69a5dc. Exact candidate path absent at start (NOT_FOUND/404), PR head re-read unchanged. No external research, new Core/source assertions, real source fixture, native signature generation, agents or executed empirical tests. Analytical preflight.

## 1. Different carrier: a fixed-first-message proof adaptor

Missing original-source operation: from public bytes generated without the future ORIGINAL witness, and any complete qualifying certificate w, generate a second valid response under a setup-created commitment, whose special-soundness extractor returns a common setup secret K (then unmask the frozen safe cancellation capability S). This differs from R327's invalid-trace pad oracle, R289's spliceable intermediate labels and the preceding whole-instance branch selector: use a *nonlinear hash commitment and proof transcript extraction*, with a single exact original relation in one proof branch. No low-degree coefficients, intermediate labels, or local decoy gadgets. It is a proposed carrier, not a construction until a public transcript adaptor and joint simulator exist.

Let R0(x,w) be the complete three-ground original verifier, and R1(y,k) be H_pre(ctx,k)=y with k uniform lambda bits. For preflight grant three-message public-coin proofs for R0,R1 with challenge space Z/2^t Z, first message a, challenge e, response z, verification V_i, special HVZK simulation Sim_i(x_i,e) and ordinary two-transcript special soundness Ext_i. (This grants ideal proof properties to isolate the adaptor step, not a claim that a concrete hash-only two-special proof for these exact relations has been implemented. The argument also applies to a k-special extractor with all required distinct transcripts.)

Attempted Build(x,S):
- sample K, set y=H_pre(ctx,K), D=S XOR H_pad(ctx,K) (expand with domain-separated counter for arbitrary length);
- choose a source-branch challenge e0; obtain (a0,z0) via Sim_0(x,e0) without future w;
- generate honest commitment a1 and response z1 on the hash-opening branch with K and challenge e1; e1 may be chosen randomly, or determined by the desired total challenge E=e0+e1 modulo 2^t;
- serialize context, y,D,a0,a1,e0,e1,z0,z1 plus the relevant public verifier descriptions, native VK and message. This is a valid OR transcript, not a proof of knowledge of the original source.

Desired public Open(C,w):
- derive a new total challenge E' from canonical ORIGINAL evidence and the full context, excluding E;
- use w to adapt the transcript with *identical* a0,a1 and new e0',e1',z0',z1';
- require e1' != e1, then compute K'=Ext_1(y,a1,e1,z1,e1',z1'); if K'=K, unmask S.

The proposal intends to exploit full-witness consistency in the source PoK rather than accept labels from individual constraints. Explicitly, granting all of V_0 and V_1 and their native security is not a solution to the missing adaptor.

## 2. Challenge reassignment does not transfer knowledge

Ordinary OR challenge splitting imposes only e0'+e1'=E'. Grant even the stronger ability to generate a new valid source response for the simulator's *fixed* a0 using w (ordinary completeness does not provide this). Set e1'=e1, z1'=z1, e0'=E'-e1. The new OR transcript verifies, but the only changed subchallenge is e0. Its special-soundness extraction can yield a source witness, not K. Knowledge extraction for the OR statement gives a witness to at least one branch, not the particular hash opening chosen by Build. Hashing E' from the whole source certificate or from an extractable inner proof changes none of these equations. Knowledge of a source witness does not grant prover randomness for the simulated a0 either, so the granted source adaptation is itself stronger than the specified proof algorithms.

Attempted repair: fix e0'=e0 (or constrain e1' to H_ch(ctx,w) unequal to e1). Now Ext_1 really would recover a hash opening from the second response. But the source witness supplies no prover randomness or K for a1. The repair has no public algorithm generating z1'. Publishing all precomputed responses for two distinct e1 values is not a repair: Ext_1 then runs directly on the public capsule, with no original certificate. Encrypting that second response under the source relation is exactly the unsolved original-source release, not something provided by the proof system.

## 3. Joint-simulation check for the isolated transcript carrier

There is a useful correctness test before implementing a proof system. Fix any true x with known qualifying w, chosen independently of the uniform K. Suppose the public hash-branch transcript is simulatable given y and e1, with the public source transcript and all other fields of this *isolated carrier* jointly simulatable from y, x and independent randomness. For a bare adaptor the latter fields can omit D; alternatively take S uniform independent of K, so D is uniform conditional on K and the oracle. Do NOT infer this condition for a real native VK correlated with a particular signature S or secret-dependent sibling capsules.

If a classical PPT Adapt on this distribution and w produces a valid second hash-branch response under identical a1 and distinct e1' with nonnegligible probability p, a classical inversion algorithm given y:
1. simulates the transcript and all granted independent fields without K;
2. runs Adapt with the fixed known w;
3. verifies the two responses, checks the challenge inequality and extracts k' with Ext_1;
4. checks H_pre(ctx,k')=y and outputs k'.

A test of success uses only public verification, extraction and hashing, not K. Thus computational indistinguishability of the jointly simulated and real transcript carriers transfers success up to its advantage epsilon. In a classical random-oracle experiment with uniform K and planted y=H_pre(ctx,K), at most q distinct hash queries plus one output guess hit K or another preimage of y with probability at most 2(q+1)/2^lambda (union bound; use lambda-bit hash output and a lambda-bit candidate domain; includes collisions). Therefore p <= epsilon + 2(q+1)/2^lambda in the granted simulation model, contradicting the required overwhelming correctness. This is a *known-TRUE correctness* check of this isolated adaptor, not a FALSE-hiding theorem, a QROM extraction theorem, or an impossibility theorem for public hash-only WKEM. It uses classical honest adaptation and classical extraction only; no claim about rewinding arbitrary QPT adversaries. It also does not assert that standard HVZK guarantees the required simulation of a native signature-dependent public distribution.

If a variant skips Ext_1 and claims to output S directly, that is no longer the proposed transcript adaptor and must specify its own Build/Open and joint reduction. If the variant relies on shared hidden prover tapes across the two branches, independent transcript simulation above no longer applies: specify the coupled first-message generation and demonstrate how w enables only the required hash-branch response without revealing a second transcript to an unauthorized caller. Ordinary OR composition has no such algorithm. Publishing the shared hidden tape or both responses is not an adequate instantiation. No fixture is justified for the uninstantiated adaptor.

## 4. Next precise construction target

Seek a *non-simulatable but source-dependent* correlation between the two first messages/response tapes, generated in PPT without w, with an actual public adaptation procedure for every original w and a reduction for its full public bytes. It must not use the independently simulatable source/hash transcript distribution above as a proof of security, or assume an ideal adaptor that returns a hidden response upon VerifyOriginal. Joint simulation must account for the native VK/message and sibling capsules; arbitrary hard-TRUE recovery and native accepted forgery require an independent QPT argument, not just proof-of-knowledge of an OR statement. A valid source proof is not by itself a release of a fixed native signature. No qualifying advance.

Preserve all three independent original grounds and relevant actual ancestry/LC depth (R316 coverage only), strict contextual source authentication and full claim/outpoint/burn/amount/recipient/anchors/window/reset/deadline/capsule/native message/VK binding. No greater Syscoin work for fork inconsistency; no online issuer, native cancel only, one honest N-of-N setup distinct from challengers. R225 remains a native message-scope choice. Useful malicious capsule correctness, DA before funding, selective openings, source-coin retention, and enforceable timely inclusion remain open. No source policy, production, deployment, ordinary PR comment or automation change.
