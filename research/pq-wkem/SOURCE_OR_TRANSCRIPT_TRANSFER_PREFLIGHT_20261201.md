# Source OR-proof transcript transfer — preflight (2026-12-01)

NONQUALIFYING; no native signature created, no checker run, no ordinary PR comment. This is a static construction attempt and rejection before implementing a known-insecure variant.

## Provenance and selection

Start and rechecked head syscoin/PVUGC PR #1, open draft, unmerged, branch research/pq-wkem-validation-20260918, c41c07c7d772afe5f803f50e2ddf1067c5eb9c66. Read PR metadata, recent substantive comments including R225, head commit metadata, exact head file SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md (blob f8a15cc44ff11ee6e4d9cd780990115dd3a13e2a). New destination checked absent (404). No external web, Core claims, complete PR diff or other repository actions.

Missing operation: public classical PPT Build_inc(x_W,S) before future qualifying ORIGINAL source certificates exist; Open_inc(C,w)=S for every qualifying w. Need full public QPT simulation and unauthorized recovery/accepted native forgery reduction, not a verifier.

Closest recorded failures: R289 mixes local witness labels; preceding independent context-tree switch exposes short-prefix re-rooting keys; R327 invalid trace interpolation. Explicit mathematical change: replace all local secret state labels and low-degree masked outputs by globally sound OR-proof challenge allocation. Attempt to use special soundness in the native-capability branch to reconstruct the SAME fixed S, with an ORIGINAL witness allowing challenge transfer between the two branches. This would avoid exposing reusable local labels and does not require a common source witness. Determine whether ordinary hash-only proof machinery can actually serialize the transfer, rather than assuming it.

## 1. Candidate construction and exact missing transfer

R(x,w) is the entire original relation, with BTC greater exact cumulative work / finite authenticated burn refutation / qualified SYS history inconsistency or tag fault as independently sufficient OR grounds. S is the fixed safe native signature (or contribution). Let N(y,s) be native verification for exact context/message/key AND H(domain,ctx,s)=a, where Build sets a=H(domain,ctx,S). This additional hash binds exact recovery (conditional on collision resistance); it does not by itself give native forgery security or guarantee hard-TRUE secrecy. A new native signature passing VK but not a is still an endpoint security event.

For preflight grant each relation a three-message public-coin proof with first message A_i, challenge e_i in {0,1}^k, response z_i, check V_i(A_i,e_i,z_i), special soundness Ext_i from two accepting same-first-message, different-challenge transcripts, and an honest-verifier simulator given challenge. This is a conditional interface to test a proof-transfer strategy, not an assertion that the full original verifier has a practically implemented QPT extractor, nor that arbitrary MPC-in-the-head proofs have two-transcript extraction. No rewinding/extraction claim about QPT adversaries is used below. Multi-transcript extraction would require the corresponding number of responses and the same obstacle.

The standard OR transcript satisfies e_R XOR e_N=E with each branch check passing. Build knows S; choose native first message A_N and honest response z_N0 to challenge e_N0. Publish A_N,e_N0,z_N0 with x,y,a. It may also simulate an R transcript for e_R0 and set E0=e_R0 XOR e_N0. Any opener with w should be able to construct a fresh valid global R proof (grant even the ability to answer a changed challenge at the simulated R first message, although ordinary HVZK does NOT give this).

Target public operation:
 
    Transfer(C, w, T_R) -> (e_N1,z_N1),
    e_N1 != e_N0, V_N(A_N,e_N1,z_N1)=1.

Then public Ext_N(A_N,e_N0,z_N0,e_N1,z_N1) yields s satisfying N(y,s). Exact hash binding would imply s=S absent a collision. This is an attractive concrete same-capability endpoint, not a construction of Transfer.

Challenge redistribution only computes e_N1=E1 XOR e_R1. It does not compute z_N1. The source response z_R1 is a proof of R, not a response to a challenge at A_N in N. Keeping e_N1=e_N0 permits a valid ordinary OR proof using a fresh R first message and response, but gives no special-soundness pair. A source holder can simulate N at e_N1 (where permitted), but that generates a NEW first message; Ext_N does not apply across different commitments. If public simulation at a fixed A_N could generate an accepting response for a second challenge, run it without w and recover the signature directly. This is a classical correctness-to-exposure argument, not a QROM theorem.

## 2. Serialized candidate repair: challenge response envelopes

For polynomially many possible native challenges e_j, Build can calculate real z_Nj (it has S and the first-message randomness). Seek masks allowing only a holder of w to remove them. Explicit proposed repair: simulate valid source transcripts for e_Rj=E XOR e_j and use response hashes as pads.

    T_j=(A_Rj,e_Rj,z_Rj) <- Sim_R(x,e_Rj)
    D_j = z_Nj XOR ExpandHash(ctx,j,A_Rj,e_Rj,z_Rj).
    C = (A_N,e_N0,z_N0,{A_Rj,e_Rj,D_j}_j,...).

Open would produce z_Rj' for A_Rj,e_Rj from a genuine original certificate and unmask D_j. There are three cases, each with a precise failure:

* Include z_Rj to prove the simulator's transcript is valid: every pad and native response is then public, and two distinct native challenges suffice to extract without any R witness.
* Omit z_Rj and allow arbitrary source first message/response: for an independently selected simulator response and a fresh honest proof response, the pad input differs. In a classical random oracle, different domain-separated pad inputs have independent outputs, so exact decryption of an L-bit response with an unrelated pad succeeds with probability 2^-L. This is a correctness failure, not a claim that no other valid response might accidentally be produced. Correct native response distribution is needed to justify any alternate extraction. Including the first message in the pad prevents substituting a newly simulated transcript; removing it does not force independent honest/simulated responses to coincide.
* Omit z_Rj, fix A_Rj and insist an authentic w reproduces the exact hidden simulator response: no such operation follows from HVZK or special soundness. Even ordinary ability to answer a challenge for a commitment honestly generated with known prover coins does not imply that arbitrary w recovers the setup simulator's hidden response/random tape. If a public simulator seed is supplied to make this reproducible, anyone can regenerate the pad. If Build secretly supplies a unique response recovery map for every actual original w, that map is itself the missing source-dependent release mechanism, with a secret chosen by Build and future w unknown. Do not count it as a reduction to an independent primitive.

One may choose the source challenge as H(ctx,A_R) after commitment. This improves soundness of a proof system under suitable assumptions but does not change the native response equation: the public challenge is not the native secret response. Likewise a public commitment to D_j or a public proof that an honest evaluation checked R is not cryptographic protection against reading the raw native response if the pad is computable without R. No new implementation of known local-label splices is warranted.

If e_N has cryptographic entropy, enumerating ALL challenge responses is exponential, but even granting a polynomial challenge set with distinct challenges sufficient for native extraction, the above failures remain. Restricting to two challenges suffices to state the transfer obligation; no efficiency claim.

## 3. Next candidate selection

The proof-transfer representation is worth distinguishing from the last state-switch model: a successful transfer could use global soundness, no input-wire labels and exact native recovery via extraction. But standard OR composition provides no cross-relation response transport. To continue this direction, specify a joint first-message generation in which a later response to an actual globally sound R proof at a non-simulated commitment produces the missing N response at the fixed A_N. Build must not know future R witnesses, expose a native second response, expose a simulator seed permitting release, or ask for an independent preimage puzzle. Need an actual serialized correlation and simulator; neither a proof-of-knowledge oracle nor an extractor that is simply told S is sufficient. This is not a theorem excluding non-black-box joint proof systems.

Alternatively explore a fundamentally different source-dependent operation; do not implement additional challenge-size sweeps, public simulator seeds, root salts or ordinary OR-proof fixtures. The only useful next step in this family is explicit correlated response generation with full joint security, not stronger public proof checking.

## 4. Scope and proof boundaries

The full ORIGINAL relation remains unchanged. No assertion about new Core behavior or deployed activation. Preserve actual LC depth and claim-prefix semantics, complete authenticated carrier for tag faults, finite burn nonmembership/refutation, exact same-anchor work, source relevance and window. Native signature digest and graph/capsule binding, slot-global vs activation-specific endpoint (R225), honest N-of-N setup, malicious source-coin retention, DA and aborts remain necessary. Joint checking-key/context leakage, malicious auxiliary inputs, related capsules, selective openings and arbitrary QPT recovery/accepted forgery are unproved. Hash collision binding of S does not constrain the native verifier to accepting only S and is not a substitute for same-message forgery security. No actual Build/Open, no source extraction theorem, no production edits. Preserve preflight only.
