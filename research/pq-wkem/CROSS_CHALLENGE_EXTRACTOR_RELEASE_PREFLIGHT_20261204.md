# Cross-challenge extractor release preflight — 2026-12-04

NONQUALIFYING. Symbolic construction/repair and joint-simulation check. No secure ORIGINAL-source release, no generic hash-only impossibility theorem.

## Provenance and candidate selection

Actual syscoin/PVUGC PR #1 is open/draft/unmerged, branch research/pq-wkem-validation-20260918, start and prewrite reread b574e58c979d06abd7f832415bfb70a2624a5ef7. Read metadata, latest five returned substantive comments through R225, exact head PAIRWISE_WHOLE_WITNESS_MASK_RELEASE_PREFLIGHT_20261204.md (blob a6636b163a0f8e856ecbb8d7943413b188783719), exact-version HAMILTONIAN_PATH_PRODUCT and READ_ONCE_SOURCE_CUT preflights. Narrow commit searches for special soundness, sigma protocol, OR proof, equivocation and Fiat-Shamir returned no matches; this is not evidence of novelty over the archive. Unique destination lookup returned NOT_FOUND/404. No external web/literature, Core inspection, new consensus assertions, agents, or code execution.

Missing operation: classical PPT witness-independent Build(x,S) producing public C and public Open(C,w)=S for every qualifying ORIGINAL source certificate, where S is one precommitted native safe cancellation capability. The original verifier V_x must preserve all three independently sufficient challenge grounds, relevance/maturity, actual source authentication, exact work, claim/burn/replay/window/chain/native-message and capsule bindings. No reduction of the original relation to a weaker source relation.

Mathematical change: try to use special-soundness extraction between two accepting transcripts, rather than making the release secret a sum/product of local source labels or traversing a secret-bearing state graph. Whole transcripts share an immutable first message; this removes the particular independently selectable offset and pairwise parity splice from the most recent head. Need to establish that possession of an ORIGINAL witness can change the challenge of a *different* proof (of the native capability), without requiring that capability as input. No classical extraction theorem is being promoted to quantum security; the extractor below is deterministic straight-line on two classical transcripts.

## Attempt: cross-challenge OR proof

Use two public relations. A(x,w)=V_x(w). B(y,s) verifies a commitment to a specific native capability (e.g., y includes a domain-separated digest of S as well as the native message and verification key, with s=S). Alternatively B can verify a witness from which the fixed native capability is efficiently derived. Assume for this preflight a three-message public-coin proof of each relation, with challenges in the same finite additive group. Write Verify_J(stmt,a,e,z) and Extract_J(stmt,a,e,z,e',z') for J=A,B, where the latter on two accepting transcripts with identical first message and distinct challenges yields a valid J-witness. Assume ordinary honest-verifier fixed-challenge simulation for B. This is a conditional algebraic preflight, not a claim that any particular concrete hash-only proof meets those properties or that a native signature is uniformly random.

Build knowing S, not w:
1. Choose e_A, simulate (a_A,e_A,z_A) for A. Generate a genuine first message a_B for B using S and prover randomness.
2. Choose e_B and form z_B using S. Let c=e_A+e_B. Publish the complete accepting OR transcript (a_A,a_B,c,e_A,e_B,z_A,z_B), y, x, native/context bindings.
3. The intended Open takes w and this transcript and changes the global challenge to c'!=c, produces a second accepting OR transcript with both first messages fixed and, crucially, e'_B!=e_B. Then extract B using z_B,z'_B and output S. For an alternative B relation, explicitly require that extraction gives the SAME S; ordinary EUF does not establish uniqueness or same-message signature recovery.

An OR proof of knowledge alone does not implement step 3. Even granting the source holder the ability to answer A at a fresh challenge while keeping a_A fixed (not guaranteed by standard simulation), it can keep e'_B=e_B, set e'_A=c'-e_B, and leave z_B unchanged. This supplies two full accepting transcripts but Extract_B is inapplicable. The nonzero challenge difference is entirely on the A side. It proves knowledge of the already held source witness, not cancellation. If Open instead insists e'_A=e_A, then e'_B=c'-e_A differs and a fresh B response is needed. Changing the equation from addition to an invertible public linear map does not remove the missing B response. This is a branch-selection issue even for a single consistent original witness; no mixing between source witnesses is needed.

## Repair tested symbolically: joint auxiliary transcript / normalized first message

Try augmenting Build with a witness-independent public string D generated from the proof coins, intended to allow a genuine A witness to transform z_B to a fresh B response. This is a different approach from publishing independent garbled labels: D may be arbitrarily nonlinear and hash-based, and the proof transcript remains whole. Permit the second B first message to be rerandomized, provided an explicit public normalization N maps both accepted transcripts to the same first message with distinct challenges and preserves B verification. This grants a broad repair of the first-message matching problem, but it does not solve the following simulation check.

Fix a known TRUE original statement x and certificate w, sampled or fixed independently of the B capability. In the test distribution let B be a hard hash-preimage relation with a unique target capability, or a native-forgery-hard relation on a fresh message. Sample the B instance by its usual security experiment. Require that the adversary/reduction can choose x,w and all context independently of that experiment, and that no public auxiliary input itself already contains the capability. The same argument applies to a correctly conditioned joint distribution if its simulator has the required security-game interface. Let T be the actual full public transcript including D, y, x, checking keys, context, other allowed capsules and all exposed source coins.

Suppose the proposed repair is justified only by ordinary B honest-verifier transcript simulation plus a PPT simulator Sim(y,x,w,context,aux) of T that does NOT know S. The ordinary B simulator is not enough to establish this joint premise; it must be proved for D and all other public correlations. If that premise holds, the proposed repair cannot satisfy even TRUE completeness under B hardness:

    Reduction(y):
      choose known TRUE (x,w) independent of y
      T <- Sim(y,x,w,context,aux)
      (t0,t1) <- public normalized-response algorithm(T,w)
      if both verify, same first message, different B challenges:
          s <- Extract_B(y,t0,t1)
          output s (or derive native capability)

In the real distribution, completeness of the attempted Open makes this algorithm succeed with probability 1-negl (or its exact correctness probability). The success predicate is publicly efficiently testable by the two B verifications, equality/difference tests, deterministic extraction and B(y,s). Thus any computational indistinguishability of the joint simulated distribution transfers success with only negligible loss. The reduction then breaks the assumed hard B relation. If Sim and the algorithms are classical PPT, this is already a classical adversary, hence also an allowed QPT adversary. No rewind, adversary state, volunteered query logs, source extraction from internal wires, or quantum programming argument is needed.

For B equal to digest preimage, the exact extracted s must be a preimage of the target digest; if it is not the actual S but another preimage, the reduction still violates target preimage hardness in the stated distribution, but the attempted capsule would also need a separate same-S correctness argument. For native B, a fresh-message forgery reduction only applies where the native security experiment makes that capability hard to generate; it does not assert strong unforgeability automatically. The independent known-TRUE x,w experiment is a preflight diagnostic for the carrier, not a claim that all real original x,y distributions are independent.

The contradiction is *not* a general WE no-go: a proper witness-encryption public view is not supposed to be simulatable without S for known TRUE x,w. The attempted proof route using ordinary ZK simulation of all published helper data is precisely what fails. False/hard-TRUE-only joint simulation would not imply the premise above. In fact the desired helper D must be the exceptional witness-sensitive correlation, simulatable for FALSE (and subject to a hard-TRUE original-extraction argument), but not jointly simulatable without S when a qualifying w is supplied.

## Exact next construction obligation

To use transcript extraction, one must actually serialize

    HelpBuild(x,y,S; r) -> (a_B,e_B,z_B,D)
    HelpOpen(x,y,a_B,e_B,z_B,D,w) -> (e'_B,z'_B)
    Verify_B(y,a_B,e'_B,z'_B)=1 and e'_B != e_B

(or the explicitly normalized pair). HelpBuild must be classical PPT, no witness input; every ORIGINAL w must work; the extracted result must be the fixed S. This is mathematically a conditional fresh-response delegation mechanism. It is not supplied by the OR composition, standard Fiat-Shamir, a public random challenge, proof-of-knowledge extraction, a commitment opening, or a generic HVZK simulator. To claim a hash foundation, construct D with a concrete joint FALSE simulator and an arbitrary unauthorized hard-TRUE recovery/forgery reduction to qualifying ORIGINAL evidence or an independent hash/native break. In particular an assumption that D already enables witness-conditioned fresh B responses is circular. No private evaluator or retained source secret permitted.

An attempted repair using public challenge randomness as D only changes which challenge must be answered; public Fiat-Shamir challenge computation does not supply z'_B. Reject before implementation. Publishing the entire B prover state enables anyone to respond and extract S (FALSE as well); reject. A separately supplied witness-controlled chameleon first message would need to specify how the source witness allows normalization to the *same* B commitment while outsiders cannot exploit it; a standard trapdoor controlled by Build or source signers does not satisfy the model. No implemented hash-only construction of that component is known from this iteration. No code fixture, parameter sweep or isolated proof-of-knowledge experiment is warranted after this exact gap.

## Handoff

Reject ordinary OR-proof cross-extraction as a release mechanism and the full-TRUE jointly simulatable helper route. Do not spend subsequent runs swapping OR challenge arithmetic or simulating additional generic ZK transcripts. A new construction must implement the witness-dependent helper correlation itself or use a genuinely different public release mechanism. This preflight does not improve security of the prior pairwise/Hamiltonian/read-once carriers. No original compiler, joint QROM argument, native same-message forgery reduction, malicious pre-funding setup/DA, sibling/aux/source-coin simulation, or deployment result. R316 remains only stale-reference/coverage regression; R225 still requires explicit slot-global veto versus activation-specific native binding. No change to original three-way challenge policy. No ordinary PR comment. Single new research note; contents-create lacks expected-head lease and must not overwrite or force push. Nonqualifying under the notification gate.
