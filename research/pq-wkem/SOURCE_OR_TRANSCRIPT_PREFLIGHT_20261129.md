# Source-witness OR-transcript substitution preflight — 2026-11-29 UTC

Nonqualifying static construction/repair iteration; no original-source release algorithm.

## Selection, provenance, and exact missing operation

Read actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start SHA 342cfb7a873c19b53f54394b12ddf58c690fc789. Read the latest three substantive issue comments through R225, exact head commit metadata, and SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md at that SHA (blob 32fafd908ac3f75ea88d7a7929c4155c541e1344). Rechecked unchanged head and this new path absent (404). No external literature/web, other repo access, new Core claims, agents, or executed cryptographic tests. Static derivation only.

The missing operation remains a classical-PPT public serialization taking an original qualifying future source witness to the same precommitted safe native cancellation signature. Test a genuinely different route from R289 local-label splicing and R327 additive evaluator: use *whole-proof commitment binding and special soundness*, not local labels or hidden coefficients. If a second transcript could be computed from any original source witness against a single fixed commitment produced by Build, special soundness might recover the fixed cancellation capability without accepting mixed local traces. The preflight asks whether ordinary hash-commitment proof protocols and disjunctive proof composition actually provide this transcript substitution. Keep the exact original verifier V(x,w) (three OR grounds, actual relevance, claim/window/maturity, authentic source) unchanged; nothing here grants an artificial credential, source secret or online issuer.

## 1. Target two-transcript release with exact fixed anchor

Let sigma be the frozen native cancellation signature, with public predicate C(sigma) for its exact bytes or a hash commitment in addition to native verification for the exact message/context. Let S(w)=V(x,w). Consider a public proof protocol for C or S. Build knows sigma, not future w. The intended capsule consists of a fixed first message A, one accepting transcript T0, public proof parameters, and the existing native context. Open would use w to construct T1 under the SAME A but with another challenge, then run public special-soundness extraction to recover sigma. If it worked without exposing a second opening on false or unauthorized hard-TRUE instances, it would be a different cryptographic path from the garbled-label evaluator.

Merely extracting a witness of the disjunction C OR S is not enough: the extracted object could be w. Nor does an ordinary proof of C AND S help, because Build cannot prove that conjunction without w. The actual target is extraction of Build's fixed C witness, with future S evidence controlling generation of the requisite second response.

Grant for diagnosis two ideal special-sound Sigma protocols with same XOR challenge space (a lambda-bit vector); this is deliberately stronger than having a particular implemented hash-only MPC-in-head proof, and does not claim such a composition is automatically QPT secure. Standard OR challenge splitting has

  A = (A_C,A_S),  e = e_C XOR e_S,
  T = (e_C,z_C,e_S,z_S),
  Verify_C(A_C,e_C,z_C)=1, Verify_S(A_S,e_S,z_S)=1.

Build creates the C commitment and response honestly using sigma, and creates the S commitment and response through a chosen-challenge simulator (which does not need w). It can serialize T0. This implements the offline first transcript, conditionally on those component protocols. It does not yet implement Open.

Now even grant the opener the *strong* extra ability to produce a different accepting S response z'_S at e'_S != e_S against exactly A_S using original w. Consider the two possible challenge choices:

- If total e may change, retain (e_C,z_C). Then e'=e_C XOR e'_S differs. Both OR transcripts verify, but the two C challenge-response pairs are identical. Special soundness can extract only via the changed S branch, i.e., w, not sigma. This is an exact counter to using OR extraction as the release algorithm even with perfect transcript delivery in the S branch.
- If total e is fixed (e.g., hash of fixed context and A), then e'_C=e XOR e'_S differs. The opener needs z'_C satisfying Verify_C against the same A_C. This is the missing secret-dependent operation: together with z_C it extracts sigma by hypothesis. Knowing w only helps the S relation and supplies no equation for z'_C in standard OR splitting. The ordinary C simulator chooses its commitment jointly with its challenge; it is not a public response function for a new challenge against a predetermined A_C.

If e is hashed from different challenges or new commitments, either the C pair can remain unchanged (first case) or it still requires a new valid response under the old A_C (second case); replacing A_C itself abandons the fixed-commitment premise of extraction. This is a diagnosis of standard separable OR composition, not an impossibility theorem for all correlated protocols.

## 2. Hash-commit-and-open specialization and proposed repair

Try to avoid relying on conventional Sigma algebra by using a full MPC-in-head transcript with XOR sharing and ordinary salted hash commitments to views. Build runs the C branch of the disjunctive verifier, shares an encoded witness U0=(0,sigma,0...) and commits to each view:

  D_i = H("view",ctx,i,salt_i,canonical(view_i)).

Each view encodes its input share and the local transcript; challenge openings reveal the relevant views. The desired alternative transcript uses U1=(1,0...,w), i.e., switches to the S branch. If the union of opened views is sufficient to reconstruct the original input witness, then it determines U0 (the shares originally committed by Build). In particular an alternative *complete* consistent set of openings reconstructing U1 != U0 under the same vector D would have to change at least one committed view; the two encodings yielding the same D_i are a hash collision. This holds deterministically given both opening tuples, not by rewinding a quantum adversary. We do not claim that arbitrary proof recovery necessarily exposes both complete tuples.

Repair attempt: commit only to a common public anchor and a fixed subset of views, while allowing other views to be generated afresh from any w. A proof of the S branch could then use a different compatible share allocation. But the extracted value is no longer fixed by the common commitment. The following minimal XOR-share calculation makes the extra normalization obligation explicit. Let a fixed common opened share be q; Build privately uses r and t=sigma XOR q XOR r. Publish r as part of a first selective opening (grant the rest of the transcript hides t). An independent S-branch computation can use shares q,r',t' with

  t' = u(w) XOR q XOR r',

where u(w) is the source-branch input projection onto the same-length target component. Its opened t' combined with Build's r gives

  q XOR r XOR t' = u(w) XOR r XOR r'.

The result equals sigma iff r' = r XOR u(w) XOR sigma = t XOR q XOR u(w). The source prover can choose r' arbitrarily for a fresh sharing; the equation requiring this particular r' already contains the unknown t. If r'=r is enforced, the result is just u(w), not sigma; if r' is unconstrained the mixed reconstruction can be arbitrary. In a real MPC-in-head protocol there are further local consistency checks; this calculation isolates a necessary joint-sharing constraint, not an attack on all MPC-in-head soundness. A fixed commitment to t restores the original opening problem, and a proof of knowledge of some compatible fresh t' does not supply the old t.

A common root over only public inputs, salts or random tapes does not in itself enforce equality of all private committed shares. Conversely requiring commitments to actual input shares to remain fixed rules out switching the encoded witness without a collision. A source-dependent equivocation mechanism specifically enabling the necessary alternative opening would be new; ordinary collision-resistant hash commitment cannot provide it as a legal alternate opening to a different bound value. An independently hiding commitment with a trapdoor known only to Build also does not implement public Open. No LWE/group/chameleon-hash assumption, oracle-programming trick, or private evaluator is substituted here.

## 3. Simulation and endpoint obligations

The intended transcript simulator would have to jointly generate the fixed capsule, C/native context and future S-dependent responses, preserving the same C commitment across both transcript challenges. A normal honest-verifier ZK transcript simulator only generates a fresh commitment with its chosen challenge; it gives no cross-challenge shared-commitment correlation. Separately simulating each branch or each transcript changes exactly the equality needed for extraction. The disjunctive proof soundness statement also permits extraction of the source branch rather than the cancellation branch. Thus neither HVZK nor ordinary special soundness proves FALSE full-public secrecy, hard-TRUE arbitrary QPT recovery-to-original-certificate, or accepted native forgery security. No QPT extraction or oracle programming is claimed. Even if those proofs were available, the fixed native endpoint, setup validation, selective openings, related capsules and R225 activation/slot scope still require independent treatment.

## Disposition and precise handoff

Reject ordinary OR challenge substitution and partial-view-anchor repair as implementations. Do not run another fixture with new challenge length, commitment salt, MPC party count, selective opening pattern, or ZK proof wrapper. The exact missing operation in this approach is a public source-witness-dependent response at a different challenge against Build's *fixed cancellation-branch commitment*, while the first response and all native/context correlations are public. It must recover the same frozen capability, not merely extract the witness of an OR statement. Granting this response function without a construction would just rename the release obligation.

A different direction would need a non-separable whole-proof correlation in which the two responses share the original cancellation commitment but the authorized second response is actually computable from the unchanged source evidence without knowing sigma, and whose full-public simulator preserves that joint correlation. Ordinary proof composition cannot be cited as that correlation. This run did not find such a hash-only construction. No changes to original three grounds, LC maturity, source assumptions, R316 coverage-only interpretation or R225 endpoint constraint. No ordinary PR comment or qualifying report.
