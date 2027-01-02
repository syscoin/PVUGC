# Source-transcript challenge transfer — 2026-12-22 (nonqualifying preflight)

## Selection, scope and provenance

Actual PVUGC PR #1 start a64e16e7722c4d795658d1c40d763a72d6cd1711, open, draft, unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion tail (R153/R176/R177/R225), exact head commit filename and its authenticated-preprocessing note (blob f7d337f17beb33aa2efe3a75e41eb2d8ed0c6bf8). Narrow repository commit-message searches for "special soundness", "challenge switching" and "Stern" returned no hits; this does not establish novelty. Head rechecked and destination absent at the start SHA (NOT_FOUND/404). No external web or literature, source code claims, full PR diff, agents or executed test fixtures. The derivation is symbolic. No notification or ordinary PR comment.

Missing original operation: Build before unknown future original certificates exist; any qualifying original certificate must compute a second, compatible release transcript whose extraction gives the SAME safe native capability, without publishing an unconditional extractor input. Proposed mathematical change: use special-soundness extraction on a fixed first message instead of summing local labels, additive coefficients or publishing virtual MPC shares. Investigate whether OR-proof challenge transfer plus a common authenticated source anchor can couple the two branches while retaining an ordinary hash-commitment-based transcript simulator. This avoids the form of the R289 local-label splice and R327 affine evaluator; it is not a claim of security. Evaluate at mathematical preflight before building a circuit.

## 1. Stronger-than-needed classical interface granted for the test

Let B be the entire original challenge relation R_x(w) (all three independently sufficient branches, authentic/relevant source, maturity/window etc.; no replacement relation). Let A(s) check the frozen native capability for the exact context. For the exact-signature recovery version, also fix a binding hash d=H("capability",ctx,sigma) in A. For this preflight grant suitable three-message public-coin protocols for both relations, even though neither protocol is implemented here. Write their messages (t_i,e_i,z_i), with verification V_i(t_i,e_i,z_i). A special-soundness extractor Ext_i accepts two valid transcripts with the same t_i and distinct e_i. Grant ordinary honest-verifier simulation Sim_i(e_i) that outputs (t_i,z_i) for a designated challenge. No quantum rewinding or extraction inference is made. If extraction gives a different accepted native signature rather than the committed one, it is a different target; same-message EUF does not solve that issue.

Use an additive challenge group G of order at least two, for example bitstrings under XOR (not a cryptographic discrete-log group). This addition is only for composing proof challenges, not a secret-bearing polynomial evaluator. The candidate construction attempts to turn a standard OR transcript into a ciphertext:

Build(x,sigma):
1. Choose the genuine A first message t_A using sigma and private randomness.
2. Choose e_B and simulate B at e_B, obtaining (t_B,z_B).
3. Choose a public challenge E and set e_A=E-e_B. Compute the genuine response z_A.
4. Serialize C0=(ctx,t_A,t_B,E,e_A,e_B,z_A,z_B), together with native VK/message and the exact source statement. Erase A private coins and sigma after the required setup checks.
Open(C0,w):
1. Attempt to switch the B transcript to a different challenge e_B' using the qualifying original witness w, retaining t_B.
2. Transfer the challenge difference into A to obtain a second accepting A transcript (same t_A, e_A'=E-e_B' != e_A).
3. Return Ext_A(t_A,e_A,z_A,e_A',z_A').

This is a real serialized transcript in steps 1–4 assuming the granted proof interfaces. Step 2 of Open is the crucial unimplemented operation, not a call to an available extractor. The hoped-for advantage is that a single first message fixes the entire execution; incompatible partial source transcripts should not give a second valid transcript for that same first message. The following checks test whether that binding also supplies a usable native response.

## 2. Challenge transfer does not transfer prover state

Even granting a stronger source interface Switch_B(t_B,e_B,z_B,w,e_B') -> z_B' (not justified by simulation or special soundness), the old A response z_A only verifies at e_A. At fixed E the equation for the changed challenge is
    e_A' = e_A + e_B - e_B'.
This determines e_A', not z_A'. Verification of the new B response gives no algorithm for the new A response. Using the original A response and changing the global challenge to E'=e_A+e_B' gives two valid OR transcripts with the same first messages, but extraction is on B (the changed branch), not A. Keeping E fixed requires a native response for a distinct challenge; the first message, old response and native VK are already public. If one can publicly generate such a response without B-dependent secret material, extraction is publicly available without a source certificate.

Therefore the OR transcript alone does not implement step 2. A proof of knowledge for A OR B only promises a witness to one branch; when B is known it is entirely consistent to extract B. Replacing the OR extractor by an extractor claimed to always output A is not an ordinary special-soundness theorem.

## 3. Repair attempt: fixed-anchor source commitment and linked response

Try to make Switch_B feasible without source-specific setup by taking the common claim/source anchor as the B first message. Grant that any fully authenticated qualifying original certificate w can generate a response for every e_B to this common first message. This is deliberately generous: it need not imply that the original anchor commits to a unique full future witness. It must not equate a later fork with a hash collision or reduce LC depth to tag lag.

Build can compute and retain one further A response z_A* at a chosen e_A* != e_A, then encode only that response instead of allowing arbitrary switching. Let e_B*=E-e_A*. Candidate serialized extension:
    P = z_A* XOR Expand(ctx,t_A,t_B,e_A*,K)
    C = (C0,e_A*,P)
where K is a uniform key and Expand is domain-separated. Open computes a valid B response at e_B*, uses it to recover K (or the exact pad), then extracts sigma with z_A,z_A*. This removes the need to generate a fresh A response and needs only one fixed challenge transfer. Build is polynomial and requires no future source. It remains to realize the actual equation
    ReleasePad(C0,e_A*,w,z_B*(w)) = Expand(ctx,t_A,t_B,e_A*,K)
for every original w, with full-public FALSE and hard-TRUE security.

The simplest linked response is to set K = H(ctx,t_B,e_B*,z_B*) during Build, using a simulated B response at e_B*. This changes the setup: the simulated response is not guaranteed to have the same t_B as the original public B transcript. More fundamentally, ordinary honest-verifier simulation for each challenge separately says nothing about joint simulation conditional on a fixed first message and a previously published transcript. If the simulated pair exists at the same t_B and distinct challenge, the two B transcripts themselves are an extractor input: on a FALSE x this contradicts ordinary special soundness unless the simulator has already violated its premise. Build must run even on FALSE instances. Setting the two challenges equal avoids that contradiction but gives no distinct A response. Publishing the simulated B response to enable decryption trivially discloses K. Keeping it private and hoping genuine B responses produce its same hash pad is not a correctness equation: a common anchor admits many different original certificates/responses. Under a QROM idealization, two distinct framed response strings have independent random-oracle values, except negligible collisions, not a common predetermined value. This observation about the direct hash-pad candidate is not a concrete-SHA proof.

A second linked variant uses K chosen independently by Build and a public masked correction for each admissible source response. For response z let
    correction(z)=Expand(ctx,t_A,t_B,e_A*,K) XOR Expand(ctx,t_B,e_B*,z).
If the public rule generates correction(z) for arbitrary z, its XOR with the public second term reveals the pad on arbitrary z, and the resulting two native transcripts extract on FALSE as well. An honest-code V_B check around this rule does not change the full-public view. If correction is only available for authentic z, the missing ReleasePad equation has simply been reinstated. An explicit correction table over all qualifying original responses is not established polynomial and may require predicting future certificates. Replacing B by a proof with a uniquely computable public response independent of the witness would not solve the problem either, since the response must be hard to compute on hard-TRUE instances; existence of that response mechanism is not implied by standard proof verification.

For hash-commitment-based first messages, an additional practical restriction arises before challenge transfer: a simulation may choose commitments opening only the challenged coordinates of a randomized encoded witness; knowing some original witness later does not give the salts/values opening those fixed commitments. Opening the same commitment to different values would require a binding failure. This is distinct from the common-anchor variant, where we explicitly granted switchability and still could not obtain a native response. Neither restriction is a universal impossibility result for source-specific computational hash release.

## 4. Joint simulator obligation and disposition

Even classical FALSE security for the repaired capsule requires simulating the encrypted z_A* jointly with the genuine z_A and all checking keys, without making both native responses public. A normal OR transcript simulator only simulates C0 in its specified proof model; it neither implements ReleasePad nor supplies a hybrid for the masked second response. On hard-TRUE x, arbitrary QPT recovery need not produce any transcript at all; special soundness of two supplied accepting transcripts cannot be invoked on such an adversary's output. Thus no classical-to-quantum extraction lift, independent-label argument, or auxiliary/sibling-capsule theorem follows.

Reject this particular challenge-transfer construction at preflight. Do not implement fixtures for the known unconditional-pad or isolated-HVZK variants. The next mathematical carrier must implement ReleasePad or an alternative source-dependent common release without assuming switchable hidden native response generation; proof extractors are useful only after an actual source-dependent release is constructed. Retain R316's actual authenticated ancestry/maturity interpretation and R225's slot-global versus activation-specific native scope. All three original OR branches, N-of-N setup vs one observer, malicious-setup correctness/DA, native binding, and inclusion assumptions remain unchanged. No new Core claims, native signing, test results, generic impossibility theorem, or completed WKEM. Preservation is not progress.
