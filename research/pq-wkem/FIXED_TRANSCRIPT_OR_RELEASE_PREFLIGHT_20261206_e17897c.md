# Fixed-transcript OR proof release preflight

Research only; 2026-12-06 UTC (2026-12-05 local). No qualifying missing advance.

## Selection and continuity

Read syscoin/PVUGC PR #1 metadata and its latest returned substantive comments (R176, R177, R225). Actual starting head e17897c1ed8e680ab3e6d708bc5e8d649a2047fe, open/draft/unmerged, head repo syscoin/PVUGC, research/pq-wkem-validation-20260918. Read the exact single-head file READ_ONCE_COMMITMENT_FINGERPRINT_PREFLIGHT_20261206_b0b7e77.md, blob f893089a43d9a30b8dc4d70508e6d8005a823676. No entire PR diff was inspected, no archive reconstruction, no external literature/web or Core source claim. One fetch argument schema mistake (repo_full_name instead of repository_full_name) was corrected before the successful read. Refreshed PR head unchanged; new note path returned 404.

Missing operation: Build(x_W,S) before unknown qualifying original evidence; public Open(C,w) for ALL qualifying original certificates returns the SAME frozen safe native cancellation capability S. Preserve exact three independent OR grounds, R316 maturity/ancestry correction, R225 endpoint scope and all claim/context binding. The proposed mathematical change is to replace locally released wire labels (R289 splice, R303 independent labels only) and explicit/approximate streaming-state enumeration with a *single common first-message proof transcript*. A second accepting transcript for exactly the same first message could invoke special soundness without an adversarial representation, if public Open could construct it from original evidence. Binding the whole first message makes independent local transcript splicing invalid in principle. This is a different attempted route, not a coefficient/basis, fingerprint-range, or hash placement variant.

## 1. Candidate derivation

Let A be the exact original certificate relation, including all contextual admission and the three grounds. Let B be a knowledge relation for the particular frozen S; for illustration B(y,S)=[H(domain || context || S)=y] with canonical fixed-length S and binding to the native VK/message. This illustrative relation alone does NOT establish high entropy, forgery equivalence, malicious setup, or QPT security. Let Pi_A and Pi_B be hypothetical classical three-message public-coin proof systems with equal additive challenge group G, efficient honest-verifier transcript simulators, completeness, and a deterministic two-transcript special-soundness extractor for each respective relation. These properties are granted temporarily to test the algebraic interface, NOT assumed to instantiate generic NP hash-only proof systems with all desired quantum properties.

The ordinary OR transcript consists of

  (a_A, a_B, e_A, e_B, z_A, z_B)
  e_A + e_B = E
  Verify_A(a_A,e_A,z_A)=1
  Verify_B(a_B,e_B,z_B)=1.

Build knows S but not necessarily an A witness. Simulate the A transcript at chosen e_A; produce an honest first message a_B with fresh prover state, choose E and compute e_B=E-e_A, answer using S. Serialize the accepting transcript C and erase B prover state. In the special-soundness experiment, if one could obtain a second accepting B transcript (a_B,e'_B,z'_B) with e'_B != e_B, then Ext_B on these two public transcripts yields a B witness. If B has a unique or computationally binding S, this is the desired S up to the relevant binding notion. This part is a deterministic classical extractor call, not rewinding a QPT adversary. It would be attractive to arrange for the original witness to permit a branch switch yielding exactly this second B transcript.

The branch switch does NOT follow from ordinary OR proof completeness or witness indistinguishability. Suppose even that a source holder can answer a different challenge e'_A at the fixed a_A. There are two cases:

* Keep E fixed. Necessarily e'_B=E-e'_A differs from e_B. The source holder must ALREADY produce a new accepted B response at the fixed a_B. Neither the A witness nor ordinary OR proof supplies such a response.
* Change E to E'=e'_A+e_B, keep B response fixed. This is the branch-switch operation that requires no new B response, but the B challenge has not changed. Two such transcripts do not satisfy Ext_B's premises. If A special soundness applies, they extract only a source witness.

Moreover, knowledge of w for A normally lets a prover generate its OWN a'_A, not answer a new challenge for a_A produced by an independent simulator. Distinct first messages cannot be substituted into special soundness. Fiat-Shamir only changes the derivation of E; it cannot generate the missing B response. The same argument holds for a conjunction of multiple simulated A transcripts if each B first message is held fixed.

## 2. Repair attempt: commitment-addressed views rather than independently derived wire labels

Try to implement the common-first-message constraint via hash commitments to all views of a proof of A OR B (e.g. a classical MPC-in-the-head style proof, without assuming an actual compiler). At Build, fix views v_i and randomness r_i, publish c_i=H(domain || context || i || encode(v_i,r_i)), and publish the openings for a chosen challenge subset I. A challenge switch should expose enough NEW openings to invoke extraction of the B witness. The mathematical timing change is that commitments are fixed before the later source witness exists; no independently supplied labels are accepted, and the source witness cannot choose a new transcript root after obtaining a release fragment.

For a later source witness, the source prover may construct different views v'_i (of an execution with the A branch true). But if they differ from the fixed setup views, any successful opening of the same c_i with distinct canonical bytes is a hash collision. If they do not differ, the needed newly exposed view bytes are setup-generated preimages, not functions supplied by generic A-proof completeness. The original witness may describe an authenticated later fork or burn refutation not known to Build; there is no general identity relating its bytes to these setup views. Publishing all view openings instead grants the adversary the same extraction path as Open. Publishing one separately simulated transcript per challenge with fresh commitments removes the common-first-message extraction premise.

More generally, for ANY finite family of fixed first messages, a public branch switch without a new B response at one of those messages cannot be turned into special-soundness extraction of S merely by selecting a pair of transcripts with different global challenges. To be useful it must supply a new accepting response for the *same B first message*.

An attempted public response translation T(C,w) can be made explicit as the equation

  Verify_B(a_B, e_B + Delta, T(C,w,Delta)) = 1,   Delta != 0.

For honest correctness Delta may depend on the source proof. If T is constructed so that every qualifying original witness gives a response satisfying this equation, then Ext_B(C,T) is already an original witness release algorithm for S. This is not an independent primitive assumption we can grant. If T only takes a publicly accepting *boolean* for A, an attacker can invoke the translation directly with TRUE (or fabricate the corresponding local labels); if T checks A in honest code but includes a publicly accessible raw B-response generator, the same bypass applies. The entire public implementation of T has to enforce the A relation cryptographically. A public affine B-response rule z_B(e)=u+e*S over a field, for instance, would give S from two points without any A evidence. Releasing the slope or a usable offset only when A holds simply restates the original gate. No algebraic/group/lattice fallback is authorized.

This is the precise repair target from this direction: a hash-only, serialized, publicly evaluable *cross-response correlation* that takes the ORIGINAL w (not a trusted verification flag, proof of an easier relation, or private evaluator) and returns a new valid B response at the fixed first message. It must not permit such a response on FALSE or arbitrary unauthorized hard-TRUE public input. No such correlation was constructed. A construction would still need independent QPT soundness/recovery reduction for arbitrary S recovery or native forgery (not only an adversary that volunteers a second transcript), joint simulation with native public keys and related capsules, correct source-dependent correlations, malicious-setup correctness, and R225-safe endpoint binding. In particular, special soundness for a supplied transcript is not the required full-public extraction theorem.

## 3. Decision

Reject before implementing a proof compiler: the proposed first-message binding eliminates local mixed-commitment splicing but prevents ordinary future source proofs from answering the setup-fixed challenge; the cross-response operation is not provided by transcript simulation, OR proof completeness, commitment binding, or public Fiat-Shamir. A larger view fixture, challenge count, repeated simulated transcript, or generic proof verifier will not supply it. Do not run those experiments under the current selection rule.

No code/checker, source/native test, QPT experiment, or external agent was invoked for this static derivation. No full-public simulator, actual Build/Open satisfying the original release, or source-specific impossibility theorem. Keep source authenticity, every-witness release, claim-prefix versus later-fork policy, correct LC maturity, arbitrary public auxiliary/multi-capsule attackers, malicious setup, and the exact native cancellation message requirements intact. No ordinary PR comment, no production change, no notification-worthy advance.
