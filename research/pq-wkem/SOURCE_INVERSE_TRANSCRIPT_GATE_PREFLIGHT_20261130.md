# Inverse simulated-transcript gate preflight — 2026-11-30

Nonqualifying static candidate/repair. No original WKEM or deployment claim.

## Selection and provenance

PVUGC PR #1 actual start da68033e18000da97479a76a45fb2880ae54f185, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive discussion (R225 included), start commit metadata, and exact-version SOURCE_RESIDUAL_LANGUAGE_GATE_PREFLIGHT_20261130.md (blob 9d89a613c1f8075f70178971e3ccd91e37ccedbc). Re-read unchanged head; this new path was NOT_FOUND (404). First comment-fetch call failed schema validation (repo_full_name required); corrected read succeeded. No external search, new Core reads, agents, code execution or tests. Static equations below.

Missing original operation is offline serialized Build(x_W,sigma_cancel) and public Open(C,w), with every independently qualifying original certificate w for any of the three grounds recovering the same frozen native cancel capability; full-public QPT FALSE and hard-TRUE security, including accepted native forgery. V_x below means the entire original verifier, not a tag inequality or a proof of an easier predicate.

Candidate selection: instead of R289's separately accessible local labels, or the immediately prior exact residual-language graph whose public path search defeats hard-source feasibility, try *inverse simulation of a single fixed complete-witness proof transcript*. The proposed change is to bind the recovery path to an entire committed witness share, not a set of independent label occurrences; no componentwise splicing of proof openings is needed. Specifically investigate whether the coins withheld by a simulated hash-commitment MPC-in-the-head transcript can serve as the common release key when an actual witness arrives. This is an attempted construction using standard secret sharing/commitment operations, not an assumed witness-recoverable simulator. Check completeness and joint distribution before implementing fixtures.

## 1. Explicit fixed-transcript candidate

Encode a source witness canonically as an n-bit string including its length/padding. Let a three-view proof use XOR input sharing w = a XOR b XOR c. Fix the public challenge to reveal views 1 and 2; their public input shares are a,b. A simulator can choose a,b and simulate opened views in an ordinary suitable honest-verifier ZK protocol. This is only a description of the attempted interface, not an assertion that every MPC-in-the-head protocol admits this particular transcript distribution.

For the unopened input share, use a binding, salted, domain-separated commitment

    D = H("view3",ctx,a,b,c_0,rho_0).

A candidate Build chooses c_0,rho_0 (or a complete unopened view containing them), includes D and the simulated opened transcript, and encrypts the frozen capability with XOF("release",ctx,rho_0). The context includes the exact claim and cancel-message bindings. To succeed, Open with any genuine w must reconstruct the third share c(w)=w XOR a XOR b and recover rho_0, checking the same commitment D. This check is intended to be inside the pad-recovery path, not an optional verifier if-check; the candidate still needs an actual inverse-simulation algorithm to recover rho_0. The following completeness check applies even if we generously grant such an algorithm for a matching transcript.

Take two distinct qualifying original encodings w and w'. Then c(w) XOR c(w')=w XOR w' is nonzero. If both opens match D, the committed strings differ in c regardless of their salts, giving a hash collision. Thus a fixed binding commitment to the missing share can support at most one original witness except by breaking binding. Including all MPC wire messages only strengthens this incompatibility. In fact, for the proposed Build choosing c_0 uniformly, a fixed independently supplied valid w matches c_0 with probability exactly 2^(-n). An ideal honest-verifier simulator does not fix this: indistinguishability of its opened transcript says nothing about being able to complete its unopened commitment with *any* genuine witness. A simulated commitment chosen as a random digest rather than by an actual opening leaves Build without the salt with which to encrypt.

This is a failure of the proposed algorithm's every-witness correctness even if local splice attacks are eliminated. The argument uses only the binding property of the particular hash commitment, not a lower bound for every hash-only WE construction. It also does not require any claim that all actual original instances have multiple witnesses; even the single independently unknown witness case has the matching-share problem for uniform setup.

## 2. Repair: remove the witness-dependent coordinate from the frozen commitment

A natural repair is to commit instead to the invariant t=c(w) XOR w=a XOR b, so the same commitment works for every witness. Set

    D'=H("invariant",ctx,t,rho_0),
    E=sigma_cancel XOR XOF("release",ctx,rho_0).

The fixed transcript publishes a,b. Hence t is public before any source evidence appears. The salt rho_0 is sampled independently of all original-source certificates. An honest opener can recompute t with a valid witness, but so can any adversary without one. If the salt is published or derived only from the invariant and public values, the release is unconditional. If it is withheld, the following joint ideal-oracle check shows why the valid witness is not a release aid in this particular repair.

For a diagnostic KEM with uniform independent lambda-bit payload K, replace sigma_cancel by K. Allow arbitrary auxiliary input and source witnesses chosen independently of the fresh salt; the witness can be supplied to the adversary in full, so no witness-search assumption enters this check. Require all other simulated opened-transcript data independent of the salt given public context. Simulate D' and E as independent uniform strings with a fresh ideal domain-separated random oracle. Couple the real experiment by overwriting the two oracle responses at ("invariant",ctx,t,rho_0) and ("release",ctx,rho_0) to D' and K XOR E. In the simulated experiment rho_0 is uniform and independent of the capsule, auxiliary input, witness and oracle. For any one quantum oracle query the expected squared amplitude on the two overwritten points is at most 2/2^lambda. Telescoping query-unitary hybrids and Jensen bound expected final state distance by 2Q sqrt(2/2^lambda) for Q queries. In the simulated experiment K is independent of the complete view, so key recovery succeeds with probability at most 2^(-lambda). Thus the exact invariant repair cannot give overwhelming recovery even to a classical polynomial-time opener possessing a genuine original witness. This is a joint QROM diagnostic for the independent-salt construction, not a concrete SHA claim or a native signature unforgeability theorem. The native checking key may correlate with a frozen signature; the uniform K diagnostic deliberately avoids assuming information-theoretic entropy of a native signature conditional on its checking key.

The same problem is visible without QROM for a publicly derived salt: no witness is needed to evaluate the release hash. In neither variant does adding a separate zero-knowledge proof that V_x(w)=1 change the cryptographic dependency of E. To make proof-dependent hidden salt recovery work, an additional serialized mechanism must make rho_0 computable from every qualifying original witness but not from unrelated proofs, while letting Build know it without any witness. That is precisely the unsupplied release correlation. Do not assert it from proof simulation, proof soundness, or public verification.

## 3. Rerandomization preflight

Allowing a fresh third share after Open sees w solves the affine consistency equation but changes the committed string. Replacing D by an opener-selected D_new breaks its link to the frozen release pad. If D_new is an ordinary salted hash commitment, Open may compute it itself; that alone says nothing about its ability to recover rho_0 from D. Keeping the original D while opening to the new share contradicts binding. A rerandomizable/equivocal commitment verifier that accepts a new opening on proof of V_x(w)=1 could establish proof validity, but verifier acceptance does not calculate the hidden salt. It cannot be substituted for inverse-simulation recovery. No assumption of a special equivocation trapdoor is made here.

## 4. Handoff

Reject before implementation: binding a whole missing proof view avoids the targeted local splice in form but fixes a witness rather than providing every-witness recovery; quotienting the missing share to the obvious invariant destroys source dependence. Standard hash-only commitment binding or honest-verifier ZK simulation does not supply an inverse simulator with a common, witness-recoverable hidden coin. A future candidate should implement that correlation with its complete public simulator, or choose a different release mechanism; do not repeat with a different sharing threshold, salt size, proof transcript length, or more simulated fixtures.

No source validity claim, R316 correction, or R225 endpoint-scope resolution changes here. All three original grounds, native same-message forgery, malicious setup/auxiliary input, sibling-capsule composition, and source authentication remain required. No qualifying result; no ordinary PR comment.
