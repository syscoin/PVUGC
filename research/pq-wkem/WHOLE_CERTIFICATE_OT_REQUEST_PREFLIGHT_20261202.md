# Whole-certificate OT request / offline sender correlation — preflight (2026-12-02)

NONQUALIFYING. Static construction and repair iteration. No executed checker, native signature, new Core source claim, ordinary PR comment, or qualifying missing advance.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, actual start and rechecked head 211abef265f31783b60070dead39319ecf7b57c4, branch research/pq-wkem-validation-20260918. Read actual metadata, recent substantive discussion including R225, head commit filename, RANDOMIZED_REACHABILITY_QUOTIENT_PREFLIGHT_20261202.md (blob d652d964049a0640dbc684b571d85b55461fc622), INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md, SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md, PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md, and GLOBAL_OCCURRENCE_LEDGER_PREFLIGHT_20261202.md at that head. A mistaken first attempt to fetch the commitment note with an extra filename suffix returned 404; corrected read succeeded. Destination checked absent (404). No web, external literature, full PR diff, or other repository actions.

## Selection and explicit change

Missing original operation: a serialized classical-PPT Build_inc(x,S) generated before any future original evidence exists, and public Open_inc(C,w)=S for EVERY qualifying original witness w, with joint full-public arbitrary-QPT recovery and accepted-native-forgery security. S is the one frozen safe cancellation capability. R_x is the unchanged OR of qualified strictly greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest failures: R289 incompatible local-label mixing, R327 interpolation of additive private-coefficient evaluators, and the preceding public quotient's source-selected macro transition. Explicit change: abandon local label selection, private low-degree state evaluation and explicit state graphs. Investigate a *single whole-certificate receiver request* to an offline sender, modeled on a binary correlated-OT pad equation. In the desired construction a genuine original certificate would yield a consistent receiver correlation that enables the same fixed response payload, not merely a choice bit computed by the public verifier. This would avoid the occurrence-mixing attack if the complete request/receiver correlation were actually bound to R_x and the sender response were serialized without revealing its private correlation. Test the offline response algebra itself, including arbitrary queries, before attempting a source compiler. No assumption that hash-only OT, an online sender, base OTs or a secret evaluator solve the problem.

## 1. Concrete candidate: public offline sender response as two functions

Use one binary row of width k, with bitwise XOR and AND. Sender samples private selection vector s, and private q0. Suppose a receiver has two k-bit vectors a,b satisfying

    q0 = a XOR (s AND (a XOR b)).

Equivalently q0 selects a_j or b_j at each coordinate according to s_j. For a choice r in {0,1}, denote r repeated k times by r1, and define the receiver request u=a XOR b XOR r1. The sender's row is

    q(u)=q0 XOR (s AND u)=a XOR r s.

The equality is exact. Receiver knows a, sender knows q(u), and the sender's branch r pad input q(u) XOR r s equals a. Use canonical encodings and a domain-separated hash expansion H to the payload length. The standard-shaped single-row response is

    E_0(u)=M_0 XOR H(ctx,q0 XOR (s AND u)),
    E_1(u)=M_1 XOR H(ctx,q0 XOR (s AND u) XOR s).

This is an algebraic diagnostic, not a claim about the security of any particular interactive OT protocol or the existence of its base correlations from hashes. An online sender can choose M_0=0^ell, M_1=S, and answer only one legitimate request. Our offline Build must instead publish descriptions from which the holder of any future original w can obtain the response, without retaining an online sender. Even grant, optimistically, that the two descriptions are perfectly opaque to inspection but permit public evaluation at arbitrary u. The source compiler is still unimplemented. The intended Open would derive a,b from the *whole* original certificate, choose r=1, obtain E_1(u) and XOR H(ctx,a).

## 2. Full-public attack independent of code inspection

Let J be the all-one vector. For every u,

    s AND (u XOR J) = (s AND u) XOR s.

Consequently E_0(u) XOR E_1(u XOR J)=M_0 XOR M_1 exactly. With public M_0 this gives S with two evaluations, without even knowing a,b,q0,s, inspecting the code, finding an original certificate, or inverting a hash. If one instead shares S as M_0 XOR M_1, the same two responses directly reveal S. This holds on FALSE as well as hard TRUE. It works even if one publishes only an opaque evaluator returning both responses for an arbitrary request. It is the direct consequence of making *both* complementary request evaluations available, not an attack on a conventional single authorized interactive OT. It is distinct from interpolation or a mixed local trace, and no representation of the key is supplied by the attacker. The response-only simulator cannot explain this real recovery event from a zero release oracle on FALSE and an independently secure native baseline. The attack is classical, so it also violates the proposed QPT security. No oracle idealization is necessary for the equality.

## 3. Explicit repair: branch-domain separation and a single output

Repair the complement identity by using H(ctx,r,q) rather than H(ctx,q), or drop E_0 entirely. The identity in section 2 no longer gives S in these variants. Do not extend that attack to independent branch domains. The repaired public envelope for the needed branch can be written

    F(u)=S XOR H(ctx,1,q0 XOR (s AND u) XOR s).

Grant an opaque public evaluation of F solely to test the remaining receiver correctness and binding. This evaluator is NOT constructed. Suppose actual original w must give vectors a(w),b(w) that satisfy the fixed sender correlation, so Open uses u(w)=a(w) XOR b(w) XOR J and H(ctx,1,a(w)).

There are three natural ways to try to instantiate the base correlation:

* Public base vectors chosen during Build: if a,b are publicly supplied, anyone constructs u=a XOR b XOR J and decodes F(u), irrespective of R_x. Computing r from the verifier in an honest program changes nothing. If the same base vectors are hidden, one must explain how an arbitrary later ORIGINAL certificate yields them; independently planted receiver seeds or an online OT sender are excluded.
* Vectors derived from the full original certificate by independent domain-separated public hashes: in the classical random-function idealization, for a fixed original w and fixed s,q0 chosen independently of those two fresh oracle values, the selected vector a(w) XOR (s AND (a(w) XOR b(w))) is uniform. Its probability of matching q0 is 2^-k. This is a correctness calculation for that independent setup, not an adaptive-QPT bound, a claim about correlated oracle programming, or an attack on all possible source compilers. Increasing width worsens correctness; another seed/width sweep is unwarranted. Ordinary source authentication does not enforce this unrelated random correlation.
* Try a public common difference d and set b(w)=a(w) XOR d, so all qualifying certificates use the same request. Then exact sender consistency forces a(w)=q0 XOR (s AND d) for EVERY qualifying original w. This is a single hidden common value. Deriving it from authentic w with no future witness in setup is precisely the unimplemented original release; ordinary independent hashes of different certificates do not satisfy it. Publishing the value for receiver correctness exposes the pad. Forcing the source to include a newly planted preimage changes R_x and is disallowed.

There is still an independent serialization gap even if a valid receiver correlation is granted: F is an expression involving hidden q0,s,S, not an algorithm with a publicly usable secret-free representation. Publishing these constants supplies the pad or the payload directly. Enumerating arbitrary u is exponential in k; publishing only a fixed precomputed request needs the source correlation above. Giving a holder of a genuine certificate a correlated OT request from an online party, or assuming a publicly evaluable secret response function with exactly the desired access condition, imports the missing gate. We have not instantiated a branch-separated function evaluator from independent hash assumptions. The complement attack only rejects the same-domain two-response version; it does not prove the repaired single-response function impossible.

## 4. Exact continuation target

A useful next step in the request direction would be a construction of a *joint* source-conditioned base correlation and serialized response without an online sender: Build outputs the private-dependent public descriptions before w exists; every genuine w yields usable receiver-side information (which may differ between witnesses); arbitrary choices of request and pad inputs cannot recover S, and a full-public simulator uses only public context plus access to the original release relation. The branch-separated correlation must satisfy the above equations on the actual original source, or replace them with a different explicitly justified noninteractive correlation. Standard receiver privacy, security of one interactive OT, secrecy of s alone, and sound proof verification do not supply this simulator. Do not repeat same-domain complementary requests, public receiver seeds, independent witness hashes, or common-difference base vectors. No checker was run because the explicit equations suffice to reject these variants before implementation.

Original source scope remains unchanged: relevant same-anchor exact BTC work, finite authenticated burn refutation rather than missing ordinary Merkle proof, and qualified relevant inconsistent SYS histories or independently authenticated complete tag-fault carrier at actual LC depth. R316 stale-reference coverage only, not an LC failure. R225 explicit slot-global versus activation-specific native endpoint, capsule/graph binding and correctness/DA before irreversible funding, one-honest N-of-N setup/erasure distinct from challenge quorum, malicious source coin retention, auxiliary/checking-key/native-message correlations, siblings/selective openings, native same-message forgery and enforceable timely inclusion remain necessary. No new consensus or deployment claim, generic hash-only impossibility, original Build/Open implementation or full-public QPT theorem.
