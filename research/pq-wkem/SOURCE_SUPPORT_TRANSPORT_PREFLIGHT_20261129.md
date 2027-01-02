# Source-support transport to precommitted point capsules — 2026-11-29

Nonqualifying construction iteration. No completed original-source WKEM.

## Selection and provenance

Read actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start SHA b82858f545b7f3c1de3003d8d30f88dd1c3c5a1b. Read substantive discussion through R225, exact head commit filename, SOURCE_WITNESS_ISOLATION_PREFLIGHT_20261129.md (c3b219de94fe7766a1fac3192441fb7df5e793eb), SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md (65796b993b75d6dbfdbd476eccc1856cdde058f3), and SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md (32fafd908ac3f75ea88d7a7929c4155c541e1344), all at the starting SHA. Rechecked unchanged head, new path absent (404). Static construction analysis; no web/literature, other repository, new Core facts, subagents, executed cryptographic tests or native signatures.

The missing operation is offline hash-only public Build(x,sigma) followed by Open(C,w) for EVERY qualifying original w, yielding the same frozen safe native cancellation capability. The mathematical change from the previous direct isolation preflight is to allow a **many-to-one transport of genuine evidence to one of several programmed points**, not direct opening by each full witness. Thus the previous lower bound of one point per original witness does not apply unchanged. The proposed transport uses authenticated support already carried by the opener, permits deterministic recombination and deletion, and retains the original verifier V with all three OR grounds, actual maturity, claim relevance, source authentication and windows. Test the point-selection algorithm and simulation together before implementing; no new canonical-witness requirement.

## 1. Actual transport interface and conditional construction

Let B be the authenticated public baseline data actually available to both parties. Let A(w) be the finite collection of authenticated source objects carried in a canonical valid witness w. An object here is an entire authenticated datum, including any required opening/provenance, not just a tag bit, unverified header, hash digest or a guessed nonmembership result. Define a candidate witness constructor J(B,S) that accepts a subset S of A(w), reorders and packages the supplied authenticated objects, recomputes deterministic public fields and checks V(x,J(B,S))=1. It may fail. It does not manufacture additional authenticated objects. This is a proposed abstract interface for restricted source transport, not a claim that J is implemented against Core or that any exact branch has a particular minimal certificate.

A specific way to attempt to compute a terminal point from w is:

    S := A(w)
    for a in canonical_order(S):
        if J(B,S minus {a}) returns a valid original certificate:
            S := S minus {a}
    p := J(B,S)

Retain w if normalization fails. Grant that J is a deterministic polynomial-time constructor for the subsets in question and that J(B,A(w)) succeeds (or the algorithm retains w). Under this grant the loop is polynomial in the witness length. It returns a genuine original witness, never a merely locally valid trace. If J is instead implemented by testing all arbitrary ways to package a subset, the grant is not justified; the combinatorial search may be exponential. This preflight does not claim a general implementation of J.

Conditional Build: suppose a builder has points p_1,...,p_m and a proof of the required transport coverage. Sample a common random K and publish records

    id_j = H("point-id",ctx,j,canonical(p_j))
    E_j = K XOR H_lambda("point-wrap",ctx,j,canonical(p_j))
    E = sigma XOR H_len("payload",ctx,K)

where all encodings are unambiguous, hashes are domain-separated, ctx binds the original claim/native message/VK/capsule and E's length is the native signature length. Open from w runs the transport, checks that its output is an original certificate, computes each id_j comparison, unwraps K at a match and recovers E's payload. For diagnosis grant random-oracle domain outputs; do not assert concrete SHA security. The point records cryptographically require the point itself, rather than relying on the ordinary V check after recovery. Build needs the actual p_j bytes. Under the stated coverage grant correctness is exact for each w; collisions in id_j must be handled by verification of the exact expected payload or rejection, not claimed impossible. With multiple points or candidate transports, trying all polynomially many matches and checking the expected native endpoint is sufficient for honest correctness except for the hash collision event. This check is not a security gate.

This is not original Build: both point availability and the coverage proof are missing. In particular the following are separate claims:
(i) given one w, producing a small valid certificate;
(ii) covering every w with polynomially many possible outputs;
(iii) knowing the actual bytes of those outputs at offline setup.
(i) alone proves neither (ii) nor (iii). No future source proof is assumed available at funding.

## 2. Exact transport coverage criterion

To isolate the coverage question, grant the transport even more power: it may use ANY valid certificate derivable by polynomial-time deterministic processing of B and the objects in A(w), including reassembly and recomputed auxiliary fields. It must not perform new mining, forge authenticated bytes, or assume access to another future witness. Denote the subset of valid certificates accessible by a fixed proposed transport family by R(w). Include w itself. The exact necessary coverage condition for a finite set P of programmed genuine points is

    for every w with V(x,w)=1: R(w) intersection P is nonempty.

If R(w) is efficiently enumerable, Open can test all of its points. If not, the existence of the intersection does not supply a polynomial algorithm to find it. This is a hitting-set problem on accessible points, not the earlier direct single-point count. For example, an arbitrary number of encodings of the same authenticated source evidence could all normalize to one point. That removes the earlier counting bound for those encodings without weakening the verifier.

There is also a useful disjoint-support diagnostic. Suppose a collection w_1,...,w_k has pairwise disjoint R(w_i). Then one programmed point can cover at most one of these witnesses; any full-coverage P has size at least k. If capsule generation is randomized and transport succeeds for each w_i with probability at least 1-epsilon, sum the indicators of coverage over these k inputs: E[|P|] >= k(1-epsilon). No independence assumptions are needed. This is a condition on actually accessible sets, not an assertion that they are disjoint for all real histories. An equivalent deterministic obstruction for a restricted support-preserving transport is that if every legitimate terminal point must contain an authenticated object outside B, and the accessible authenticated-object closures of the k inputs intersect pairwise only inside B, no terminal point can cover two of them. The closure must include publicly derivable objects; mere inequality of raw witness byte lists is not sufficient. This diagnostic uses neither new consensus claims nor a fabricated family counted as actual admissible histories.

One cannot infer a polynomial hitting set from the fact that the original verifier has three OR branches. A branch identifier describes the type of evidence, not the bytes of an authenticated certificate. Conversely, if a proof actually exhibited a small efficiently accessible set of terminal points, the bound would allow it. No lower bound on arbitrary witness transport or general WKEM follows here.

## 3. Repair attempt: allow witness unions and use a shared terminal record

Consider a public transport that takes unions of supports whenever they contain compatible authenticated predecessor paths, and then applies J. Such union can produce a new genuine witness not accessible from a single input. It could shrink the hitting set if Open were supplied multiple certificates. But the original completeness requirement is Open(C,w) for each individual qualifying w; it cannot assume a second witness from a different observer, a later publication, or an online source. The operation J on a union containing unavailable evidence is not executable from one w. A union restricted to publicly available B and the same input's evidence remains within the accessible set above.

An alternative is to program a point that is just the shared baseline rather than a complete qualifying certificate, and let a valid witness enable transport to it. If the point bytes are public or can be computed solely from B, an attacker directly computes the wrap pad and opens E_j; no V check in ordinary Open prevents this. If the point includes hidden random setup material, it is no longer obtained by deterministic recombination of authenticated public data and the opener's supplied evidence alone. The construction must now specify how the original evidence recovers that hidden material, which is precisely the missing source-dependent operation. If the terminal record is allowed to be a noncertificate, an independent reduction from recovery of that point to a qualifying ORIGINAL certificate is also needed. It is not provided by access to a public baseline or by a proof that the point record was honestly generated.

This rules out the proposed repair using the common public anchor and shows why merely giving the opener more normalization or overlap choices does not address offline point programming. It does not impose a common preimage on the original relation.

## 4. Full-public proof status and handoff

Even granting a hidden terminal point set and exact coverage, the hash-only capsule above would require a joint QROM treatment of the point-id/wrap queries, native signature and context correlations, related capsules, source retention and selective openings. Uniform independent hidden-point search is not the source distribution. If the point is a valid original certificate, a *supplied* recovered point trivially passes V, but arbitrary key recovery or native forgery need not supply the point. A proof would need to obtain an actual qualifying certificate or justified independent break from arbitrary QPT recovery, without a volunteered query log or representation. No such joint proof is established. If a builder already has a qualifying point, release by that point is intended; this does not permit a setup to demand such future source evidence as an input or require it to remain secret in order to simulate FALSE or hard-TRUE.

Disposition: transport is a genuine change to direct isolation, but support-only minimization does not implement an offline program for the original unknown source evidence. The precise next operation is an efficient original-evidence transport into a *builder-serializable* hidden point family, with complete coverage and arbitrary recovery reduction; simply invoking a canonicalization, matching/hitting-set solver, second witness, or secret terminal-point evaluator does not do this. Do not spend subsequent iterations on subset ordering, greedy variants, number of point slots, or toy support-set simulations unless a new original-dependent point programming mechanism is supplied. The conditional point construction does not qualify as the missing advance.

No changes to the source relation, R316 coverage-only interpretation, R225 slot/native binding, native endpoint, setup/erasure, or malicious setup obligations. No ordinary PR comment or deployment claim.
