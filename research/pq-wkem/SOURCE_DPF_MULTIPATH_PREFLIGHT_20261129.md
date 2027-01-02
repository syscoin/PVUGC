# Nonlinear two-seed multipath release preflight — 2026-11-29 UTC

Nonqualifying static construction/repair iteration. No ORIGINAL-source WKEM.

## Selection and provenance

Read actual syscoin/PVUGC PR #1 metadata (open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start SHA 021479d212088d00ab1ce663efa05b7c95c51e37); recent substantive comments through R225; exact head commit filename; SOURCE_IRREVERSIBLE_BRANCHING_PREFLIGHT_20261129.md (blob d94f1487801d41243107852e35ac9a47ceea4358) and SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md at that SHA. Rechecked unchanged head and new path absent (404). No web/literature, other repo access, new Core facts, agent work, native signature generation or executed cryptographic tests. Static derivation only.

Missing operation: public serialized source-dependent evaluation that releases the same frozen safe native cancellation capability for every original qualifying witness, with full-public FALSE and hard-TRUE security. Keep the full V(x,w), including all three OR grounds, source authentication, claim relevance, maturity, window/deadline, and replay/reset unchanged.

Mathematical change: test a nonlinear two-seed PRG tree with correction words and XOR output (distributed-point-function style), where two simultaneous state trajectories carry the entire path and rejecting trajectories coalesce. Unlike the preceding affine branching candidate, public reachable states are not linearly closed and its forward basis search does not apply. Unlike separable proof transcripts, there is no extraction from independently generated commitments. Do not grant private transition evaluation: both seed trajectories and every correction word must be serialized. The attempted repair for arbitrary accepting paths is a witness-bound final hash plus shared correction table rather than a separate local source label. Test its exact common-output equation before implementing a source compiler.

## 1. Explicit candidate

Use domain-separated random-oracle calls as a diagnostic hash/PRG model, not a claim about concrete SHA. Let m be the padded frozen signature length (or a lambda-bit independent wrapping key, in which case encrypt the same native signature under that key). Build proposes to publish two initial seeds, two initial bits, per-layer corrections, and a final correction table W[1..K], K polynomial. For each bit of the canonically encoded original witness, the public evaluator advances BOTH states (s_b,t_b), b=0,1. A typical transition is

    (r_b,u_b) = Expand(H("expand",ctx,i,a,s_b))
    s'_b = r_b XOR (t_b * CWseed[i,a])
    t'_b = u_b XOR (t_b * CWbit[i,a]).

Here a is the next witness choice, and multiplication by the control bit is either zero or the specified word. Longer alphabets and arbitrary nonlinear public transitions can be granted. Each invalid prefix intended to be killed has identical states after correction; equality then persists under subsequent identical choices. For an accepted witness, terminal control bits are different. The intended output is

    J(w) = public selector in {1,...,K}
    z_b(w) = H_m("final",ctx,canonical(w),s_b(w))
    y_b(w) = z_b(w) XOR (t_b(w) * W[J(w)])
    Open(C,w) = y_0(w) XOR y_1(w).

The final H_m is an m-bit random oracle (or independent output expansion modeled as such for this preflight). Context is fixed per capsule. The full canonical witness in the final hash prevents replaying the same final seed pair on a different original evidence encoding. A digest of that encoding could replace it only with a separate binding analysis. This is the candidate's attempted source binding, not a claim the final hash enforces V. If states and control bits coalesce on invalid paths, output is zero even with the witness-bound hash. The builder must implement legal future state paths from the unchanged verifier; grant that hard part temporarily to test the finalization independently. Both seed shares and control bits are public intermediate values, not independent secret parties.

For a single programmed point, the usual algebra is plausible: at a prefix where control bits differ, making the losing child coalesce requires a seed correction equal to the raw XOR of that child's two seeds. One can compute it if Build knows the programmed path. At any layer and branch where two distinct live prefixes must both lose, the shared correction must equal BOTH raw seed XORs. Distinct unordered pairs of oracle inputs almost never have the same XOR under independent random expansion. Allowing separate corrections per prefix would fix this equation, but Build must then actually provide the prefix-dependent corrections, with polynomial total size. Do not assume the original verifier is a sparse trie of polynomially many accepted paths. Nor is this local obstruction needed for the following finalization check: grant perfectly correct transitions, including arbitrary nonlinear transitions and active-state merging.

## 2. Common-output equation with a full witness-bound finalizer

For every accepted w the final control bits differ, so

    sigma = H_m("final",ctx,w,s_0(w))
            XOR H_m("final",ctx,w,s_1(w)) XOR W[J(w)].

This equation is required even if Build knows several accepted witnesses (the real builder need not know any). Consider two distinct accepted canonical witnesses w,w' whose selector is the same. If both terminal seed pairs are nondegenerate (s_0 != s_1), then the four final oracle inputs are distinct by the witness domain separation. Hence correctness of both requires XOR of four distinct oracle outputs to be zero. It is not enough to reuse the same final seed pair across both witnesses: the witness argument makes the final inputs different.

Exact adaptive classical ROM estimate: across q distinct final-oracle queries by Build and a collection of honest Opens, the probability that ANY four distinct queried outputs XOR to zero is at most binomial(q,4)/2^m. Order queries by their first occurrence. At the last query in any selected quadruple, its output is independent uniform conditional on the prior transcript, even when the query input was adaptively chosen from it. Sum over the possible index quadruples. This bounds selection of the correction word, terminal seeds, selector and queried witnesses after earlier observations; it is not just a fixed-pair probability. It does not use classical extraction against a QPT adversary. It is an honest-classical completeness bound in an idealized oracle model. Include all final oracle calls in q, even those made by an auxiliary witness sampler, and do not grant uncharged correlated oracle advice. For independently fixed witness inputs, no witness-sampling queries are needed.

If K+1 distinct qualifying witnesses are available for this statement, execute the honest evaluator on those witnesses (polynomial number since K is polynomial). Either a degenerate terminal pair occurs, or two nondegenerate pairs share a table slot. For all K+1 openings to be correct the latter case entails the event just bounded. In the degenerate case sigma = W[J(w)] is literally one of the polynomially many public words. In the direct signature variant the public native message and VK let anyone try all words as candidate signatures; in the wrapping-key variant try all words to unwrap and verify. If a different signature on the same message also verifies, that is already an accepted-native-capability case, not a security escape. For a statement with many valid witnesses, high simultaneous correctness therefore forces either this public enumeration of the frozen capability or the rare oracle relation, under the stated model. If per-witness correctness error is negligible, a union bound over the polynomial collection gives high simultaneous correctness. This argument is conditional on the existence of K+1 qualifying distinct witness encodings; it is not a claim about every original bridge statement or deployed consensus. In particular do not add artificial irrelevant padding to manufacture a witness count. The case K=1 already requires only two distinct actual witnesses.

Neither classical adaptive oracle selection nor larger polynomial table size fixes arbitrary-witness completeness for this exact candidate. A full table indexed by future accepted paths may have exponential size and is not the requested Build.

## 3. Repair attempts and exact missing operation

A. Replace the finite W table with an exponentially indexed correction generated by a public hash/PRF seed k:

    W(w) = H_m("correction",ctx,k,w).

Grant a different fixed domain than the final hashes. For distinct accepted witnesses with nondegenerate terminal pairs the two required common-output equations now imply XOR of SIX distinct oracle outputs is zero. The same last-fresh-query argument gives binomial(q,6)/2^m for a classical polynomial execution, counting both domains. No witness collision or fixed-seed assumption is needed. If both pairs are degenerate, equality is instead a two-output XOR zero event; if only one is degenerate, a four-output event. Their union is bounded by [binomial(q,2)+binomial(q,4)+binomial(q,6)]/2^m. This makes public independent hash-derived corrections a failed repair, even though there is no table-slot collision. It is NOT a bound for arbitrary correlated correction functions or keyed PRFs with an adversarially chosen key (the displayed ideal-oracle formula is the one analyzed).

B. Remove w from the final hash and force all accepted paths to reach a common unordered terminal seed pair. The four-distinct-input argument no longer applies. The candidate would now need a compact nonlinear public transition system that coalesces ALL valid original paths to an unrecoverable shared pair, while no invalid path reaches it. The ordinary single-point correction construction only supplies words from a known live path. Publicly providing the common pair, or a public transition at a claimed accept state that can be injected without the rest of the source trace, would expose sigma immediately. Those are diagnostics of particular attempted implementations, not a proof that every such nonlinear transition system fails. Removing witness binding from the hash is not itself a demonstrated attack when the state pair is genuinely reachable only through a legal path. This variant remains unconstructed, and the affine basis attack must not be asserted for nonlinear states.

C. Instead allow a genuinely correlated public correction W(C,w,s_0,s_1,t_0,t_1) that is not an independently sampled hash. The exact requirement at all accepted terminal paths is

    W(C,w,...) = sigma XOR z_0(w) XOR z_1(w).

Writing this function as a black-box evaluator, programming the random oracle on unknown future original inputs, or invoking distributed function secret sharing for arbitrary circuits without specifying public serialization and security simply assumes the missing operation. In ordinary function secret sharing, hiding one party's key does not establish security when both keys and all corrections are public. A simulator must reproduce the JOINT two trajectories and correction distribution with source commitments, public native VK/message, related capsules, auxiliary inputs and selective openings; separate PRG security for individual seeds does not imply this. No such correlated correction implementation/simulator was obtained.

## Disposition

Reject the explicit witness-bound finite correction table and independent-hash correction repair before implementation. Do not spend another run on increasing seed length, correction table size, tree depth, or a synthetic source fixture for these equations. The next nontrivial operation in this direction is a nonlinear source-selective common terminal seed pair without a public shortcut, or a compact correlated correction computed from original evidence with an actual joint full-public simulator. The ordinary one-point construction does not supply either. The preflight is neither a general impossibility theorem for hash-only scoped WKEM nor a QROM recovery reduction; it is a restricted honest-completeness obstruction and public enumeration case for an exact proposed serialization. No source predicate, maturity, R316 coverage-only status, R225 slot/activation constraint, or original endpoint/erasure assumptions changed. No qualifying missing advance, ordinary PR comment or production claim.
