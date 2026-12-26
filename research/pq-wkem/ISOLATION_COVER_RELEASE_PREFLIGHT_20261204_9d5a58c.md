# Witness-isolation cover release preflight — 2026-12-04

NONQUALIFYING. This is a construction-selection/repair attempt, not an ORIGINAL-source WKEM, a source-consensus finding, or an impossibility theorem for hash-only WE.

## Continuity and selection

PVUGC PR #1 open/draft/unmerged, actual branch research/pq-wkem-validation-20260918, start 9d5a58c117f0a28ca24ff6a574a130ec7bbb3ca8. Read metadata, recent substantive comments R122A/R153/R176/R177/R225, head commit changed filename, exact JOIN_SEPARATOR_RELEASE_PREFLIGHT_20261204_a0fe829.md (blob 0a54a8a9f93261f01a580ea04b6ecfbe2dfea22c), and its predecessor RESIDUAL_STATE_RELEASE_PREFLIGHT_20261204.md at a0fe8296854f7d9a91256cd590dd6582fc6c903c. Narrow searches "isolation", "Valiant", "unique witness", "isolating" returned no matches; not evidence of archive-wide novelty. Re-read PR head, unchanged; proposed new note path absent (404). No external web, Core read, agent, production change, or new claim about #609.

Missing ORIGINAL operation: classical practical Build(x,S) before future qualified original evidence exists, public Open(C,w)=S for every qualifying w, same precommitted native cancellation capability S, with full-public joint QPT simulator and arbitrary recovery/accepted forgery reduction. Preserve all three OR grounds and original admission, relevance, maturity, work, burn and endpoint bindings.

Mathematical change selected before implementation: isolate *complete* original witnesses using an affine-hash partition, instead of independently encrypting occurrence labels or enumerating complete verifier states. Try to turn a hypothetical isolated-witness gate into an all-witness gate through a common outer capability key. Unlike R289 independent occurrence selection, an actual full-witness unique slice cannot contain two incompatible satisfying traces of the same slice (assuming deterministic uniquely framed verifier trace). This does NOT prove that even its single-slice implementation resists fabricated partial traces. The proposed change targets cross-witness mixing only; the single-slice gate is independently unconstructed. Investigate whether the public all-witness lift can be made compact before spending work on it. Reject any known splice variant unchanged.

## Candidate positive lifting and exact interface

Let W_x be the set of distinct injectively framed accepted ORIGINAL certificates, length L after checked padding. Let V_x(w) be the full existing deterministic verifier, including all three independently sufficient branch selectors, not a weakened relation. Let h_i be a public affine map from F_2^L to F_2^{k_i}; let b_i be a public bucket. Define W_i={w: V_x(w)=1 and h_i(w)=b_i}. Require |W_i|<=r, initially r=1. No assumption that setup can decide this predicate.

The proposed inner interface IBuild(x,h_i,b_i,K), IOpen(C_i,w) would return a common uniform lambda-bit K from any original witness in W_i, hiding K jointly on false and unauthorized hard-true slices. In particular a fabricated trace or mere guessed bucket identifier would not suffice. This is a conditional interface, NOT an independently justified primitive or a construction of the missing operation. The attempted lift is:

    K <- uniform {0,1}^lambda
    C_i = IBuild(x,h_i,b_i,K; rho_i, ctx_i)
    Y = S XOR XOF("isolation-capability",ctx,K,len(S))
    C = (ctx,Y,[(h_i,b_i,C_i)]_i)

The canonical framed ctx binds claim, outpoint, amount, recipient, authorization/replay, source commitment, protocol and chain, BTC anchor/window, deadline/reset, LC policy, exact native cancel message/VK and unique capsule ID. ctx_i additionally binds the slice. Open derives slice membership from actual w and runs IOpen for a matching bucket. It uses K to unmask Y. This would give identical S for every w covered by a slice, regardless of witness or branch. The slice check has to be cryptographically embedded in IOpen, not trusted wrapper code. Distinct rho_i do not establish joint security for same K, and no simulation is claimed.

## Completeness of the proposed lift

For direct opening on the supplied original witness, all-witness completeness requires union_i W_i=W_x. Counting incidences gives

    |W_x| <= sum_i |W_i| <= m r.

This holds even for adaptively selected, nonrandom overlapping slices. If a variant requires t distinct isolated slices per supplied witness to recover K, e.g. a t-of-m mask sharing repair, then t|W_x|<=m r. If coverage is merely probabilistic over Build coins, and every w has coverage probability >=1-epsilon, taking the expectation of the number of covered witnesses gives (1-epsilon)|W_x|<=m r when every setup draw meets the slice bound. For t-fold coverage the analogous bound is t(1-epsilon)|W_x|<=m r. These are about the explicit direct-cover approach, not about all WKEMs. We did not prove or measure a numerical cardinality for the actual bridge witness set. Framing eliminates mere encoding duplicates, not different genuine histories.

For a uniformly sampled affine h(w)=Aw+c with independent uniform matrix and offset, any fixed w maps uniformly to k bits, and any two distinct w,w' have independent outputs: A(w-w') is uniform, and c hides Aw. For a fixed public bucket b, Pr[h(w)=b]=2^-k. Conditional on that event, the union bound on another witness sharing b is at most (N-1)2^-k, N=|W_x|. Choosing 2^k>=2N makes isolation conditional on membership have probability >=1/2, but membership itself <=1/(2N). Choosing a number of bits uniformly from a range does not remove the incidence bound when only isolated slices count. Finding *some* isolated satisfying witness with reasonable probability is not the required operation of opening on every supplied qualifying original witness. The proof does not use classical rewinding or adversary query logs.

## Attempted compact repair: select the bucket from the witness

Instead of listing m isolated slices, publish a small number of hash maps and let the supplied w choose b=h(w). For fixed w and a random affine map, Pr[there exists w'!=w with h(w')=h(w)] <= (N-1)2^-k. Thus a large output domain improves isolation of each w without a fixed-bucket membership penalty. This is the proposed mathematical repair, rather than another additive correction or a larger fixture.

However the setup has not generated C_b for those exponentially many possible b. To obtain the same frozen K on all selected buckets, either generate the per-bucket encapsulation before the source exists or implement a compact public evaluator of the secret-correlated ciphertext family. Explicitly, even given an independent ideal isolated-source KEM with per-bucket key K_b, the common-key bridge needs

    C_b = IBuildKey(x,h,b; rho_b,ctx_b)
    T_b = K XOR H("isolation-key-join",ctx,b,K_b)

where IOpenKey(C_b,w)=K_b only for a qualifying ORIGINAL w in slice b. The public compact data D would need to implement

    DeriveBucket(D,b) = (C_b,T_b)

for every b, without exposing K, unopened K_b, or the original-gate setup secrets. Neither the real IBuildKey nor this joint public generation exists here. Merely deriving rho_b from a public PRF seed is not a proof that IBuildKey stays secure when its randomness is public. In the familiar random-key KEM construction where K_b is generated from rho_b, it immediately exposes K_b, and T_b then exposes K on any chosen bucket, including one with no witness. Hiding the seed and deriving C_b with a private program is not a serialized public Build/Open.

A public hash address b is not proof of existence of an ORIGINAL preimage satisfying V_x. Putting a proof of correct bucket membership outside an evaluator that has already exposed K_b fails the original source-binding requirement. Making T_b depend on public b only, or exposing its pad K_b to permit implicit evaluation, has the same direct bypass. An independent constrained PRF that can derive bucket keys on every b must likewise be coupled to actual source authentication rather than to a publicly selectable index. No claim that all possible deterministic or publicly rerandomizable ciphertext generation is impossible; such a mechanism would need its own construction and joint security proof.

The only alternative to direct cover is a witness-to-witness routing transform that converts a supplied qualifying w into some qualifying w' covered by the small family. Its contract is substantive: for every original branch and every admitted w, it must efficiently produce a valid certificate in one of the selected slices, not simply normalize framing or change an invalid tag into a valid one. Neither random affine hashing nor original verification gives such a routing transform. We did not assume a common canonical witness, common preimage, or a witness-generating setup. Trimming a given history might remove redundant bytes but does not establish routing between independently admissible conflicting histories. A selective-abort setup that discards all inconvenient original witnesses would violate completeness.

## Joint proof and endpoint gaps

The actual next operation would have to generate and publicly evaluate the compact bucket family *with the source gate* and prove a joint simulation of all accessible bucket outputs, including adaptive bucket choices after seeing ctx and Y. Security for one fixed slice or one fixed b is insufficient. Malicious source coin retention, source/native auxiliary correlations, sibling capsules, same-message native forgery, one-honest N-of-N setup, and publication before funding are not established. The cap mask would require a separate justified QROM or concrete hash argument; no programmed-oracle claim for SHA. Even unique-slice FALSE secrecy does not itself imply arbitrary hard-TRUE recovery -> ORIGINAL certificate. No source-verifier simplification, source consensus assertion or native signature was generated.

No implementation or checker executed: the attempted lifting fails at its pre-implementation compactness and source-gating conditions. The analytic counting and affine-map derivations delimit the repair. Do not repeat by increasing k, number of slices, threshold, padding, or fixtures. Reopen this route only with an independently constructed implicit bucket evaluator (not a secret evaluator or assumed WE), or a genuine original-preserving witness-routing algorithm plus a constructed isolated-source gate and joint proof. No ordinary PR comment; nonqualifying under the notification gate.
