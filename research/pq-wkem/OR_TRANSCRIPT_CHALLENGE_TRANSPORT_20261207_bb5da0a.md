# OR-transcript challenge transport — source-dependent release preflight (2026-12-07 UTC)

NONQUALIFYING. No original WKEM construction or QPT reduction. No notification or ordinary PR comment.

## Selection and provenance

PR #1 actually open/draft/unmerged, syscoin/PVUGC head bb5da0aacfdd45b2306402b65b48c136abbeceb7, research/pq-wkem-validation-20260918. Read recent substantive comments (through R225) and exact head note PAIRED_PREFIX_CORRECTION_PREFLIGHT_20261207_878e6fd.md, blob 93b901303c210717066e294dbbd96909fc7e93f3. A narrow commit-message search for transcript returned no matches (not a novelty guarantee). Destination 404 at rechecked head. No new source code claims; no web research.

Missing original operation: before the future witness exists, serialize a hash-only capsule whose public computation on ANY qualifying three-branch ORIGINAL certificate yields the SAME frozen safe native cancellation signature S. Try replacing terminal seed/mask reconciliation with special-soundness extraction from two (or a fixed finite number of) transcripts of a secret-bearing proof. The intended mathematical change from R289 is a SINGLE transcript challenge tied to a complete original source proof, rather than composable per-wire labels. The release would be an extraction from globally bound proof transcripts, not from a normalized prefix seed. This is a candidate preflight, not an assumption that a proof can itself release S. No implementation before solving the response-generation equations.

## 1. Explicit transport candidate

Let x be the entire original public claim and admission context; R(x,w) is the unchanged original OR of greater relevant BTC cumulative work, authenticated burn-authorization refutation, and qualifying SYS inconsistency/tag fault. Let y bind the native VK, exact safe message, capsule ID, and a domain-separated commitment to the particular signature S. Define T(y,s) as native verification plus equality of that commitment. The commitment is optional for the real bridge but used here to distinguish exact recovery from merely producing a different native signature.

For the preflight, give the candidate the benefit of a public-coin hash-based proof for each of T and R with commitments a_T,a_R, challenges from an additive finite challenge set G, and public response checkers V_T,V_R. Assume a finite special-soundness extractor for T when sufficiently many distinct challenges to the SAME a_T have valid responses. This is only a proof-system interface for checking the algebra: no assertion that a particular hash-only proof meets all extraction and QPT requirements, and no invocation of a secret-release primitive. For a two-transcript version denote the extractor Ext(y,a_T,e0,z0,e1,z1). For t-special soundness all statements below use t distinct challenges and t responses instead.

Build with S generates an honest T transcript (a_T,e0,z0), serializes it and context. A real R witness w gives a commitment a_R and state rho_R. A public OR transcript is formed by:

    e = H_OR(context,y,x,a_T,a_R)
    e_R = e - e0  (in G)
    z_R = Respond_R(x,w,rho_R,e_R)
    P = (a_T,a_R,e0,e_R,z0,z_R)

Acceptance checks V_T, V_R and e0+e_R=e. This is an explicit classical-PPT proof-composition operation conditional on the component algorithms. It is compatible with a complete original source witness, not with synthetic tag inequality. No secret-dependent evaluator is invoked here. The native endpoint does NOT accept P: it accepts S, which is why the next step is essential.

Proposed Open: derive another valid T response at a different challenge e1 using P, then run Ext on the two T transcripts. If successful for all original w, this representation would not need independently matching terminal hash masks. In particular, it would use full-source transcript binding rather than independent wire labels.

## 2. Solve the response transport equations

For the construction above, P's T projection is IDENTICALLY (a_T,e0,z0), for every w and every choice of a_R. Generate any number of valid source transcripts or modify a_R, and the T challenge remains e0. Source proof response changes, not the T response. Special soundness does not apply to two different OR transcripts whose T projections are identical. An extractor on the OR relation, even if available, may extract only w, which the opener already has.

Attempt A: rebalance a single OR transcript by delta != 0 while keeping both commitments and global challenge fixed.

    e_T' = e0 + delta
    e_R' = e_R - delta
    z_R' = Respond_R(x,w,rho_R,e_R')

The source prover with its own witness and coins can supply z_R'. The exact missing operation is now

    z_T' = Transport(C,x,w,P,delta)
    V_T(y,a_T,e0+delta,z_T') = 1.

This is not a challenge rebalancing identity: the response must satisfy a different T verification equation under the SAME a_T. If Transport succeeds, Ext directly releases a T witness. If it returns one meeting the binding commitment, it is S absent a commitment collision; the same-message alternative still needs its own endpoint security analysis. Thus this approach would be useful IF Transport were constructed, but defining Transport as an accepting-response search is assuming the missing operation.

Attempt B: generate a new a_T as a public hash of a_R or of the full original w and prove T under the resulting new commitment. This avoids the fixed-commitment restriction only by invalidating the special-soundness extraction premise. The ability to prove R does not provide a T prover for the new commitment. Accepting transcripts for two distinct commitments are not the required extractor input.

Attempt C: use a simulated T transcript at e1 chosen publicly from the source proof. An ordinary challenge-programmable simulator chooses its OWN a_T; its guarantee does not include producing a response for the already serialized a_T. A simulator capable of generating all required distinct challenge responses for that same commitment permits extracting a T witness without the source proof. Requiring its fixed-commitment simulation to work only on original certificates is precisely the unconstructed source-dependent operation.

Attempt D: choose the T challenge adaptively as H_OR(P,w) and make the T response from the fixed z0 by a public correction function. This is exactly the Transport equation above with delta determined by the hash. A public correction independent of w that can answer sufficiently many challenges gives the same extraction without a qualifying original witness. A source-dependent correction needs a new correlation between original proof responses and the hidden T responses. Neither a challenge hash nor a proof-validity bit provides it. A correction generated only after learning w would require a forbidden online secret holder.

## 3. A joint-simulation check for independent transcript transport

The natural repair is to use the ordinary ZK simulator as Build and hope that composing with a real original witness somehow gives an additional secret response. This fails in a precise independent-correlation case, rather than because of the old label-splice attack.

Let A be the public auxiliary data (native context, x,y and allowed sibling data). Consider a fixed original true instance and w, independent of the secret-proof prover's fresh coins, with w allowed as auxiliary input in the transcript hiding experiment. Suppose (A,w,a_T,e0,z0) from Build is computationally indistinguishable from a distribution generated from public A,w without S, with hiding holding for the relevant key/native witness distribution. The rest of honest Open, including source commitment, challenge hashing, real source response and proposed public correction, is a PPT randomized transformation on those inputs. Its output is jointly simulatable simply by applying the SAME transformation to the simulated T transcript, with fresh source-proof coins. If the base indistinguishability is QPT and all interfaces/auxiliary inputs satisfy it, composition with this classical transformation preserves QPT indistinguishability. This does not use rewinding.

Consequently a decoder with exact recovery (detectable by the public binding commitment and native verification) or an accepted native forgery would give the corresponding recovery/forgery algorithm from the simulated public view with w supplied. If the latter is independently hard, the independent T transcript cannot be the release correlation. This conditional check does not assert a reduction for concrete SHA, ordinary EUF against same-message recovery, or arbitrary source-correlated auxiliary data. It identifies why conventional independent OR-proof simulation cannot yield the desired common signature; it is not an impossibility of source-correlated transcript constructions.

The repair needed is to make the distribution of the serialized T proof responses depend jointly on the original source relation so that the simulator still works in the FALSE/hard-TRUE security games but not in the valid-witness recovery experiment. The nontrivial mathematical target is a Build-generated, public, fixed-commitment response transport that supplies all t distinct extracting responses ONLY through the actual authenticated source witness, with no hidden evaluator, challenge-specific proof rewriting trapdoor, or equivalent common-value release assumption. There is no candidate for that operation in the ordinary OR composition. Do not implement OR-proof fixtures or tweak challenge bit counts; no amount of global transcript binding solves the missing secret response.

## 4. Handoff

This is a pre-execution mathematical rejection of a new release representation, not a verifier-only improvement, a proof of impossibility, or a secure construction. No code/tests, agents, native signing, or QPT experiments were invoked. The exact remaining operation is fixed-commitment secret response transport or a different complete release algorithm. Before another candidate, specify a concrete independent source correlation rather than reusing an ordinary proof simulator. The security proof must handle arbitrary public recovery without requiring the adversary to emit a transcript, and joint malicious auxiliary/source coins, sibling capsules and selective opening. Special-soundness on voluntarily provided transcripts alone would be insufficient, and classical extraction does not automatically lift to QPT.

Preserve the full three-branch original source semantics, R316 coverage-only correction, required LC depth and claim relevance, actual header/coinbase/AuxPoW authentication; no additional notary, greater SYS work, future non-fork proof, on-chain proof checker or retained source secret. N-of-N one-honest setup/erasure and useful completeness before funding remain independent. R225 slot-global veto or genuinely activation-bound native message remains necessary. No new source claims or source verification runs. No continuous work between executions claimed.
