# Special-soundness challenge routing — source-to-pad construction preflight

2026-12-28 UTC. Start 9f292a4f41939f704901a9983e95ae8f3c29c20a, syscoin/PVUGC PR #1, open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Read actual PR metadata and returned substantive discussion (including R153/R176/R177/R225), start commit's changed filename, and exact head file CHAMELEON_COLLISION_VS_EXTRACTION_PREFLIGHT_20261228_45a8163.md (blob 10867ef2e7e3a583980f3caab2391f5b607d5889). New note path checked NOT_FOUND (HTTP 404) at start. No external search, no new Core source assertions. This is a bounded mathematical preflight, not an archive-wide novelty claim.

## Selection before implementation

Missing operation: use a qualifying ORIGINAL certificate to obtain a second opening of a *builder-selected* secret-share commitment, with the two openings extracting the same frozen native cancellation capability. Change relative to the preceding chameleon attempt: use special soundness of a pair of challenge transcripts, rather than equality of public commitment values. A single full certificate is checked as a unit; there are no independently switchable wire labels or low-degree coefficient evaluations. The proposed repair is to route the source challenge into the pad challenge using a fixed global challenge and complementary allocations. Test that routing before implementing any verifier or large fixtures. The preceding chameleon construction's arbitrary alternate message opening is not used.

Let V_x(w) denote the unchanged full deterministic bounded ORIGINAL relation, all three independently sufficient grounds including original authentication/relevance. It is an assumed input predicate for this preflight, not an implementation of the actual LC. Let ctx include the required claim, graph and native context. Use injective typed encodings and separate hash domains. sigma is the fixed L-bit native capability, not a fresh capability derived from w. All algorithms here are classical PPT except the explicitly identified unimplemented step.

## Concrete challenge transcripts

A minimal two-challenge pad-opening component P has builder randomness a uniformly distributed on {0,1}^L, b=a XOR sigma, independent salt r0,r1 of lambda bits. Its first message is

    T=(t0,t1)
    t0=H(enc(ctx,x,0,a,r0))
    t1=H(enc(ctx,x,1,b,r1)).

Challenge eP=0 accepts response (a,r0) matching t0. Challenge eP=1 accepts (b,r1) matching t1. For a pair of accepting transcripts with the same T and distinct challenges, the explicit extractor is XOR of the two shares. Except for an alternative opening of a commitment, it returns precisely sigma. This is not a proof of knowledge of a separately public native signature: it is a two-opening extraction mechanism for the builder's committed value.

Use a direct, deliberately non-ZK source challenge S with constant first message bound to (ctx,x). Challenge eS=0 accepts exactly an empty response; challenge eS=1 accepts exactly a canonically encoded w with V_x(w)=1. No challenge-dependent randomness or hidden source evaluator is involved. Both replies are computable from every valid w and the public instance. Special soundness of S is literal extraction of w from the eS=1 reply, even for arbitrary QPT adversaries that output classical transcripts. The source challenge is not a substitute for real authentication; the given original predicate must do that work.

Compose the two challenges by e=eP XOR eS. Build publishes the serialized capsule

    C=(x,ctx,T,e=0,eP=0,eS=0,a,r0,empty,native checking data).

The published opening is accepted. A natural Open candidate, given any ORIGINAL witness w, makes a different accepting transcript with global challenge e'=1 by keeping eP=0 and using eS=1,w. That operation is explicit and correct for every w. But extraction from the transcript pair returns the source witness, not sigma: the pad branch has exactly the same response and no second opening. There is no label splice, and no collision in either commitment is required. This is a different obstruction from arbitrary-message chameleon equivocation: even obtaining two accepting *global* challenge transcripts with special soundness need not extract the builder branch.

## Actual attempted repair: fixed-global challenge reallocation

Require e'=e=0 and insist eS'=1. This forces eP'=1 rather than allowing the earlier source-only change. In this case a successfully produced second transcript would indeed contain the missing pad opening, and XOR with the public a would produce sigma for every original w. But the required actual algorithm is

    Route(C,w) -> (b,r1), with H(enc(ctx,x,1,b,r1))=t1.

Neither the source response w nor the public challenge equality supplies a computation of that opening. Using a different response (b',r1') satisfying the equality is a second preimage of the builder's typed commitment unless it is the original. Crucially, the demand for a second opening is a *verification* requirement on Route, not an implementation.

Try to eliminate the hidden salt by publishing r1 and using the source answer as the salt for an additional mask. Without the new mask, Route must still find b from its hash (or recover sigma from its native auxiliary view); the source predicate gives no input-dependent opening equation. For the additional mask, builder could publish d=b XOR p for a chosen p. If p is a public function only of the challenge allocation (eP',eS') and x, every party can evaluate it at (1,1) without supplying an accepting transcript. If p is H(enc(ctx,x,w)) instead, the builder cannot select d before w exists; a single fixed d requires the same hash value for all qualifying w. Two distinct canonical ORIGINAL witnesses give distinct hash inputs. That is neither an every-witness correctness equation nor an independently justified source correlation. Nonces chosen by the witness holder to match a builder target would introduce a new target-preimage problem, not an ORIGINAL source condition. Reject these variants without hash-placement tests.

The same routing issue persists for a public challenge code: if one allowed alternate allocation changes only source-component challenges, extraction need not touch the pad; if the allocation changes a pad-component challenge, a response for that challenge must actually be computed. The linearity or nonlinearity of the allocation code does not supply that response. This observation concerns this challenge-composition attempt, not arbitrary source-dependent encodings.

## Joint-view check and next candidate filter

For the salted capsule above, consider the restricted ideal experiment with source x,w,ctx, sigma and auxiliary view generated independently of r1 and the pad hash domain, including native checking information generated using disjoint independent primitives. The public a,r0,t0 are independent of r1, and t1 can be coupled to a fresh uniform digest by programming H only at enc(ctx,x,1,b,r1). For fixed dummy hash and public/source data (and conditioning on sigma), the query amplitude on that address averaged over the independent r1 is at most 2^-lambda by injectivity. A dummy-prefix/real-suffix q-query hybrid gives distinguishing/event-probability difference at most 2q*2^(-lambda/2), capped at one, by the norm bound for changing one oracle address and Jensen. This is the same random-address technique as the preceding chameleon note, not a new general QPT theorem. It shows why knowing w in this candidate does not make the extra pad commitment provide new information about b. A recovery event still has the dummy baseline probability from the native/source view. A supplied alternative commitment opening is not evidence that an arbitrary successful native forgery yields an ORIGINAL certificate. No concrete SHA, related-capsule, selective opening or native EUF/SUF theorem follows.

A future candidate must construct a nontrivial *cross-component response correlation*: source special soundness should control the actual generation of the missing pad opening, not just which branch challenge a transcript is required to answer. It must provide a serialized witness-independent Build and a joint full-public simulator for that correlation; do not assume source-conditioned equivocation of the pad commitment or treat a successful verifier as an evaluator. Do not continue with alternate challenge codes, larger challenge sets or more transcript counts until that equation exists.

Symbolic derivation only; no tests or agents invoked, no native signature implementation or real source verifier produced. No qualifying advance, no new Core claims, no change to R316 correction or R225 scope obligation, three OR grounds, malicious setup, multi-capsule or network/DA obligations. No ordinary PR comment or disablement. Preservation is create-only unique path on actual branch immediately following a head and absence check; Contents API does not expose an expected-head argument. Returned commit and readback to be checked separately. Publication is not research progress.
