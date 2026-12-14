# Dual-mode claw transfer preflight — 2026-12-14

Research only; nonqualifying. Actual starting head a263c56599bad47be94c48fdcf4cdbf79dd46586, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive discussion (R153, R176/R177, R225), exact head TRANSCRIPT_CHALLENGE_EXCHANGE_PREFLIGHT_20261214_f3749b4.md (blob b82b11e46a97251efd3fa66efe7e3f576c989cd4), and its immediate predecessor ROOT_INDEXED_ROW_TRANSPORT_PREFLIGHT_20261214_658b8cc.md. R289/R303/R327 and corrected R316 from supplied handoff. No new Core source assertions, external research, or claim of archive-wide novelty.

## Selection before implementation

Explore a global two-mode hash commitment / claw transfer, instead of gate-label transport, response exchange, or private-coefficient evaluation. Exact missing operation: a public, serialized key-switch token derived from the actual statement x, allowing *each* original witness w to turn an initial public opening into a second opening that yields the same hidden cancellation capability. The proposed mathematical change from R289 split-mask splice is to require a single complete claw, not a collection of reusable local labels. Its two sides must be tied to the full source relation, not merely to separately valid fragments. This does not yet establish that the proposed opening mechanism is realizable.

R(x,w) continues to mean the full original relation: qualified greater-work BTC comparison OR finite authenticated burn refutation OR qualified Syscoin inconsistency/tag fault, including all claim/graph/native context and admission/maturity/windows. Fix the safe native message/VK and exact cancellation capability s. No new source secret, additional signature quorum, or online evaluator is allowed.

## Candidate: PRG translation commitment

Let G:{0,1}^n -> {0,1}^m be a domain-separated hash expander, with m >= 3n, and K a separately domain-separated hash/KDF for wrapping s. For this preflight grant an ideal random function G (not a claim about concrete SHA). A two-mode commitment at offset T has openings (b,r) with C=G(r) XOR b*T. A claw is an opening to each bit:
    G(r0) XOR G(r1) = T.
The pair is a single globally bound relation; unlike local garbled labels, arbitrary mixing of unrelated openings need not preserve the equality.

Attempt serialized Build:
    sample r0;
    compute T from x and public context by a deterministic translation compiler;
    publish r0, T, C0=G(r0), and ciphertext Z=s XOR K(r1,context).
Open(x,w) should compute r1=Translate(x,r0,T,w), verify G(r1)=C0 XOR T, and unwrap Z. Hashing the actual w into Translate is not enough: a pre-existing ciphertext must be correct for every qualifying w. Verification is not a cryptographic release gate if the pad can already be obtained independently of the claw.

There are two distinct unimplemented steps: (i) Build must know the wrapping pad without future w, and (ii) Translate must find a second opening using each original w. The following checks reject obvious instantiations before implementing fixtures.

### First attempt: offset derived solely from x

For a fixed valid original w chosen independently of the domain-separated G, and fixed nonzero T(x), the target G(r0) XOR T is distinct from G(r0). Even after conditioning on r0 and its image, the values of G on all other inputs are independent uniform m-bit strings. A classical evaluator making q new queries and one final unqueried guess finds a second opening with probability at most (q+1)2^-m. If Build also searches for an opening before publishing, include its new-query budget in q. This statement is for this explicit independent-offset model, not for adaptive source generation or arbitrary correlated Build. A separately authenticated witness that predates this setup does not make the independent expander answer a prescribed target. This fails completeness, not just security. The T=0 exception gives the public opening itself and thus exposes the pad if reused.

### Repair: choose an offset with a known claw in Build

Sample independent r0,r1 and define T=G(r0) XOR G(r1). Publish the original data and Z=s XOR K(r1,context). This is actual PPT Build and ciphertext formation, but the honest Open is still missing. Under the ideal expander, the probability of a second distinct r with the same image as r1 is bounded by (2^n-1)2^-m (condition on a fixed r1 and its image). Thus except with that probability, any correct Translate must recover the *same setup-chosen hidden r1*, regardless of which independent original witness is supplied. This is not allowed as an assumed common preimage. Merely attaching a proof of R(x,w), or hashing a complete certificate to choose a translation, supplies no correlation with r1. In a model where the fixed original w and x are independent of the two setup seeds, and the only published correlations are the displayed G images, offset, and an independent ideal K pad, r1 remains a random hidden input until queried. More importantly, making an original w genuinely correlate with r1 requires a new serialized token beyond this construction. Do not implement the independent-puzzle case: it violates the original-source requirement. Do not claim a lower bound against all correlated setup from these restricted models.

### Repair: allow a different second opening for every witness

Replace G by a compressing function F so the target fiber may contain many distinct r. Let P(x,context,r) be the pad derivation. To encrypt one fixed s in one fixed Z, correctness requires
    F(Translate(C,w)) = C0 XOR T
    P(x,context,Translate(C,w)) = s XOR Z
for *every* admissible original w. If P factors through the public target via a public algorithm P(r)=p(F(r)), the target and pad are both publicly known. If P is an independent ideal hash, fix two distinct translated inputs chosen independently of its outputs: the equality probability is 2^-lambda for a lambda-bit pad. That is only the check of the independently salted repair, not a bound for general adaptive Translate. To preserve correctness with a nonpublic, fiber-constant pad would require an explicit correlated source-dependent function and serialized evaluation token. Post-recovery checking of R is not that token. The original claw equality no longer suffices to define the pad. This is the exact missing operation of this variant, not a new primitive assumption.

## Simulator-first constraint for a possible next repair

A reduction that simply calls a public deterministic certificate extractor Ext(C,r1) on a setup-known claw would also let Build run that extractor itself, including on FALSE x, if the same premise is asserted for every accepting claw in that mode. Real Build must be defined on FALSE and cannot produce an actual certificate there. This observation only rejects such an unconditional public extraction claim for real-mode claws; it does not exclude a reduction using a different simulated distribution, a native/hash break, oracle queries, non-black-box reasoning, or an extractor whose premises exclude setup-generated openings.

The constructive alternative would be a genuine two-mode token:
    RealBuild(x,s) -> (C,Z)
    SimBuild(x,public native context) -> (C',Z',td)
with computationally indistinguishable full public views, yet any unauthorized recovery in the simulated mode yields original evidence using td or an independent justified break. In particular, the simulator must account for native checking-key/message correlation, malicious retained source coins, related capsules, selective openings and coherent queries. It cannot merely sample an independent pad while leaving the real source-dependent transfer unimplemented. A binding hash commitment offers neither the required statement-dependent second-opening algorithm nor a simulation trapdoor by itself. Programming an ideal oracle to create the missing claw is not a concrete hash-only real Build. A proof that the two modes have the desired behavior, without an explicit token realizing them, would restate the target.

No independent QPT reduction, real source certificate, native signature, or complete Build/Open. No code/tests executed: the independent-offset attempt fails its necessary correctness equation; known-claw and compressed-fiber repairs lack an original-source-dependent transfer token and would reduce to a prohibited independent/common-preimage puzzle or public pad in the explicit instantiations. No degree/basis sweep, source-pad fixtures, or ordinary PR comment. No changes to R225 endpoint choice or separate N-of-N setup boundary. Do not extend this approach by varying hash width or PRG expansion. Only reconsider it with a concrete two-mode source-derived transfer algorithm and joint simulation that supplies the missing equations without assuming them.

Unique note path checked absent (404) at pinned head and PR metadata reread unchanged. Append-only contents API used (exact head commit response did not expose base tree SHA); no overwrite or force update. Verify returned commit comparison and exact readback.
