# Original-source fixed-image claw transport preflight — 2026-11-29

Nonqualifying static construction/repair iteration. Not a completed WKEM.

## Selection, provenance and scope

PVUGC PR #1 was read via metadata, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start f270b09dc7f5a85b48692dcdd5b968fd9ad55658. Recent substantive comments R153/R176/R177/R225 and the head commit's exact SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md (blob 6dd3072a2cefe8d15f5a8a663faf56ded39dfc8c) were read. Head was rechecked unchanged and the proposed new path returned 404. No external literature/web, Core re-read, other repo, executed cryptographic tests or subagents. This is an equation-level preflight rather than another fixture sweep.

The missing operation remains offline Build(x,sigma_cancel) and public Open(C,w) with identical frozen capability for every qualifying ORIGINAL source witness, with joint arbitrary QPT recovery/forgery security. V(x,w) below means the complete unchanged original verifier, including all three OR grounds, source admission, actual relevance, maturity and claim binding. No assertion that a new source relation has been implemented.

Mathematical change selected: replace the preceding OR proof special-soundness mechanism with a source-conditioned fixed-image claw. Seek a pair of public hash-only response maps such that any original witness yields a second preimage of a common image, with native capability carried by a hidden first preimage. Unlike OR extraction, a claw has an explicit ordered pair and a prescribed native-side endpoint, so an extractor would not have the freedom to return merely a different branch's witness. Unlike additive private coefficients and local garbled labels, this candidate tests a single global hash relation. Before implementing, test the exact transfer from claw to native response; a public acceptance branch by itself is not a cryptographic gate.

## 1. An explicit global source-conditioned claw, not yet a carrier

For fixed full context x and injectively encoded domain-separated inputs, define

    F0(r)   = H(encode(x,0,r))
    F1(r,w) = H(encode(x,0,r))    if V(x,w)=1
            = H(encode(x,1,r,w))  otherwise.

Use a canonical bounded w encoding and fixed-length r. Distinguish the function names from hash input domain separators. These are ordinary public classical algorithms. They do not program the source hash. The source witness is not assumed to contain a trapdoor for H.

For any r and every qualifying w, the explicit pair (r;(r,w)) is a claw. Conversely any output claw (r0;r1,w) with V(x,w)=0 yields a collision between distinct encoded inputs; if V=1 but r0 != r1, it also yields a collision. Thus an algorithm that outputs a verified claw either outputs an actual qualifying original certificate or a hash collision. This conditional implication is straight-line, including for QPT algorithms with classical outputs; it makes no query-log/extraction assumption. A collision-resistance claim needs the relevant auxiliary-input distribution to be independently justified; no such joint capsule theorem is claimed.

The claw property is stronger than a raw claim of a locally valid label, but it is NOT a recovery-to-witness reduction: an attacker recovering a native signature need not output a claw. The next step must bind the claw to recovery cryptographically.

## 2. Attempted fixed-image transfer and exact setup/open equations

Build samples a uniform secret r*, sets p=F0(r*) and publishes

    C = (x,p, E = sigma_cancel XOR XOF(encode(x,2,r*))).

The candidate Open must compute a second-side preimage (r_w,w) of p and recover the mask. If it could do this for any valid w, it could use r_w in the XOF; except for a collision, r_w=r*. In particular the intended correctness equation is

    H(encode(x,0,r_w)) = H(encode(x,0,r*)),
    XOF(encode(x,2,r_w)) = XOF(encode(x,2,r*)).

This uses one common native mask rather than a correction per witness. It also makes explicit that finding an arbitrary claw is insufficient: it must hit the setup-selected image p.

Case A: publish r* so an arbitrary original witness can form its claw. Completeness works, but E is immediately decryptable without any source certificate. Replacing the XOF with any public map of p, public r*, F1's image, or the publicly computable accepting-branch expression has the same issue. A public check of V before output does not change this. One could have collision-resistant verified claws even while native recovery is trivial: there is no implication from the latter to the former.

Case B: retain only p and E; do not publish r*. Now a genuine w allows F1 to use the domain-0 map, but does not invert that map. In particular if one proposes an opener R(x,p,w) that returns r* using only this public image and w, fix an independently samplable true (x,w) before sampling r*. An inverter given a random F0 image p can supply that fixed w and run R, producing a preimage. This is a direct reduction against the specified random-preimage experiment, with w allowed as independent advice; it does not assume generic NP hardness or claim that all source contexts have independent witnesses. No secret-dependent E is needed in this reduction because R was stipulated to use p alone. If R requires E, a reduction must simulate E jointly, not assume independence of E and the native verification key. In the special test where the payload is an independent uniform string of the mask length and the native VK is absent, E is exactly uniform independent of r*, so that simulation is possible; this is only a diagnostic, not the real native signature distribution. The actual native signature/VK case requires a different argument.

Case C: publish auxiliary transfer data T generated from r* and the real statement, intended to make R(x,p,T,w) efficient for any valid w. The exact missing equation is now

    T <- TransferBuild(x,r*;coins)
    r_w <- TransferOpen(x,p,T,w)
    r_w = r* (or a collision), for every V(x,w)=1.

For the explicit F0/F1, this is already original-source witness encryption of the secret r*, with a public hash checking key p. It cannot be granted as an independent primitive. An attempted repair making F1 carry a source-dependent response r=G(T,w) must specify that G and its full-public simulator; it is not implemented merely by checking F1(r,w)=p. If the same r is reachable by taking the public accepting branch without w, it fails as in A. If the response derives from an independent fixed source hash preimage, it does not cover the actual arbitrary-witness OR relation. A PoW target is a range condition, not a setup-selected fixed image common to every qualifying chain, and the finite burn refutation and LC inconsistency grounds need not contain a preimage of this p at all. No source facts were newly inferred here.

## 3. Native proof cross-response repair attempted

To connect the preceding OR-proof handoff, let a_N be the fixed first native message and let z_N' be the missing alternative native response at a changed native challenge. Replace sigma_cancel in E with z_N' (the response may be encoded to a fixed length), retaining the published first accepting native response. A genuine fixed-image claw opening would reveal z_N', so the native special-soundness extractor could be attempted. But A publishes the response mask, enabling the same native extraction without source evidence; B cannot compute the second preimage; C requires the original-source secret transfer equation above. Furthermore ordinary special soundness need not recover the exact precommitted signature rather than another valid signature, so even a solved transfer of the response would need an additional exact-capability argument. No native proof implementation or forgery reduction was obtained.

Could one eliminate r* by deriving the mask from both inputs of a claw, e.g. XOF(encode(x,3,r0,r1,w))? The builder knows r0 but not w, and the input varies across qualifying witnesses. A deterministic XOF of the common image solves the variation but is public. A correction for each valid w requires a succinct hidden cross-witness evaluator, not a table or a source validity check. This is the first transfer equation to solve before any claw-based packing or implementation.

## 4. Handoff

Do not implement the conditional claw as a WKEM or repeat it with larger hash sizes. Its output-certificate reduction applies to claw outputs only. The candidate changes the mechanism from OR transcript extraction to fixed-image transport, but the source-conditioned *choice of hash domain* does not condition access to the hidden input. It therefore fails the preflight before implementation. A new direction using claws would need a nontrivial source-to-native response equation in which the public native-side endpoint has hidden input and each actual original certificate enables computing it, without granting TransferOpen, without the public accepting-branch shortcut, and with independent QPT full-view security. A fixed-image claw is useful only if arbitrary unauthorized native recovery is tied to it, not if an honest evaluator optionally produces one.

No original-source Build/Open satisfying the requirements, exact native cancellation capability, full-public security proof, or new deployment/source claim. No changes to R316 coverage-only correction, R225 slot/native binding, network assumptions, setup/erasure or graph scope. No ordinary PR comment.
