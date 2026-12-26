# Offline MPC sender-response release preflight — 2026-11-29 UTC

Nonqualifying construction/repair iteration; no ORIGINAL-source WKEM.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open, draft, unmerged, same head repository, branch research/pq-wkem-validation-20260918, start SHA d450305cf2eccaa68f59f547ef79973aafda061d. Read PR metadata, recent substantive issue discussion through R225, exact head commit metadata, SOURCE_MERKLE_VISITED_SET_PREFLIGHT_20261129.md (blob 970a3e7e6dfb533962940ef812d61a8d2cfa0b90), SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md (32fafd908ac3f75ea88d7a7929c4155c541e1344), and SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md (65796b993b75d6dbfdbd476eccc1856cdde058f3) at the actual head. Rechecked unchanged PR head and this path's absence (404). No web/literature, other repository access, new Core claims, agents, native signatures or executed cryptographic tests. Static derivation only.

Missing operation: offline Build must serialize a classical-PPT public evaluator for the unchanged original V(x,w), cryptographically releasing one common frozen cancellation capability for EVERY qualifying future witness. An ordinary receiver-side check is not a release gate. Preserve all three original OR grounds, authenticity, relevance, LC maturity, actual claim/activation binding, deadline/reset, and native context.

Mathematical change versus R289 independent intermediate-label switching: instead of issuing a reusable family of labels on each wire, use a shared arithmetic state with masked opening messages and correlated multiplication preprocessing, as in two-party MPC. A private sender's contribution would remain hidden and a complete, consistent online evaluation would release the common capability directly as the product of the accept bit and the payload. The proposed new public interface is a serialized *sender response function* rather than stable garbled labels or a private coefficient evaluator of R327. The critical preflight is whether replacing the private sender with a public offline response table preserves the secrecy of preprocessing, and whether a hidden one-way response mask repairs that failure. This is a test of the attempted protocol conversion, not another degree/basis parameter sweep.

## 1. Exact terminal MPC conversion

Let F=GF(2^lambda); more generally the arithmetic below works over any field. Use field encodings of accept bit v=V(x,w) in {0,1}, and payload chunk K in F. One can wrap the exact native sigma_cancel with Expand(K) or use multiple chunks; a leakage of K breaks the former and applying the following equations to every chunk breaks the latter. K is independent of future witnesses. All parameters and capsule domains include complete ctx. A first diagnostic grants the entire source-verifier computation correct secret sharing of v, with no source authentication shortcuts. This is stronger than anything constructed here: no implementation of that source computation is assumed available. It isolates the required terminal operation.

Parties A (offline builder) and B (public evaluator) share operands x_A=K, x_B=0; y_A+y_B=v. Preprocess a uniform Beaver triple a,b,c=a*b, additively shared as a_A+a_B=a, b_A+b_B=b, c_A+c_B=c. A real two-party protocol keeps the two parties' private states separate. With secret-shared differences the parties exchange d_A=x_A-a_A, d_B=x_B-a_B, e_A=y_A-b_A, e_B=y_B-b_B, and reconstruct d=x-a, e=v-b. They compute

    z_A(d,e) = c_A + d*b_A + e*a_A + d*e
    z_B(d,e) = c_B + d*b_B + e*a_B
    z_A+z_B = c + d*b + e*a + d*e = x*v.

Thus a legitimate accepting execution returns exactly K independent of which original certificate gave v=1; a rejecting execution returns zero. No choice of canonical witness is required. These identities do not depend on hash assumptions or any trapdoor.

Attempted public serialization: publish the receiver's triple shares (or a seed generating those shares), A's fixed first-operand opening d_A, and a public function Resp(d,e) returning z_A(d,e). The intended source evaluator supplies e_A/e_B, hence e. A public wrapper may contain the source proof checks, but their success must determine availability of the response cryptographically. For this preflight the response itself is the arithmetic function; it cannot rely on a private server. If v is represented as a bit, there are only two possible combined e values, so a response table for those values might seem enough, even when general field-sized tables are exponential.

## 2. Chosen-response exposure — reject the unmasked function before implementation

For any fixed d and e, public response access gives

    Resp(d,e+1)-Resp(d,e) = a_A+d
    a_A = Resp(d,e+1)-Resp(d,e)-d
    K = d_A+a_A.

In characteristic two subtraction equals addition. The calculation uses two response values and the published opening, not secret memory or an adversary representation assumption. If A is instead not assigned the d*e term, the difference simply equals a_A. The attack is unchanged if A's input is only one share of K: it extracts that share and B's share is already in the public evaluator.

This rejects direct publication of the sender function and publication of its response table at two possible masked accept values. No source verification is required for the recovery. A public proof check preceding an exposed function is bypassable. If the responses are encrypted only under keys computable from the public receiver view and chosen d,e, both response values remain available. Ordinary two-party MPC's security is not a proof of this transformation: it assumes the private sender state and authorized online execution, precisely what the public serialization removes. The attack is a classical straight-line attack, hence also permitted for QPT attackers; it is not a native or hash break.

## 3. Stronger repair: nonlinear per-response masks, and accepting-row-only disclosure

Try to avoid the response difference attack by sampling an independent secret seed t at Build and publishing only masked response values

    Resp'(d,e) = z_A(d,e)+M(d,e)
    M(d,e) = H_to_F("response-mask",ctx,t,d,e).

Do not publish t or an inverse translation routine. The independent mask destroys the preceding two-response linear difference identity. If both masks are published, the attack returns; if both are simply derivable from a public seed, the same is true. If no masks are exposed, the receiver has x*v+M(d,e), not the common K. In particular a proof of the correctness of this masked value cannot serve as decryption by itself.

There is a seemingly stronger, genuinely compact repair at this terminal gate: Build knows the entire triple in preprocessing, knows x=K, hence d=K-a, and knows e_1=1-b for accepting evaluations. It can construct the two masked rows for e_0=-b and e_1=1-b and allow removal of the mask ONLY for the accepting row. One can even grant an ideal mechanism exposing the mask M(d,e_1) just upon possession of the corresponding masked value e_1; a hash-based exact-point password wrap would provide that property if e_1 had sufficient unknown entropy. This is a concrete diagnostic of the proposed terminal normalization, not a claim that the source can deliver e_1 secretly.

The critical source-dependent operation now reduces to obtaining e_1 from the original witness. But any rejecting evaluation that gives the ordinary public MPC opening e_0 also gives e_1=e_0+1. There is no need to guess the random field mask b, obtain a second true witness, or splice labels from incompatible sessions. After observing e_0 once, the public evaluator constructs e_1 directly. It can use the accepting masked response, remove its mask by the granted point-opening rule, and compute

    z_B(d,e_1) = c_B+d*b_B+e_1*a_B
    Resp'(d,e_1)-M(d,e_1)+z_B(d,e_1) = K.

The output is the very same payload from an accepting execution. This attack does NOT require both unmasked responses, nor that the mask stream be linear. It applies even if the response masks themselves are ideal independent random values and the accepting-row point encryption is perfect. It needs only one rejecting ordinary-MPC transcript exposing e_0 and public receiver computation given the translated e_1. Such transcripts are exactly what the proposed reusable masked-bit interface allows on a bounded syntactically valid input with V(x,w)=0. If the source verifier instead never gives a rejecting e_0 or any value translatable to e_1, it has already been changed to a cryptographic source-selective release interface; that operation is not provided by standard secret sharing or preprocessing.

A fresh independently masked b for every future complete witness might defeat translation across sessions. But Build would then need to generate correlated triples and accepting response masks for each such b without knowing w, while keeping b and the sender's share private. Revealing a per-session shared preprocessing seed generates the private triple portions too; putting those portions behind an opaque evaluator reintroduces the missing public algorithm. The prior session-refresh note already diagnoses the public independent-stream correction and stable-seed export variants; do not repeat them. A whole-witness digest appended to the response domain cannot by itself supply a mask-removal operation: if the mask is correctly removable at every accepting digest, that correlation must be implemented and jointly simulated. A response wrapper whose source check is only honest code remains bypassable.

This second failure is specifically about the **affine relation between the two masked accept-bit openings**, not the degree of a generic hidden-polynomial evaluator, nor an attack on all MPC-based constructions. It survives an ideal arbitrary nonlinear response mask. It isolates a stronger repair that would otherwise appear to retain exact all-witness common-value correctness without opening both rows.

## 4. Remaining concrete construction and security requirements

For an MPC-based route, ordinary public arithmetic differences cannot be the cryptographic credential for the final release. An alternative would need two computationally unrelated hidden encodings U_0 and U_1 of the final bit, so no transcript for a rejecting original w gives a means of computing U_1. It would also have to actually serialize the source-dependent transition functions that output U_v without exporting private sender preprocessing or enabling cross-witness mixing. At that point an independent hash-only construction of the jointly consistent encoding, not just the terminal wrap, is required. Issuing a credential for each local gate or allowing both labels per wire returns the recorded splicing failure. Granting a private sender, an ideal source-selective output label, a fresh hidden triple service, or proof-dependent decryption oracle simply assumes an essential part of the sought operation.

A simulator must jointly generate the receiver preprocessing, all public sender-response records, the native context/VK/message, capsule, arbitrary auxiliary input and related capsules, and all reusable evaluations. A private two-party MPC simulator does not simulate this public distribution, which includes sender response access beyond one authorized transcript. The two explicit recovery identities above need no rewinding, quantum extraction, random oracle programming, or malicious source-coin retention. They disprove the specified attempted conversion, not the existence of a different hash-only WE. No concrete SHA-to-QROM theorem is claimed. A new encoding must establish arbitrary hard-TRUE and FALSE full-public recovery/accepted forgery security and malicious setup/composition, not only arithmetic output correctness. No native graph or endpoint security is implied; R225 slot-global versus genuinely activation-bound choice remains separate. R316 is still coverage-only; no new consensus claims.

Disposition: reject this direct offline MPC response conversion and its accepting-row-only nonlinear mask repair before code implementation. No test count or new coefficient experiment. The next candidate should supply a concrete public nontranslatable state encoding and transition/terminal correlation, with full-public simulation, or use a fundamentally different original-source operation. No qualifying missing advance or ordinary PR comment.
