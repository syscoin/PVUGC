# Public DPF path-correction release preflight (2026-11-28)

Nonqualifying construction/repair analysis. Not a practical WKEM.

## Selection and provenance

Actual starting syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 9439c828d4a54bb15caf9b6ed54a50fd24aa3b42. Read actual PR metadata and recent substantive comments through R225, exact-version SOURCE_TRACE_FINGERPRINT_GRAPH_PREFLIGHT_20261128.md (blob 42d87e6616d28e92d489f75cc784f3e65a5e382a), SOURCE_PAIRED_INSTANCE_COMPLETION_PREFLIGHT_20261128.md, SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261128.md and SOURCE_ONEWAY_REKEY_GARBLING_PREFLIGHT_20261128.md. User handoff supplies R289/R303/R327. Rechecked same PR head and proposed new path absent (404). Static derivation, no external literature, web, agents, checker execution or new Core-source claims.

Missing operation: pre-witness classical-PPT Build and public Open releasing the same fixed native capability on every qualifying ORIGINAL certificate, with a joint full-public simulator and arbitrary recovery reduction. This route tries a different mathematical encoding: a two-share distributed point function (DPF) using hash-expanded path seeds and correction words. The two shares are evaluated on the entire input index, not independent garbled wire occurrences. A common-prefix divergence invariant forces the two evaluations to cancel off the designated point. Thus the earlier split-mask splice is not taken as an unchanged attack on this construction; test the joint serialized keys and the possibility of source-derived second-key completion directly. No low-degree private evaluator, fingerprint repetition, packing optimization, or independent source puzzle.

## 1. Explicit hash-based point-release building block

Fix bit-length L of the index, security parameter lambda, and a payload beta in {0,1}^lambda (a random wrapping key). For arbitrary public context ctx binding the whole original statement, exact native VK/message, graph and capsule, define a hash expansion G(ctx,i,s) to two lambda-bit child seeds s_L,s_R and two control bits t_L,t_R. Use distinct unambiguous domains including i. All operations in this construction are XOR except control-bit multiplication of a word, which means select word or zero. This is a self-contained point-function correctness construction; it does not assume a theorem for FSS under joint key disclosure.

Build for a designated index alpha in {0,1}^L samples roots s^0,s^1 independently, with control bits t^0=0,t^1=1. At level i expand the two current seeds with G. Write keep=alpha_i and lose=1-alpha_i. Define a common correction word:

    CW_s = s^0_lose XOR s^1_lose
    CW_t,L = t^0_L XOR t^1_L XOR [L is keep]
    CW_t,R = t^0_R XOR t^1_R XOR [R is keep].

For party j, taking branch b updates its state to

    s_new^j = s_b^j XOR (t^j * CW_s)
    t_new^j = t_b^j XOR (t^j * CW_t,b).

During Build advance the two states on keep, retaining the correction words for all levels. Since the current control bits differ, the lose children have equal seeds and equal control bits, whereas the keep children have differing control bits (seeds need not differ). Once both states are equal, future applications of the same public update preserve equality. Induction establishes this invariant at every depth.

Let Z be a domain-separated lambda-bit hash of the final seed. Build computes the final correction word

    CW_fin = beta XOR Z(ctx,s^0_final) XOR Z(ctx,s^1_final).

For arbitrary index a, each Eval traverses its own root/control state along a, using the common correction words; output Y^j(a)=Z(ctx,s^j_final) XOR (t^j_final * CW_fin). Then Y^0(a) XOR Y^1(a) equals beta if a=alpha, and zero otherwise. This is a polynomial-size serialized scheme, both Build and Eval classical PPT. Mask the exact fixed sigma using Expand(H("payload",ctx,beta)). For this preflight the same sigma can be recovered with beta at the designated point. It is not yet an original-source release: alpha and the second evaluation input/seed need to be linked to every future original witness.

## 2. Full-public two-key attack, not source-label splicing

The direct proposal publishes the two complete DPF keys (roots and common correction words) and the payload ciphertext. It hopes that finding the alpha at which the XOR gives beta requires an original certificate. But one need not search the 2^L indices.

Starting from the two public roots, expand and compute both child-state pairs using the displayed update equations. Exactly one branch has different control bits. Read that branch as alpha_i, and advance the two states along it. Repeat for L levels. This reconstructs alpha and both final states with O(L) expansions. The invariant then gives beta by the public output correction; the attacker recovers the complete sigma. No hash preimage/collision or quantum rewinding is involved. This attack uses the public honest-build seeds and the joint control-bit invariant; it does not splice wire labels from distinct traces or assume the attacker supplies an internal representation.

The single-key FSS hiding intuition (even if independently established for an appropriate PRG) is therefore inapplicable to the full-public distribution. A simulator which independently replaces the masked payload while keeping both honest keys cannot match the relation between CW_fin and the recovered beta. On a designated point not itself a qualifying ORIGINAL certificate, this is a raw unauthorized release, including if the original statement is FALSE. If alpha itself encodes a qualifying full original witness, the walk supplies that witness, rather than disproving a recovery-to-witness claim on such a restricted instance. But then Build needed to know that witness in advance and made it efficiently public. That is not the requested pre-future-witness capability and does not cover all original witnesses. Do not confuse these cases.

A polynomial list of these point-key pairs does not fix the issue: scan each pair by the same walk, independent of its index length. Making the index a public semantic class (e.g. ground number or fork height) still lets the attacker obtain beta without source authentication. Choosing alpha to be the hash of one preselected certificate additionally loses completeness for other certificates unless a new common-image construction is proved. No exponential point table or forced canonical witness is acceptable.

## 3. Attempt to repair by sourcing the missing second root from actual evidence

Keep only one public root s^0 with t^0=0, all common correction words, and the payload ciphertext. Instead of giving the second root, ask Open to derive it from the *whole* ORIGINAL certificate: s^1(w)=H("source-root",ctx,canonical(w)), with t^1=1. The path a(w) is any proposed public deterministic index of the original evidence; allow it to vary with w. This explicitly changes the interface: the above two-key walk cannot be executed with just the one published root unless the actual second state is available. It is not the old independent-label composition. Check the actual correctness equations before a simulation.

At the first level, for the non-designated branch b=1-a(w)_1 to coalesce, its updated seeds must agree. With fixed public s^0 and CW_s this requires

    G_seed(ctx,1,s^1(w),b) = G_seed(ctx,1,s^0,b) XOR CW_s.

The two right-hand values, one for each possible b, are fixed by the capsule. Coalescing control bits gives an additional equation; it does not remove the seed equality. The problem is already present at level one before any final wrap or source-specific parsing. Build can satisfy this equation for the *chosen* s^1 it used in generating a DPF, but this says nothing about the root derived from an arbitrary future valid original certificate.

For a precise fresh-input diagnostic in an ideal hash expansion: condition on the full classical Build query history and the two target child values. If the second root is distinct from previously expanded roots, and its two child-output queries have not been made or conditioned upon, their values are independent uniform lambda-bit strings. Even allowing the index's first bit to be chosen after seeing both child outputs, the probability that either seed equality holds is at most 2*2^-lambda. This diagnostic is conditional on freshness and the stated independence, not a claim about the distribution of actual Syscoin/BTC witnesses or their adaptive oracle queries. It shows why independent source-root hashing plus the fixed correction word supplies no algebraic correctness invariant for all future evidence. It is a check of the proposed DPF compiler's exact off-target cancellation, not a universal impossibility theorem for source-dependent schemes. In particular a scheme which intentionally abandons point cancellation needs its own full-public simulation and cannot invoke this DPF invariant.

Could instead give Open an algorithm S(ctx,w,U) computing a root whose expansion meets the displayed fixed relation. To use the ordinary DPF built for one hidden root, S must in addition yield the correct entire correction-word path and final payload relationship, not just a first-level match. A fixed public U carrying the second root trivially restores correctness but gives the full-public walk. A public function whose output is the second root after an ordinary R(x,w) if-check does the same: removing the check exposes the root. Hiding U under a witness-derived pad returns to an unimplemented pre-witness correlation. The actual construction would have to yield a source-dependent root or equivalent full path correction with cryptographic authorization, for EVERY qualifying original w, with no usable root available to unauthorized QPT attackers. Neither the displayed expansion algorithm nor ordinary one-key hiding establishes such an S.

An alternative would be a genuinely different two-share function compiler with compact public correction data for the full ORIGINAL verifier, with no designated hidden point, and with one share reproducible from the actual original evidence. This is not supplied by point-function sharing. Assuming a public compiler of the full accepting-set function whose joint keys only reveal beta on authorized indices would largely assume the desired release. No such compiler or security argument is instantiated here.

## 4. Joint proof and next step

The actual two-key format fails on a classical algorithm in its complete public view; no need to invoke a QPT adversarial representation or an independent hash/native break. Withholding the second root changes the view but leaves a missing correctness operation, not a proved simulator. A single-key FSS theorem, or an independent-label QROM hybrid, would not establish the joint distribution of a source-derived missing root, native context, related capsules, setup correlations, and arbitrary public evaluation. No same-message native forgery argument, malicious setup or every-witness completeness proof follows. No concrete SHA inference from the ideal expansion diagnostic.

Reject public dual-key DPF release and the independent witness-root repair before fixtures. A later distinct candidate should not merely increase tree depth, use more point keys, vary correction domains or place an honest-code source check before Eval. If using function sharing, the actual missing step is a classical-PPT generation of source-dependent, jointly consistent correction data for the entire original verifier, not a one-key privacy or point-function correctness result. Preserve this direct dual-key path walk as a regression separate from R289 occurrence switching and R327 affine coefficient recovery.

No change to original three-ground relation, source maturity, canonical tag/claim-prefix scope or native endpoint. R316 remains stale-reference coverage only; R225 remains an independent native activation-scope restriction. No new Core-source claim, native signature generation, executed checks or qualifying missing advance. No ordinary PR comment.
