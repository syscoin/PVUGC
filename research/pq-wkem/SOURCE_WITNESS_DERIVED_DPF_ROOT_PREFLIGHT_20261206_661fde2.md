# Witness-derived distributed point-function root — source release preflight (2026-12-06)

NONQUALIFYING. Rejected construction/repair; no implemented ORIGINAL WKEM, QPT release theorem, native forgery result or new source admission claim.

## Selection and provenance

Actual syscoin/PVUGC PR #1 is open/draft/unmerged on research/pq-wkem-validation-20260918, head repository syscoin/PVUGC. Start and rechecked head 661fde2951449c92973e648970e4959a42cf6fe0. Read exact SOURCE_GLOBAL_AUTHENTICATED_PREPROCESSING_PREFLIGHT_20261206_5185310.md, blob eb0be229264fd88142d65aba5161abcbe8cb6813, and SOURCE_OR_TRANSCRIPT_SWITCH_PREFLIGHT_20261206_5fe1458.md; read recent substantive comments R153/R176/R177/R225. Narrow commit search for "function secret sharing" returned no matches (not proof of novelty). New destination returned 404. No web/external literature, new Core facts, source-verification tests or historical diff sweep.

Missing operation: serialized witness-free Build_inc(x,S) and public Open_inc(C,w)=S for every qualifying ORIGINAL w, with S the same frozen safe native capability and arbitrary full-public FALSE/hard-TRUE recovery/forgery security. Closest attack R289 mixes local labels from incompatible witnesses; the latest globally authenticated arithmetic attempt also exposes a hidden global MAC or leaves its guarded evaluator absent. Mathematical change: a hash-only two-share distributed point-function (DPF) tree, where both evaluations use the ENTIRE canonical certificate as a single address, not independent local labels or arithmetic MACs. Attempt to let the original certificate supply the missing second root and allow common correction words across multiple valid addresses. This is a specific adaptive-root construction, not an assumption that a DPF is a WE. Test the exact correction recurrence before coding. A public DPF key pair has no joint privacy guarantee; reject ordinary two-public-key use immediately.

## 1. Concrete hash-only carrier considered

Use bit strings of length n as canonical padded certificate addresses. For a point a, payload S in GF(2)^ell, a two-share point tree can be constructed from a public domain-separated hash expander G(s) = ((s_L,t_L),(s_R,t_R)), with lambda-bit seeds and one-bit controls. Use independent uniform roots r0,r1, with control bits 0,1. At the next bit a_j let k=a_j be the keep child and l=1-k be the lose child. Expand current states on the keep path. For party i, write raw child seed/control as s_(i,b),t_(i,b), and old control as T_i. The public common correction at level j is

    c_j = s_(0,l) XOR s_(1,l)
    d_(j,b) = t_(0,b) XOR t_(1,b) XOR [b=k].

Update for each party at child b by

    s'_(i,b) = s_(i,b) XOR (T_i * c_j)
    T'_(i,b) = t_(i,b) XOR (T_i * d_(j,b)).

On the keep path the old controls differ. Therefore corrected lose states are identical and the corrected keep controls differ. Identical states stay identical under further common corrections. At depth n let F(s) be an independent domain-separated hash expansion to ell bits and choose

    c_final = S XOR F(s_(0,a)) XOR F(s_(1,a)).

Output shares F(s_i) XOR (T_i * c_final). XOR of the two shares is S at a, and zero elsewhere. This is a direct correctness derivation for these equations; it is not an appeal to a published DPF theorem or claim of quantum key security.

If both roots and corrections are public, an arbitrary evaluator can reconstruct a without a witness: evaluate both children of both current states, select the unique child whose corrected controls differ, and iterate. This requires only O(n) hash expansions and bit operations. At the resulting address combine the final shares to recover S. Using H(enc(w)) as the address instead of the actual certificate makes the attack recover a digest, NOT the original certificate. No hash preimage is needed to evaluate at that digest. A constrained comparison on a public digest (including a work-threshold range) likewise does not cryptographically require its authentic preimage. This is why the repair must not publish both roots or accept an arbitrary digest in place of original evidence.

## 2. Actual repair attempt: witness-derived second root with common corrections

The proposed capsule stores only r0, corrections (c_j,d_(j,0),d_(j,1)), c_final, context, and the ordinary safe native endpoint bindings. Try to derive r1(w) = H("second-root",ctx,enc(w)) from the whole original w. Evaluate both shares at a(w)=enc(w), and XOR them to recover S. There is no shared secret evaluator, public per-bit label table or mutable state; a successful concrete construction would naturally scope the root to the full witness. The intended property is that the SAME corrections are valid point-tree corrections for (r0,r1(w),a(w)) for EVERY qualifying w, not just for a known training witness. Attempt to choose common corrections before knowing any future w.

Here is a binding obstruction for this exact repair. At the first level let G_b^s denote the lambda-bit seed component for child b, independently hash-domain-separated. If the first target bit is k and c_1 is common, the lose child equality requires

    G^s_(1-k)(r1(w)) = G^s_(1-k)(r0) XOR c_1.           (A)

Consequently for two distinct valid addresses a(w),a(w') with the same first bit, either r1(w)=r1(w'), or their distinct roots collide in G^s_(1-k). In the equal-root case, the complete fixed correction program with roots (r0,r1) has a UNIQUE distinguished path whenever it satisfies the point-tree invariants. The controls determine the next keep bit by the calculation above, and identical off-path states never differ again. Hence two different a cannot both be correctly encoded by that same root pair and corrections. In the distinct-root case (A) exhibits a collision in the explicitly chosen hash child expansion, independent of any native signature assumption.

Thus for this exact adaptive-root point-tree mechanism, common corrections with one fixed public r0 can serve at most one distinct address for each initial target bit absent such collisions. In particular any three distinct qualifying addresses force a collision or a completeness failure. This is a deterministic algebraic implication, not a probability estimate or generic impossibility statement. It does not depend on the PRF distribution of the root derivation: replacing H(w) by a different efficient root encoding does not repair it as long as the same root controls and standard point-tree correction invariant are retained. A collision in the address hash is not a legitimate way to canonically collapse different original certificates; use the full injective padded address here. For QPT claims, the chosen hash child collision assumption would have to be independently justified at the selected output length; no reduction for arbitrary key recovery is inferred from this correctness obstruction.

The implication uses the point-tree off-path invariant, NOT just the equation that the final combined shares happen to equal S at each chosen input. It does not cover a different, truly multi-point function construction or arbitrary malicious correction words. Accidentally outputting S on a number of inputs is not evidence that the latter construction has security. No claim that ordinary hash-only WE is impossible.

## 3. Attempted repair: adaptive corrections rather than adaptive roots

Allow c_j(w),d_(j,b)(w) to depend on the full original certificate. With both roots now known to Open, there IS an efficient honest algorithm for the adaptive corrections: compute the displayed standard DPF generation recurrence. It needs no hidden source evaluator. This is important to distinguish from a purported inaccessible secret algorithm.

But the final correction necessary for recovering the same fixed capability is

    c_final(w) = S XOR F(s_(0,a(w))) XOR F(s_(1,a(w))).  (B)

The two leaf seeds are already known to the public evaluator that generated the corrections. A fixed c_final instead requires their XOR-of-hashes to be identical for every qualifying w. Standard point generation with independent witness-derived roots gives no such invariant. If c_final(w) is supplied by an online generator knowing S, that violates offline setup. If it is generated publicly using an unconditional S-dependent correction, an arbitrary fabricated certificate can generate its own point tree and recover S. A public verification wrapper checking R_x(w) after evaluating (B) provides no cryptographic access control. A hash commitment to all corrections merely moves the unsolved task to supplying authenticated openings for unknown future w.

One candidate multi-address repair is to publish a DPF/interval cover over accepting addresses rather than insist on one point. A cover of the *digest* domain (e.g. work range) has the same input-substitution defect described above. A cover over the *original full certificates* has to be constructed without witnesses and without a public root pair from which accepting addresses can be read. Independent point encodings for every accepting address are not polynomial by virtue of each point having a short encoding; the number of future qualifying certificates is not bounded by the number of release grounds. No attempt to enumerate or sample witnesses was made. A new compact construction for the full accepting set might have additional structure, but neither standard DPF correctness nor one-key hiding supplies it. This is not a lower bound for all multi-point FSS.

## 4. Handoff

The useful distinction is between an efficient public algorithm generating a point tree for any proposed address (possible), and an offline correlation that makes its *final share* coincide with the frozen capability only for genuinely authenticated ORIGINAL source evidence (unimplemented). The fixed-correction adaptive-root idea cannot reach the latter with standard point-tree invariants, even before considering R289-style splices or the full public simulator. Do not try more seed lengths, different address hashes, interval covers on digests, or DPF key-pair privacy tests.

A next genuinely different attempt would have to specify a compact multi-address correlation whose public source-derived evaluation changes the final correction in (B) without allowing arbitrary unauthenticated inputs to do the same. It must prove joint security of ALL public key material, including native VK/message, auxiliary/source coins, siblings and selective openings; extracting an address from a deliberately exposed representation is not arbitrary-adversary extraction. No hidden DPF root, programmable private oracle, source coin retention or independent puzzle is allowed as a substitute. Preserve all three original OR grounds, R316 coverage correction and R225 activation scope, offline N-of-N setup and native endpoint assumptions. No new chain facts or deployment claims.

Static derivation only: no code, agents, empirical checker, source test, or QROM simulation invoked. Rejected before implementation under the anti-spinning rule. No qualifying notification or ordinary PR comment.
