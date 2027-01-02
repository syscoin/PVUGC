# Paired-seed fork/join release — construction preflight

2026-12-20 local date. Actual starting PR #1: syscoin/PVUGC, open/draft/unmerged, research/pq-wkem-validation-20260918, 8317b2dac1834e6c47676c09bdfe288e58a167a7. Read PR metadata and recent substantive comments (including R225), head commit filename and exact PATH_HOLONOMY_RELEASE_PREFLIGHT_20261220_6a25550.md (blob 66cf304a9fa709238c22189bb800c8957f5757e3), R327 blob ab7602bfc54403bf68294034557206f62d69a5dc. A bounded commit-message search for DPF returned no matches; this is not proof of novelty relative to all prior notes. New path was absent at starting SHA (404), and a second PR metadata read confirmed unchanged head. No external web/literature, new Core factual claims, computational checker execution, or agents. Analytic preflight only.

## Selection and actual proposed operation

Missing operation remains classical-PPT offline Build of a serialized capsule and public Open recovering the SAME frozen native capability from EVERY ORIGINAL witness, with arbitrary full-public QPT recovery/forgery reduction. Preserve all three OR grounds, claim/activation/source/LC/work/window/replay bindings, source authentication and R225 endpoint scope. No changed source, online issuer, secret miner data or alternative witness. The prior holonomy proposal identifies paths via public frame potentials, exposing a shortcut; R327 extracts low-degree private coefficient masks from invalid-point evaluations; earlier constrained PRF correction networks mix labels from incompatible witnesses. The proposed mathematical change is a pair of evolving hash seeds with a control-bit difference, using XOR correction words to cause **two distinct live branches to join the same unordered seed pair** even if their individual seeds and controls switch. Dead branches coalesce both seeds instead. This is a nonlinear hash-tree evaluation, not a polynomial mask on arbitrary gate traces, and honest traversal consumes a single immutable complete certificate. The question is whether branch joining can generate the common key without making it independently accessible.

Let n be the public polynomial bound on an injectively padded, typed ORIGINAL certificate. Fix ctx binding the full statement and native message. Use lambda-bit seeds. Define H_i(s,b)=H(expand,ctx,i,s,b), domain separated from G(s)=H(final,ctx,s) and the payload expansion. No assumed properties of concrete SHA beyond syntax for the identities below. Begin with public root states (A_0,0),(B_0,1), A_0,B_0 uniform independent. A live state is a pair with distinct controls; its canonical ordering is by control 0 then 1, not by which of the two evaluators carries it. A dead state has equal seeds and controls. At level i for canonical live pair (A_i,B_i), compute

    U_b = H_i(A_i,b), V_b = H_i(B_i,b), b in {0,1}.
    c_live(i,b) = V_b XOR U_(1-b), d_live=1
    c_dead(i,b) = V_b XOR U_b,     d_dead=0

Each evaluator with current state (s,t) and next certificate bit b computes, using the same selected correction (c,d),

    s' = H_i(s,b) XOR (t*c)
    t' = b XOR (t*d).

Here multiplication by a bit means selecting either zero or the full word. All arithmetic other than hash evaluation is over bits. For a live parent, live child b=0 gives (U_0,0),(U_1,1); live child b=1 gives (U_1,1),(U_0,0). Consequently BOTH children, when live, join the same canonical pair (A_(i+1),B_(i+1))=(U_0,U_1), with swapped evaluator identities when b=1. A dead choice gives (U_b,b),(U_b,b). From any dead parent identical inputs to the common update remain identical regardless of later choices, even when its equal control is 1. This is exact algebra; hash collisions are not needed for the join. It is also correct when a live parent has only one live child. No local label mixing is needed by honest traversal.

Build can calculate all O(n) canonical pairs and both types of correction word at each level without knowing the original witness. Sample independent lambda-bit K and set

    CW = K XOR G(A_n) XOR G(B_n)
    E = sigma_cancel XOR Expand(ctx,K).

Publish root states, both correction-word families, CW, E, ctx, statement, native VK/message and a public algorithm for selecting the live versus dead corrections. Honest Open follows the entire ORIGINAL certificate and its correction selections, then computes

    Z = G(s_left) XOR G(s_right) XOR ((t_left XOR t_right)*CW).
    return E XOR Expand(ctx,Z).

If a complete witness remains live, Z=K exactly; if it has entered a dead state, Z=0 exactly. This solves the algebraic join condition in this particular family rather than hoping unrelated random hashes agree. It is not yet an implementation of the source-dependent selector. One could use an intentionally generous ideal selector for prefix extendibility, or mark all prefixes live until the full bounded original verifier returns its final decision. The latter decision is PPT for a supplied certificate, but is not a cryptographic gate merely because it was called inside Open. The selector's actual semantics do not matter for the following failure.

## Joint-public simulation failure and anti-spinning rejection

Even if the selector is perfectly sound and even if the correction words themselves can only be selected by a complete original-certificate traversal, the public root seed A_0 and the displayed canonical join equation give

    A_(i+1) = H_i(A_i,0)
    B_(i+1) = H_i(A_i,1).

Compute these n times without consulting any selector, source state or witness. Then compute K = CW XOR G(A_n) XOR G(B_n) and recover the frozen payload. This straight-line PPT recovery is independent of whether any live path actually exists. In particular it applies on FALSE statements and on hard-TRUE statements; it needs no adversary query logs, representations, quantum operations, source hash collision or native forgery. Even an ideal prefix-extendibility oracle would not repair the public potential shortcut. Native VK/message permits checking the recovered payload; the exact recovery already suffices to invalidate the capsule regardless of the checking algorithm. A purported simulator replacing E by a fresh random mask while preserving the public root/final-correction distribution is not an indistinguishability argument.

If one changes the terminal word to a privately computed correction available only upon successful source traversal, that is the unconstructed original release gate, not a serialized solution. Keeping a root seed private likewise requires supplying its descendant correlations to every qualifying source witness without exposing a witness-independent route. Publishing both roots in the clear is essential to the above *actual* evaluator. Standard single-party privacy of a two-key function secret sharing or distributed point function scheme does not protect the joint public view required here.

No implementation or parameter sweep of the failed merge rule: the previous public-frame bypass applies at its new canonical seed boundary.

## Try to remove the public canonical seed shortcut by tying expansion to complete prefix

The most direct repair is to change H_i(s,b) to H(expand,ctx,i,p,s,b) with the actual entire certificate prefix p retained in every state. This is a genuinely different correlation rule: even if canonical active parent pairs are identical, expansion depends on p, so the old witness-independent recursion no longer computes a shared successor. The uncorrected (control 0) evaluator cannot be changed by c; it MUST have child seed U_(p,b)=H(expand,ctx,i,p,A_(i,p),b). The correction is applied only to the control-1 evaluator. Thus a common unordered successor pair {L,R} over all live prefixes and children is possible only if every uncorrected U_(p,b) lies in {L,R}. This is an exact necessary condition even if the correction words may be chosen separately for every prefix. In a domain-separated classical random oracle, three distinct expansion inputs chosen before their outputs are revealed produce three different values except with probability at most 3*2^-lambda. More generally among Q adaptively queried distinct inputs the probability of any repeated output is at most binom(Q,2)*2^-lambda (classical query transcript bound). Distinct p values ensure distinct inputs at a live split even if the incoming seed is reused. The bound assumes the indicated inputs are actually queried, not that it is efficient to find three qualifying ORIGINAL witnesses. It is not a QROM theorem or a lower bound on every possible hash-based compiler.

One may instead allow different unordered terminal pairs and hope the final XOR correction absorbs the difference. For the single fixed CW above, equal K requires

    G(a) XOR G(b) = G(c) XOR G(d)

for any two live unordered terminal pairs. For distinct unordered pairs of distinct seeds, this equality imposes a nontrivial XOR equation on the independent final-hash outputs (two distinct values if one seed is shared; four if not). With a fixed independent classical random oracle and Q distinct final inputs queried adaptively, a union bound over all candidate pairs of pairs is at most Q^4*2^-lambda: label the distinct query outputs in order, choose the last index in each nontrivial XOR equation, and condition on all earlier outputs; the last is uniform. A degenerate equal-seed pair has XOR zero and would require a collision for a nondegenerate pair to match it. This is a restricted hash-finalizer identity, not a general impossibility claim. If all pairs degenerate, CW itself is K. Choosing per-prefix terminal corrections would require making the common K accessible through a compressed authenticated map over all qualifying ORIGINAL prefixes. A table over accepting certificates is not PPT in general and Build does not know future certificates. A public hash tweak of CW does not by itself supply the required correlated secret mask.

The next constructive direction, if pursuing paired seeds, must abandon the invariant that one evaluator's uncorrected child is a publicly hash-expandable function of a known canonical parent. It must give BOTH an actual polynomial serialized **correction mechanism acting on both seed states** and a joint simulator; the required equality is across distinct entire qualifying source traces, not just local bit branches. A two-sided update with publicly computable canonical parent and public fixed corrections still admits the prior shortcut. An update using source-specific hidden corrections must specify how they are generated before those sources exist and are obtained by public Open without raw secret evaluation or accepting a fake prefix. Do not sweep correction lengths or try additional public prefix hash placement until that operation is explicit.

## Disposition

No qualifying constructive advance. Exact fork/join recurrence and its repair analysis are preserved as regressions, not counted as progress. No original source verifier execution, actual native signatures, full malicious setup, QPT proof, or sibling-capsule simulation. No ordinary PR progress comment. Original three grounds, R316 coverage correction, and R225 activation-portability scope remain unchanged. No production changes or deployment claims.
