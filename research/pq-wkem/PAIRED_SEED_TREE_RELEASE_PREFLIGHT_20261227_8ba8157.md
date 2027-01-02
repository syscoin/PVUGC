# Public paired-seed tree source release — analytical preflight (nonqualifying)

2026-12-27 UTC. Actual PR #1 open/draft/unmerged, repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918; start and recheck head 8ba81578d1f565ebf692d6c3785aa45209dca550. Read PR metadata, recent substantive discussion (R153/R176/R177/R225), exact-head MPC_VIEW_CANONICALIZATION_PREFLIGHT_20261227_11034cb.md (blob 41f5bcfb9bca750b1da0e72cf0eea9cfd1631bdd) and the exact-head whole-certificate metric, forward-only execution label, statement-bound equivocation and OR transcript notes. New path at recheck returned NOT_FOUND/404. No external literature, new Core source claims, agents, empirical tests, or native signature generation. Analytical construction/repair selection, not a historical novelty claim.

## Selection before implementation

Missing operation: map each complete original qualifying evidence string to the same fixed safe native cancellation capability using a serialized public hash-only capsule, without knowing future witnesses at Build. Try a paired-seed tree (point-function secret sharing style) in which the two public keys' differential state cancels on rejected paths and supplies one common correction on accepting leaves. Unlike per-occurrence garbled labels, the evaluator consumes a single ordered padded witness and evolves a paired state; no low-degree private-coefficient oracle is used. The mathematical change is the absorbing equality of a pair of seed/control states, rather than separately reusable local acceptance labels. Test whether point-function generation can be generalized from one hidden target to the entire ORIGINAL relation while both keys are exposed, not merely whether either key is individually pseudorandom. Do not implement fixtures if that repair fails.

Let x encode the complete original claim and three independent OR grounds; let R_x(w) be its full bounded relation. Use an injective padded length-m encoding of original evidence, preserving parsing, source authentication, relevance and maturity. ctx binds x, the fixed native checking context and activation scope, and capsule identifier. Let lambda be the seed and mask length. G_i(ctx,s) expands a seed into (s_L,u_L,s_R,u_R), with seeds lambda bits and u bits; the two sides use the same domain. H_f and H_mask are independent domain-separated ideal hashes in the analysis, not a concrete SHA security claim. S is the fixed native capability, not assumed uniform. Multiplication of a bit by a string below means select either that string or zero. All additions are XOR.

## Explicit point-function baseline

Build for a **known target** alpha in {0,1}^m and secret K in {0,1}^lambda would sample independent roots s0,s1, with control bits t0=0,t1=1. For each level i, expand both active states into raw children (v_b^j,u_b^j), b=0,1 and j in {0,1}. Set j*=alpha_i and j-=1-j*. Choose correction words:

    d_i = v_0^(j-) xor v_1^(j-)
    c_i^(j-) = u_0^(j-) xor u_1^(j-)
    c_i^(j*) = u_0^(j*) xor u_1^(j*) xor 1.

For each side b and selected bit j, public state evaluation is

    s'_b = v_b^j xor t_b*d_i
    t'_b = u_b^j xor t_b*c_i^j.

Where t0 xor t1=1 the losing child has equal seeds and control bits; the chosen child retains unequal controls. Where two parent states are equal their children remain equal, because the expansion and corrections are identical on both sides. At the known target leaf choose

    D = K xor H_f(ctx,s0*) xor H_f(ctx,s1*).

Here s_b* denotes the final active seed on side b. The serialized public capsule contains both root states, all correction words, D, and M=S xor H_mask(ctx,K). Open follows both roots on the input evidence string w and computes

    z_b = H_f(ctx,s_b(w)) xor t_b(w)*D
    K' = z_0 xor z_1.

For w=alpha, K'=K. All off-target strings yield K'=0 because both states agree. Use a nonzero uniform K if needing to distinguish the zero value; that does not affect the preflight. A post-decryption verifier is not a security gate. This is a classical PPT point-function evaluator, not a Build(x,S) for future witnesses: its generator requires alpha and it covers only that exact string.

The ordinary point-function privacy goal protects a single key held by a noncolluding evaluator. With both serialized keys public, the active target is exposed: expand both children at each level and choose the unique j with t'_0 xor t'_1=1. Repeating m times reconstructs alpha and then K using only public values. This proof is deterministic and does not depend on hash inversion, hidden coefficients, gate-label mixing, or a QPT extraction theorem. If alpha is a fabricated or auxiliary puzzle target, the recovered path is not original evidence. If alpha is real original evidence known to Build, releasing that evidence as well as S is not the original unknown-future-witness setup. Treat the point-function construction solely as an explicit baseline for the attempted generalization.

## Multi-witness repair: live-prefix semantics rather than one target

Try to generalize the differing-control invariant. Define Live_x(p)=1 iff p is a prefix of some length-m original w with R_x(w)=1. Require t0(p) xor t1(p)=Live_x(p) on every prefix, with equal states for dead prefixes. This would remove the arbitrary canonical target: any original witness could follow its own branch and an invalid prefix would cancel. It is a source-specific predicate, not a claim that a generic NP compiler is required.

Two separate problems emerge before any implementation:

1. **Exact pruning is a public witness search algorithm.** On a true x, starting at the public roots, expand both children and pick any one whose control difference is 1. Because Live_x is exact, a live nonterminal prefix always has a live child. Induction gives a length-m original witness in at most 2m child-pair evaluations. The root control difference also decides whether a witness exists if the invariant includes the empty prefix. A builder that unconditionally uses unequal root controls cannot maintain the invariant on false instances. If root feasibility is computed otherwise, it requires its own construction. For a hard-source distribution where no polynomial algorithm can obtain original evidence from x and independent setup randomness, such a Build plus public greedy descent would already contradict that hardness. If the recovered leaf is genuinely qualifying, that is not an unauthorized native forgery; the problem is instead that setup became a public source-evidence finder, contrary to the intended hard-TRUE premise. No generic complexity separation or source-specific unconditional hardness theorem is claimed.

2. **Depth-global corrections do not implement the live-prefix tree.** At every active parent p with t0 xor t1=1, synchronizing a losing child j requires d_i=v_0^(p,j) xor v_1^(p,j). A single d_i must simultaneously equal the corresponding raw differences at every losing child of every active parent at this depth. Even within one parent, if both children must be dead, it must equal both raw differences. Control corrections c_i^j likewise must satisfy all desired next control differences for each direction. A standard point-function generator has only one active parent per depth, so its single-losing-child calculation cannot be substituted here. For two losing child pairs with four distinct hash-expansion seed/direction inputs fixed independently of that level's ideal expansion outputs, the raw seed differences are independent uniform lambda-bit values, and exact simultaneous synchronization occurs with probability 2^-lambda. This is a conditional calculation for this fixed-input experiment, not an adaptive QROM bound; correlated inputs and adaptive selection need separate analysis. Publishing per-prefix correction rows would require building the live tree from future evidence; an unrestricted full binary tree is exponential in m. We do not assume the actual original relation has exponentially many live prefixes in every instance, nor rule out a special compressed representation; it would need explicit algorithms independent of future witnesses.

The first issue persists even if the second is granted away by an ideal correction generator. Avoid exact pruning by permitting spurious active prefixes with no valid descendants: greedy search then need not find a witness efficiently. Such a repair requires a new polynomial public correction generator that causes all invalid leaves to cancel but preserves all valid leaves, without giving the evaluator a separate public K-bearing representation. The ordinary point-function formulas implement no such generator. The original source verifier is public and may run at leaves, but evaluating an if-check on a supplied witness after K recovery is not a cryptographic repair.

## Common terminal correction and simulator

Even granting an approximate-pruning transition compiler, every accepting leaf w with unequal controls needs the same D, so

    H_f(ctx,s0(w)) xor H_f(ctx,s1(w)) = K xor D.

If two accepting leaf states have different unordered pairs of distinct seeds, and those seed pairs are fixed independently of H_f, equality of the differences has probability 2^-lambda (their symmetric difference contains at least one independent uniform hash output). If a pair has equal seeds, its difference is zero; the same conditional equality bound applies against a distinct-seed pair. This calculation is not a full adaptive security proof. It identifies the exact terminal normalization required by this serialization. A single shared terminal pair would solve the equation mechanically, but making its seed values publicly computable independently of genuine evidence immediately exposes K from D. Keeping the pair inaccessible requires an actual public source-dependent transition compiler leading all and only valid leaves to it. Neither the ordinary point-function correction procedure nor an accepting-bit gate implements this. Replacing the final correction with a separate row for each valid witness requires knowing those witnesses at Build; a compact alternative needs new mathematics.

The joint public simulator cannot be justified by single-key FSS privacy: both roots and all correction words are visible, and the public paired traversal distinguishes support. The mask M is correlated with the real native signature and public verification context. Once K is exposed, ordinary hash masking no longer hides S. No independent joint simulator for a generalized multi-witness correction system, including native VK/message, source commitments, retained malicious coins, auxiliary input, siblings and selective openings, has been constructed. No arbitrary QPT recovery/accepted-forgery reduction is claimed.

## Disposition and next equation

A useful continuation would need a different explicit serialized hash-only transition mechanism with polynomial Build from x alone, not knowing the future witnesses, whose public evaluation on each complete original w reaches a common secret correction class, but does not expose an exact publicly navigable live-prefix oracle or publicly known terminal key. It must address dead active prefixes, correlated/adaptive transition inputs, terminal normalization, and joint simulation together. Do not rerun standard point-function generation, vary seed length, repeat single-key privacy experiments, or enumerate larger trees as progress. No source claims are changed. Preserve all three independently sufficient challenge grounds, R316 coverage-only correction, R225 explicit native endpoint scope, real source authentication and relevance, same safe native capability, malicious setup/DA and arbitrary QPT false/hard-true recovery and accepted-forgery obligations. No qualifying advance, no ordinary PR comment, no automation change.
