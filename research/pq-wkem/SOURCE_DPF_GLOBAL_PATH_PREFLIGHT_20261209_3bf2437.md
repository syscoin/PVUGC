# Source-conditioned distributed point functions: global-path preflight (2026-12-09)

NONQUALIFYING research iteration. No secure ORIGINAL WKEM, native signature, or arbitrary-QPT extraction claim.

## Selection before implementation

PR syscoin/PVUGC #1 actually open/draft/unmerged, same-repo branch research/pq-wkem-validation-20260918, start and pre-write head 3bf243721c321367e7f6f61fea2d0fa65c12d031. Read PR metadata, recent substantive discussion through R225, head commit metadata (one research note), and SOURCE_TRANSCRIPT_CROSS_EXTRACTION_PREFLIGHT_20261209_0352805.md at this exact head (blob 154e6e67edf52a98d368a8a99d3c7c77099de463). Narrow repository commit searches for "distributed point function", "fuzzy extractor", "conditional disclosure", "function secret sharing", "degree collapse", "randomized reduction" found no matches; this is not exhaustive novelty verification. New note path absent at start (NOT_FOUND 404). No external search, Core source read or new consensus assertion, agents, native signature or execution fixture. Static construction and repair preflight.

Missing ORIGINAL operation: witness-free classical PPT Build_inc(x,S), public Open_inc(C,w)=S for every qualifying original w with one frozen safe native capability S, plus full-public FALSE/hard-TRUE security and arbitrary recovery/accepted forgery reduction. Source checking must control the release cryptographically.

Mathematical change relative to R289/R303: use two jointly correlated hash-expanded trees indexed by one entire canonical original certificate, not separately reusable per-variable/per-occurrence input labels or private-coefficient evaluator. A successful point evaluation is a single consistent bit path. Try to make a correction-word sampler whose active leaves are exactly the ORIGINAL valid certificate set. This does not assume a secret evaluator, or use a new independent challenge. Test both setup and joint-public simulation before any implementation or parameter work.

## 1. Concrete hash-only point carrier

Fix canonical padded certificate length n, injective encoding of original certificates with length and branch tags, and the original verifier R_x. This is symbolic input to the construction, not an implemented source verifier. Let S be an L-bit capability (or an independent uniform L-bit encryption key for it). Domain-separated hash expansion G on lambda-bit seeds returns two (lambda-bit seed, one-bit control) pairs. H_out expands to L bits. All encodings and domains fixed, with ctx/capsule ID. XOR of bitstrings denoted +; multiplying by a control bit means choose the string or zero. No claim about concrete SHA's PRG or QROM reduction is needed for the identities.

Point-generation Gen(alpha,S), for known full n-bit point alpha:

- Independently choose root seeds s_0,s_1; root controls t_0=0,t_1=1.
- At each level i, expand both current active seeds to (s_b^0,t_b^0,s_b^1,t_b^1) for b=0,1. Let k=alpha_i, l=1-k.
- Publish common seed correction c=s_0^l+s_1^l, and control corrections d_l=t_0^l+t_1^l and d_k=t_0^k+t_1^k+1.
- For each side update on active branch k: new s_b=s_b^k+t_b*c, new t_b=t_b^k+t_b*d_k, using the OLD parent control in both equations.
- At terminal active pair publish z=S+H_out(s_0)+H_out(s_1).

Key K_b contains its initial seed/control, all common correction words, and z. Eval(K_b,v) traverses the full supplied n-bit v with the exact same seed/control update on selected branch v_i, using d_{v_i}. Return H_out(s_b)+t_b*z.

Correctness: at an active pair, t_0+t_1=1. On losing branch the updated seeds coincide and updated controls coincide; on keeping branch the control XOR remains 1. At an already inactive pair, equal seeds and equal controls yield identical updates on either branch. Therefore, with BOTH keys, Eval(K_0,v)+Eval(K_1,v)=S if v=alpha, else 0. This is a deterministic identity, not a claim of security for both keys.

An explicitly enumerated witness set A can be handled by independent point key pairs for each distinct alpha in A; sum their evaluations over GF(2). Every v in A returns S, every v outside returns zero. If using actual S, no encryption needed for the identity; if using a nonzero uniform K to mask S, then output zero on no hit and reject by appropriate checking. This explicitly achieves same-value correctness only for the known enumerated set, which is NOT an admissible original-source sampler.

## 2. Joint-public view and the exact missing sampler

The point carrier normally hides alpha from either single key, NOT from both. Holder of both keys computes BOTH child control XORs at every active prefix. Exactly one is 1. Follow it. This deterministically yields alpha in n expansions (and the entire terminal output S). Seed equality is not needed on the active branch, so hiding equality by randomizing seeds is not sufficient. The root controls and every correction word are public. The attack requires no internal adversary state, no malicious source coin, no quantum access and no occurrence-label splice.

For the explicitly enumerated version, the extractor finds each point independently. If they are genuine original witnesses, this gives an original certificate but makes them public from C alone, rather than providing release on future source evidence. More importantly Gen required these actual witness bytes beforehand. Neither a key sampler for hard-TRUE instances without a known certificate nor a Build before the future histories exist has been constructed. Security on the explicit empty set does not establish a source sampler that knows when to publish no active points. No conclusion about general FSS or hash assumptions.

Attempted repair: represent the active point set directly by R_x rather than enumerating A. A conventional active prefix is any prefix p extendable to some v with R_x(v)=1. The desired active-child flag is

    a_x(p,b) = OR over suffix q of R_x(p || b || q).

This is not the original efficient full-certificate verifier. It is a search/existence predicate. Even computing the root flag distinguishes TRUE from FALSE. A publicly recognizable active-child structure with at least one active child whenever an active internal node has a valid extension yields a genuine accepted certificate by greedy descent; if the Build producing it is efficient, Build itself can do the same. This is not the desired hard-TRUE capsule. The original source-specific search problem could be easier than general NP; no NP-completeness or universal impossibility claim is made. In the target, Build must not require solving it, especially for unknown later evidence.

The prefix tree can have exponentially many distinct prefixes even when R_x is small. Recursively expanding it, then pruning using full-certificate checks, is already excluded by the complete-state/witness-table regression. Reject that variant before implementation.

## 3. Attempted nonlinear, globally keyed correction repair

To avoid locally recognizable active children, try replacing the public correction words with a public hash-only correction circuit D_x(p, whole_v, i) giving c,d_0,d_1,z as needed. Hash a complete canonical v in the domain of the controls so they cannot be combined from different original witnesses. Keygen can publish the full verifier, but not a private circuit holding S. This is a new proposed sampler, not a security assumption.

Three possible concrete interpretations must be separated:

A. Public prefix-based correction: D_x depends only on p. Both child expansions are publicly reproducible, so the above point-carrier descent still applies whenever one active child per active parent is imposed, and the generalized active-tree existence problem is unchanged. A single active route also loses every-witness completeness if multiple witnesses are valid.

B. Whole-path masking of both controls: choose common m_i(v)=H("global-control" || ctx || i || v) truncated to one bit, replacing t_b by t_b+m_i(v) on both sides. Their XOR remains t_0+t_1. If this is only a change of representation and D_x publishes ordinary point corrections, all unmixed states remain computable from the ordinary roots and corrections; no security improvement. If masked controls actually drive transitions, then for a given correction c the two seed differences still satisfy
    (s_0^j+(t_0+m)c)+(s_1^j+(t_1+m)c)
      = s_0^j+s_1^j+(t_0+t_1)c.
The common mask cancels in this difference. Future expanded seeds may differ from the original unmasked tree; ordinary point correctness no longer follows, since G is nonlinear. Repairing corrections for each v requires joint constraints for all valid paths, not a published prefix sampler. No promise that the original z remains correct on any path after such a change.

C. Fully nonlinear whole-v correction circuit, with no ordinary point keys exposed. The desired identity becomes
    F_0(C,v)+F_1(C,v) = S for every R_x(v)=1,
with no efficient unauthorized recovery from C. The standard point construction cannot generate its terminal word z without the actual active seeds. Generating a fixed z with same terminal difference for all accepted v, or a public v-dependent correction z_v that accomplishes it without leaking S, is exactly the original missing joint correlation. A circuit holding S and multiplying it by R_x(v) is not a hash-only public release construction: its constants or secret evaluator remain exposed/unimplemented. A public verifier after extracting a candidate from the raw correction is not a cryptographic gate. A random oracle programmed at every qualifying v is not real PPT Build. No new primitive assumption is accepted here.

Thus the global-index point carrier avoids the *specific* issue of mixing occurrence labels in its explicitly generated point identity, but its normal security is single-key, and neither the public paired key distribution nor the attempted whole-path repair supplies the required witness-independent sampler. No reason to instantiate larger trees or optimize masks. Reject before an implementation.

## 4. Original-source implications and handoff

The three OR branches retain their original scope. For BTC work, using a distributed comparison function on the cumulative-work integer would authorize the public numerical interval, not authenticated competing headers and exact work calculation; a claimed work integer can be invented. For missing/invalid burn, selecting a point for the claim or a commitment root is not equivalent to a complete authenticated finite refutation. For SYS inconsistency/tag fault, a pair of differing hash values is not an authenticated incompatible history at the relevant LC depth. Index only by the entire original certificate if this direction is revived; no forced common preimage, unrelated puzzle, new issuer or retained source secret. No new Core source claim. R316 coverage-only correction and R225 slot-global versus activation-bound endpoint decision unchanged.

A worthwhile repair would need an actual efficient, witness-independent correlated hash-tree sampler with BOTH keys/public material simulatable jointly in the full public game and without a recognizable acceptance-prefix frontier. It must prove all accepting leaves give the same native capability, and arbitrary recovery/accepted native forgery implies a qualifying original witness or justified QPT break (not voluntary path output). Single-key pseudorandomness cannot be lifted to the pair; public simulation must include native VK/message/checking key, aux/source commitments and malicious retention, siblings/selective openings. This formulation is a target for construction, not a standalone primitive assumption or solved lemma.

No change to source admission, setup one-honest erasure/useful completeness, assertion/graph binding, all fixed contributions, off-chain evidence, exact native safe message, windows, DA, censorship/propagation or malicious setup requirements. No proof of general impossibility. No tests, native signature, QPT theorem, implementation or qualifying user notification.
