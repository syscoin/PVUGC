# Twin-tree function-sharing release: support leakage and decoy repair preflight

2026-12-05. NONQUALIFYING research iteration. No source-dependent WKEM construction or security claim.

## Provenance and preselection

Actual syscoin/PVUGC PR #1 open, draft, unmerged, same-repository branch research/pq-wkem-validation-20260918, start e118b8bf4baaa01a20f4703ea1a1ec9b3f40e218. Read PR metadata and recent substantive comments (including R225), actual head commit filename and exact-head SPECIAL_SOUNDNESS_TRANSCRIPT_RELEASE_PREFLIGHT_20261205_4cbb29c.md (blob c392ca63b314b53848df82693d1a7f3037c9bd0e). Targeted commit searches for "function secret sharing", "distributed point function", "DPF correction" returned no matches; not proof of novelty or an exhaustive archive search. Note path absent (404) at start. No external literature/web, other repository, new source claims, or consensus tests.

Missing original operation: Build(x_W,S) without future source witnesses, producing a serialized public C, and Open(C,w)=S for every qualifying ORIGINAL witness, including all three independent OR grounds under actual admission/relevance/depth and the R225 native slot/message policy. S denotes the same frozen safe capability; for this preflight S is an arbitrary nonzero lambda-bit mask for a separately authenticated DEM carrying that capability. Full-public security includes both evaluator keys, auxiliary and related capsules, retained source coins, arbitrary QPT and native forgery; a split-server assumption is not permitted.

Selected mathematical change: rather than bitwise independently selectable garbled labels (R289) or low-degree additive private-coefficient evaluation (R327), use two globally correlated hash trees, with a single seed and control bit per tree and per whole input prefix. Evaluate both shares at the SAME source witness path. Try to compile the original verifier as a function sharing key pair for f_x(w)=S if R_x(w), else 0. A common output for all accepting leaves would avoid requiring one canonical source witness. The two keys MUST be jointly public; individual-share privacy is insufficient. This preflight derives the exact generation equations and tries a decoy-support repair before committing to an implementation. The closest prior splice is not assumed to carry over to the single-seed prefix state.

## Candidate A: support-normalized paired GGM trees

Canonical bounded witness encoding has m bits (include length/typing/padding as checked by the verifier). Let R_x be the complete original relation; no simplified branch is being substituted. With security parameter lambda, define a domain-separated hash expansion G(s,b)=(G_s(s,b),G_t(s,b)), a lambda-bit seed and a bit, for child b. At depth i publish common correction words (u_{i,b},v_{i,b}) for b=0,1. Starting from two root pairs (s_j,t_j), j=0,1, evaluate:

    s'_j = G_s(s_j,b) XOR (t_j * u_{i,b})
    t'_j = G_t(s_j,b) XOR (t_j * v_{i,b}).

All scalars times strings mean 0 or that string. The correction words and both root pairs are public. At the leaf use a separate hash Q and public final correction z:

    Out(w) = Q(s_0) XOR Q(s_1) XOR ((t_0 XOR t_1)*z).

An equal pair (same seed and control bit in both trees) stays equal forever; it outputs zero. Inactive means equal pair, not merely equal control bit. Active in the proposed normalized form means unequal control bits. For a single target path, Build knowing that path can choose the corrections to equalize the off-path child of each active node and keep unequal bits on the target child. At its unique leaf set z=Q(s_0) XOR Q(s_1) XOR S. This gives a point function, but is not a source-independent setup.

Attempted generalization: make active nodes exactly the prefixes extendible to a qualifying ORIGINAL w. For each inactive child of an active node p, equality requires, exactly,

    u_{i,b}=G_s(s_0(p),b) XOR G_s(s_1(p),b)
    v_{i,b}=G_t(s_0(p),b) XOR G_t(s_1(p),b).

For an active child, v must instead be the complement of that bit difference to keep control bits unequal. Both roots and both states at any visited prefix are directly computable from the serialized keys. In particular, the entire state is visible even to a malicious evaluator; equality is NOT a hidden label predicate.

Suppose exact support normalization and polynomial Build were achieved. Starting from root, compute both children, choose an unequal pair if present, and repeat to depth m. A nonempty normalized support must have an unequal root and at least one unequal child at each chosen node. At depth m the resulting canonical w satisfies R_x. If the root is equal, no witness exists. This is straight-line polynomial computation, requiring no representation/log from an adversary, no rewinding and no cryptographic hardness assumption. Thus this specific normalized Build would itself enable finding a witness from x (run Build with arbitrary known nonzero S, then traverse). It cannot be the intended algorithm on hard-TRUE statements. For FALSE, the same normalization would distinguish emptiness. This is a support-search obstruction to the proposed construction, NOT an attack on a correct original-source capsule; an actual qualifying witness found independently would legitimately authorize cancellation.

Even disregarding support leakage, common per-depth correction words must satisfy every active parent's equations simultaneously. For two parents requiring equalization of child b, their seed deltas must coincide. For parents requiring opposite bit status, the corresponding bit equations may conflict. A fixed pair of distinct unordered seed pairs with distinct seeds within each pair has independently uniform lambda-bit XOR deltas in an ideal random expansion (including when one seed overlaps); equality probability is 2^-lambda. This is a fixed-input, separately domain-separated random-function observation, NOT a bound for seeds adaptively chosen using G, a concrete SHA theorem or a QPT proof. It identifies the generation condition, not an impossibility of arbitrary structured correlation.

## Candidate B: decoy active prefixes, late cancellation

Repair the support-search leakage by allowing active paths even where no accepting completion exists, including possibly all paths of a FALSE instance. No public early indicator of extendibility. Keep unequal control bits at leaves to distinguish true and false only via Out. Then each active leaf w imposes the exact generation equation

    z = Q(s_0(w)) XOR Q(s_1(w)) XOR S*R_x(w).

For two distinct leaf seed pairs (nonidentical as unordered pairs, each internally distinct), the two hash deltas must have prescribed XOR S*(R_x(w) XOR R_x(w')). If the seed pairs and S are fixed independently of the domain-separated Q, the equality holds with probability 2^-lambda. This restriction is essential: a malicious or adaptive generator could choose correlated seeds, so this observation alone does not rule out a new construction. If the seed pair and control state are reused at both leaves, output is identical there, so an accepting and a rejecting leaf cannot share that joint state. Merely replacing the fixed correction with a public hash of the full path is not an algorithm for computing the required correlated z(w).

An exact repair is to introduce per-prefix correction words and per-leaf final corrections. That drops the simultaneous common-word equations, but now Build has to produce and index the corrections, including the source truth-dependent final values. For the full tree this is exponential in m, and for exact pruning it additionally requires knowing extendibility. It is not a practical hash-only Build. Compressing by reusing a joint state for prefixes is sound only where the suffix functions coincide: with depth-dependent corrections and the same ordered joint state, any common suffix gives the same output. Equality of a public digest of prefixes does not establish equality of those source-verification residual functions. No polynomial-size quotient of the original verifier was constructed.

Try making a final correction evaluator D(C,w) compute z(w) on demand. Since the two leaf seeds are themselves public-computable for arbitrary w, correctness demands

    D(C,w) XOR Q(s_0(w)) XOR Q(s_1(w)) = S*R_x(w).

This is already the original masked source-dependent release function. Publishing an ordinary coefficient S and evaluating the public source verifier before multiplying is not protection; both keys and the coefficient are public. Keeping S private behind an unspecified conditional evaluator just moves the missing operation into D. Similarly, hiding t_j while publicly applying t_j*u requires a new protected conditional operation, not the stated hash-tree evaluator. Providing both shares as secret server state would change the offline model.

## Joint simulator and precise handoff

A conventional independent-share pseudorandomness claim cannot simulate the full paired view. The equal/unequal-state test on BOTH roots and both paths is an efficiently observable relation; a simulator must preserve all its correlations with the source statement, with related capsules and with the native key/message. An independent pair of pseudorandom seeds is not that simulation. In the normalized case even an honest evaluator recovers a witness via support search; in the decoy case the common correction generation equations and simulator are unconstructed. No claim is made about general FSS, unrestricted obfuscation, all hash-only constructions, or oracle-relative impossibility. The fixed-input random-function estimates do not lift to adaptive or quantum queries.

Next candidate must supply a *constructive* global correlation generator for the exact source relation, with decoys indistinguishable from live prefixes in the joint view, and a witness-specific final correction without a secret evaluator or enumerating leaves. If the candidate uses paired trees with shared correction words, check the simultaneous seed and bit equations first. Do not rerun with larger lambda, a different PRG, or a different witness encoding unless the correction generation or full-public proof genuinely changes. An actual accepted native forgery may differ from the exact bytes of S; nothing here addresses that endpoint or malicious setup. Preserve R316 corrected scope and R225 as already documented. No new consensus findings.

Rejected at the construction/security preflight. No checker was executed, no synthetic fixture, no native signature, no source compilation, no practical Build/Open or QPT reduction produced. This note records the mathematical attempted repair, not progress toward a qualifying result. No ordinary PR comment.
