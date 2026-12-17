# Paired public function keys and dummy-frontier repair — 2026-12-03

NONQUALIFYING static constructive preflight. No original-source WKEM, full-public QPT reduction, native signature, implementation, or PR comment.

## Selection and provenance

Actual PR #1 start and pre-write check c18288f1bdaae5ccb2f1a22f33907b23d3de4b87, open/draft/unmerged, syscoin/PVUGC research/pq-wkem-validation-20260918. Read metadata, recent substantive discussion R176/R177/R225, exact head REGISTER_REKEY_CONTEXT_MERGE_PREFLIGHT_20261203.md (blob dc9cc446f03a4dbd50d57c39b7194d08972aa54c), CONSERVATIVE_PREFIX_SHARE_RELEASE_PREFLIGHT_20261203.md and COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md. Narrow commit searches "function secret sharing" and "distributed point" returned no matches, not a novelty claim. New destination absent (404). No web, no new Core source claims, no external agents, no executed checker; derivation is static.

Missing original operation: witness-free serialized polynomial Build(x,S), public Open(C,w) for EVERY original qualifying certificate w returning the same frozen native capability S. Mathematical change from the prior register rekey carrier: try **two jointly public function keys** evaluated on the entire witness, with release as their final output difference, not transplantable local register labels or a sum of independently chosen local shares. Let V_x(w) be the actual bounded ORIGINAL verifier with canonical parsing; it must include the three independent OR grounds, not just a tag difference. Desired functions satisfy

    Eval(K_0,w) XOR Eval(K_1,w) = V_x(w) * S.

Here multiplication is by the Boolean accept bit, with the zero string on rejection. This equation alone is correctness, NOT a new independent assumption, algorithm, or security theorem. In particular ordinary function secret sharing with one key private does not justify publishing both keys. Test a concrete hash-tree implementation and a dummy-frontier repair for the paired view before any code.

## 1. Concrete hash-tree starting point

A standard two-seed correction tree can share the point function F_alpha(w)=S if w=alpha else 0, for a KNOWN alpha of length m. The following derivation works over bitstring XOR and spells out the operations. Independently sample root seeds s_0,s_1; root control bits t_0=0,t_1=1. For each level, expand each seed with a domain-separated hash PRG to two child seeds and two child control bits. Call those (u_{ib},v_{ib}), i,b in {0,1}. At the distinguished prefix let a be the next bit of alpha and ell=1-a. Publish correction words

    D = u_{0,ell} XOR u_{1,ell}
    e_b = v_{0b} XOR v_{1b} XOR [b=a].

At that prefix the two control bits differ, so the child update on either side is

    s'_i = u_{ib} XOR t_i D,
    t'_i = v_{ib} XOR t_i e_b.

The losing child has identical seeds and identical control bits on the two sides. The kept child has opposite control bits. Build tracks the kept child pair, then repeats. Descendants of a coalesced pair remain equal under every public correction, for any hash output. At the final kept pair, publish

    Z = S XOR H(out,ctx,s_0) XOR H(out,ctx,s_1).

Each function key consists of its root state plus the common corrections and Z. Eval follows its chosen input bits and returns H(out,ctx,s_i) XOR t_i Z. XOR the two outputs: off the distinguished path equality gives zero, on the kept path t_0 XOR t_1=1 gives S. This is an explicit classical hash-only polynomial algorithm for a known point, not a WKEM.

With both keys public, an adversary starts at the two roots, computes BOTH children at each step, and selects the UNIQUE child with t'_0 XOR t'_1=1. In m expansions it finds alpha and in one final evaluation recovers S. This uses only the serialized public bytes, no hash guesses, no representation volunteered by an adversary, no inversion, no quantum rewinding. It is not a failure of the standard single-key FSS guarantee. If alpha itself were a complete ORIGINAL certificate then Build would already have had that certificate, and extracting it is not a counterexample to the requested certificate-or-break implication. The defect for the intended application is witness-free Build and preservation of a hard-TRUE instance, not the point-function correctness.

Using a known source commitment y as alpha instead does not solve that defect: Eval is a public function of its input y, so it returns S on y directly, without an authenticated preimage. Computing y from a supplied header first in honest Open is not an enforcement mechanism. This also applies to a known output threshold or a selected tag digest. No such replacement of original evidence is allowed.

## 2. Attempt to move from a known point to the original verifier

One possible generalization would make t_0(p) XOR t_1(p) indicate whether a witness prefix p has some accepting completion, with losing subtrees coalesced and all leaves corrected to the same S. Unlike the register splice, this would operate on an entire prefix state. But public evaluation of both child states yields a deterministic polynomial witness-search algorithm whenever the root is live: greedily follow a live child until a complete w with V_x(w)=1. It works even when multiple children are live. Therefore any witness-free classical polynomial Build that correctly realizes this invariant for hard-TRUE original instances already implies classical polynomial original search on those instances. This is a conditional implication, not a hardness proof for the real source or a universal WE impossibility. It also explains why merely replacing known-point correction with a purported private accept-frontier generator is not constructive. The generator would itself require the unknown completion information or a separate way to hide the frontier from both public keys.

## 3. Dummy-frontier repair and concrete missing equation

Instead keep both children apparently live even for rejected subtrees, by using independent dummy seed states rather than equalizing them. This defeats the particular greedy t-difference test if the true/dummy distinction is absent from the entire prefix view. Consider the following exact candidate terminal formula, with two seed states s_i(w) computed by public hash expansion, and control bits deliberately differing on every leaf:

    Eval_i(w)=H(out,ctx,s_i(w)) XOR t_i(w) Z.
    M(w)=H(out,ctx,s_0(w)) XOR H(out,ctx,s_1(w)).
    Eval_0(w) XOR Eval_1(w)=M(w) XOR Z.

For a single common Z, simultaneous correctness requires M(w)=Z on every rejected w and M(w)=Z XOR S on every accepted w. Independent dummy states at two distinct rejected leaves have independent uniform output masks in the ideal independent-output random-oracle experiment (condition on the four distinct output-domain inputs). Their chance of equality is 2^(-L) for L-bit outputs; hence a single correction does not implement the dummy repair. This is a diagnostic distribution, not a theorem about concrete SHA or arbitrary adaptively correlated seeds.

Try an explicit public leaf correction instead, retaining the no-coalescence tree and setting

    Z(w)=M(w) XOR V_x(w)*S.

The independent-mask portion M(w) is already public-computable from both function keys. Build must now serialize the second part of Z(w) without exposing S: an ordinary public evaluator with S as a constant is not hidden. A table requires one entry for every w and does not meet PPT original Build. A common injective remasking of both state encodings cannot hide the equality relation in the coalescing version. Independent public remaskings are invertible by the same public observer if the evaluator has their inverse; if the inverse is withheld, the candidate has no terminal normalization algorithm. Hiding a retained secret in a purported constrained evaluator simply restates the original obligation.

Alternative dummy repair: share a terminal verifier-state correction instead of a leaf correction. In a read-once ordered branching program with explicit state set, independent dummy states can be routed through the program and normalized at its terminal states using ordinary precomputed hash-encrypted rows. But the explicit polynomial branching program has polynomial-time reachability and produces a satisfying input on any TRUE instance; it cannot be assumed to compile a general hard-TRUE original relation while preserving witness consistency. For a fixed order, even testing equality of two m-bit strings with all first-string bits read before second-string bits requires at least 2^m distinguishable middle states: if two distinct first strings reach the same state, appending one as the second string causes one correct acceptance and one incorrect acceptance. This example is order-specific, not a lower bound for the real source verifier or every order. Changing to a read-many compact representation requires binding repeated bits; the exact previously recorded register context merge rules out reusing those local transition rows unchanged. No additional fixture or larger state test is justified.

The mathematical operation left by this repair is a succinct pair of public state-transition descriptions whose final differences implement V_x(w)*S while intermediate joint states are indistinguishable between genuinely live and dummy frontiers. A simulator must generate the entire pair of keys and correlated corrections, not simulate each FSS key separately. No such operation is supplied by independent hash expansions or by the above terminal repair. A new candidate should change the terminal correlation, not just add seed lengths, branch tags, public remasking, or further local FSS keys.

## 4. Scope and handoff

No complete Build/Open for ORIGINAL source evidence, FALSE full-public simulator, hard-TRUE arbitrary recovery/native same-message forgery reduction, or QPT security theorem. The starting construction is only known-point FSS with public-key-pair analysis; the candidate repair is rejected by its correctness equations before implementation. No claim that FSS generally cannot support public pairs or that all hash-only WE is impossible. No source predicate weakened and no actual Bitcoin/Syscoin challenge fabricated. R316 remains stale-reference coverage only. All three original OR grounds, exact claim/anchor/window/relevance, authenticated finite burn refutation, malformed-carrier typing and LC maturity, R225 slot-global versus activation-bound endpoint scope, one-honest N-of-N useful setup/erasure and all-contribution release, source-coin retention, auxiliary/related-capsule/selective-opening correlations and native authorization remain required. Publication is preservation only, not a qualifying missing advance.
