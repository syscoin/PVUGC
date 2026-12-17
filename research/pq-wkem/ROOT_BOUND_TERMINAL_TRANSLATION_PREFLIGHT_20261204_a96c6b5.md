# Root-bound terminal translation preflight — 2026-12-04

NONQUALIFYING. Static construction selection and a specific terminal-decoder repair check; not a secure WKEM, general impossibility, or source-consensus finding.

## Continuity and candidate selection

Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start a96c6b50c5b319ddadc29f143556578b22c98319. Read recent substantive discussion (R153/R176/R177/R225), exact-head GENERATOR_BLIND_GATE_PREFLIGHT_20261204_30705cd.md (blob e9b91298cd99739e42ff9002793209fcae34c83f), SOURCE_TRAPDOOR_EQUIVOCATION_PREFLIGHT_20261204_d71307a.md, FIXED_VIEW_COMPLETION_PREFLIGHT_20261204_0d7c760.md, and PAIRED_SEED_TREE_RELEASE_PREFLIGHT_20261204_38d597e.md. Checked new path absence (404), then re-read unchanged PR head. No external literature, web, other repositories, source changes, agents or executable tests.

Missing operation: serialized classical-PPT Build(x_W,S) before future ORIGINAL qualifying evidence, public Open(C,w)=S for every qualifying ORIGINAL w, with the same safe native cancellation capability S. Keep complete V_x, including three independently sufficient OR grounds, genuine admission and claim/window/depth relevance. No canonical source witness, no retained evaluator, no change to R225 endpoint scope.

The preceding generator-blind proposal exposed secret orientation through local output equality, and publicly invertible frame transfers preserve old splice attacks. Try instead a terminal-only translator for noncanonical, ONE-WAY root-bound handles. A global source commitment r(w) (injective typed evidence encoding hashed with context) is propagated by the envisioned traversal. Build chooses a hidden uniform lambda-bit terminal seed k and publishes correlated translator C_T. The intended source traversal returns only z=H("terminal",ctx,k,r(w)) on a qualifying w, never the common k. Distinct roots then give distinct noninvertibly related handles. No local normalizer, public reversible frame, pair of output labels or independently selectable correction per occurrence is proposed. The exact new subproblem is whether an ordinary public terminal translator can collapse all these fresh keyed hash handles to one fixed native capability without restoring a bypass. Analyze even granting the desired source traversal for this preflight; it is NOT a constructed interface or an assumed independent primitive.

## Root-oblivious translator proposal and explicit preflight

Use a domain-separated random oracle H with lambda-bit outputs, idealization only. Build_T(x_W,ctx,S) makes at most q_B classical oracle queries and emits C_T; retain k only for the following analysis, not as an online service. Seek an ordinary classical-PPT decoder D with at most q_D classical oracle queries, with the root-agnostic translation identity

    D^H(C_T,r,H("terminal",ctx,k,r)) = S

for every m-bit r (or uniformly random r with probability 1-epsilon), with the intended traversal responsible for ensuring that only a qualifying original witness obtains the corresponding token. D does not take w or any private state. This is a specific proposed modular interface: root-agnostic terminal normalization is the explicit stronger correctness premise. It is NOT a required property of arbitrary WKEM. If the honest output is randomized, epsilon includes decoder coins. All public checking data and native context are inputs to C_T/D; no assumption of their independence from S.

There is an explicit classical attack on this interface even if the source traversal would be perfect:

    choose uniform m-bit r and uniform lambda-bit z
    run the public D(C_T,r,z), recording its OWN oracle queries
    put its output in a candidate list
    for each terminal-domain query with this ctx and r and a seed a:
        compute z_a = H("terminal",ctx,a,r)
        run D(C_T,r,z_a) with fresh honest coins
        add the output to the list
    return a candidate accepted by the fixed native VK/message, if any

The loop can use the original decoder coins instead of fresh ones, so the same tape may be retained and replayed by this attack. It does not instrument an external adversary, request any representation or log from it, or rewind a quantum algorithm. D is the public classical honest code. If exact recovery rather than accepted authorization is measured and S is not uniquely verifiable, choosing a uniformly random list element loses at most a factor q_D+1.

Proof: choose r after Build. Conditional on its full classical query transcript (including the final k), probability that the terminal-domain cell Q=("terminal",ctx,k,r) was already queried is at most q_B/2^m. The condition is valid even if k is selected adaptively during Build, since the random r is sampled subsequently. On the complementary event Q is fresh: condition on the Build transcript and on r. Couple two oracle tables identical except at Q, using independent uniform values U,V there. In the real decoder experiment use table with H(Q)=U and input U. In the fake decoder experiment use table with H(Q)=V and input U. Build's output is identical in the coupling. The two evaluations with identical coins coincide until the first query to Q.

If the real decoder does not query Q, its output is identical in the fake run. Thus when real correctness holds, that output is S and the first list entry succeeds. If real decoder queries Q, the fake execution records the same first query (including its actual seed k). This gives a candidate a=k without guessing a secret oracle address. Running D on H_fake(Q)=V in the actual fake oracle is then an honest root-agnostic translation. Its failure probability on that experiment is bounded by epsilon (unconditionally; do not presume correctness conditioned on the hit). A union bound over both real and fake honest-correctness failures and the previously queried event gives probability at least 1-2*epsilon-q_B/2^m of a list containing S. The public native verifier then yields an accepted authorization with at least that probability. With reused tapes both honest correctness margins have the proper marginal distribution. This is a straight-line classical candidate attack and therefore also an attack in the QPT adversary model against classical Build/D; it is not a quantum random-oracle programming theorem for arbitrary quantum Build, and it makes no claim about concrete SHA. Root sampling is syntactic and no actual original certificate is constructed or needed for this candidate's recovery. In a hard-TRUE experiment with independent original evidence hardness the attack does not imply an original witness; it returns the native authorization via the translator alone. If the stronger identity is required on FALSE statements as well, it also breaks FALSE hiding. No inference is made about FALSE cases with no such translator correctness premise.

The change from the previous full-row equality attack matters: z values are not reversible frames and no local table is enumerated. The attack uses an entirely fresh terminal hash cell and the public *honest decoder's* own query access. Merely keeping k out of the serialization does not fix it. Reject this root-oblivious terminal translator under the specified idealization before implementing; do not run another root-pad fixture or vary hash sizes.

## Repair direction: terminal proof of ancestry rather than root-oblivious translation

A repair must make the terminal input richer than a fresh single keyed-hash value. One concrete attempted route is upward authentication: choose a hidden terminal value K as an internal Merkle root, and let a root-specific traversal return a leaf and sibling path that reconstruct K. Publish Enc_K(S), not K. This would provide common-value recovery without a fresh-root hash decoder and avoids the above proof's premise. But a full binary tree with leaf labels bound to all m-bit source roots, and siblings for every path, takes exponential setup if generated explicitly. A compact top-down GGM hash seed is not such an upward Merkle tree: PRG child derivation does not enforce H("parent",child0,child1)=parent. Publishing seeds from which all siblings and leaves can be derived trivially exposes K through any path. A public verification of a path against a public K also exposes K and cannot protect Enc_K(S). The only possible repair within this direction would require an explicit compact *source-gated* generation of leaf and sibling values, with the upward tree commitment itself secret, for every qualifying original witness. An honest-code check of V_x before a public unrestricted path generator does not implement that. Nor does a private path generator or a precomputed exponential tree meet Build.

The two equations to instantiate jointly in any next attempt at this terminal architecture are:

    (leaf_w,siblings_w) = Traverse(C,x_W,w)
    FoldHash(leaf_w,siblings_w,r(w)) = K

for every V_x(w)=1, where K is selected/derived by Build without future w and the full public serialization does not reveal K through syntactic paths. A root-specific path has no need to be a canonical source witness. Must provide a compact representation and actual joint simulator, not assume source-gated path generation as the desired release primitive. This is a candidate repair equation, not an implemented tree or security proof.

Full public FALSE/hard-TRUE QPT recovery and accepted forgery, native key/message and context correlations, source-coin retention, sibling capsules, malicious one-honest setup, useful completeness, DA, endpoint and network binding remain open. No actual original-source traversal, serialized complete Build/Open or joint simulator constructed. No changes to source rules or deployment assertions. No ordinary PR comment; no notification-qualifying result.
