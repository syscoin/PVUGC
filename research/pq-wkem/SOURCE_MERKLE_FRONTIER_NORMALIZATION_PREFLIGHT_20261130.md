# Original-source Merkle-frontier normalization preflight — 2026-11-30

Nonqualifying static construction/repair iteration. No completed WKEM, native-signature implementation or new consensus finding.

## Selection and provenance

Actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged; same head repository; branch research/pq-wkem-validation-20260918; start 6e5d25d35ad6028c12406310f638c0e674dd534a (tree 4426e7997a2677407544f222a15dd44f9ef451f5). Read recent substantive comments R153/R176/R177/R225 and exact start-version SOURCE_HIDDEN_SHIFT_SAMPLES_PREFLIGHT_20261130.md (blob a4aa013029578b7c7bbb5ad846e1194d52b7be6d), SOURCE_CLIQUE_ANCHOR_PREFLIGHT_20261130.md, SOURCE_COMMITTED_VECTOR_OT_PREFLIGHT_20261130.md, SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md, SOURCE_PROOF_ENSEMBLE_CLASSIFIER_PREFLIGHT_20261129.md and SOURCE_COLLISION_SWITCH_PREFLIGHT_20261130.md. Rechecked unchanged head; this path returned NOT_FOUND/404. No web, external literature, other repository, new Core source facts, cryptographic code execution or subagents.

Missing operation: serialized classical-PPT Build(x,sigma_cancel) and public Open(C,w)=sigma_cancel for EVERY qualifying ORIGINAL certificate, with arbitrary QPT full-public recovery/forgery security. V(x,w) still denotes the complete three-ground original challenge predicate with claim relevance, authenticated evidence and required maturity. No common source witness is imposed.

Mathematical change: exploit **a common internal hash frontier reconstructed by different authenticated Merkle paths**, rather than trying to correlate fresh independent labels or normalize distinct complete-witness hashes with a dealer correction. A Merkle opening can reveal a common hidden value even when its leaf and all lower siblings differ. This avoids the specific session-dependent pad mismatch in the committed-vector attempt: the upper frontier is identical by binding, not by equality of independent mask hashes. It has no garbled labels to splice. The actual question is whether a frontier computable by offline Build is both necessary for all ORIGINAL evidence and unavailable to unauthorized algorithms. We examine that exact construction and attempt source-specific repairs, rather than assume a Merkle-proof encryption primitive.

## 1. Concrete common-value extraction

For this diagnostic let a binary Merkle commitment have a fixed typed leaf domain, canonical depth d>=1 and ordered internal hash H_node. Let the root R=H_node(L,Rchild), with L,Rchild the two top child digests. For an authentication path p=(v_0,s_0,...,s_(d-1),index), compute upward from the leaf digest v_0, ordering each sibling by its direction bit. Just before the final hash, output the ordered pair f(p) of its arguments.

Any two accepted canonical openings of R (at arbitrary indices) yield the same f unless H_node has a collision: if the ordered pairs differ, the two distinct canonical inputs hash to the same R. This is a straight-line implication from actual paths, with no need for rewinding or a representation from the adversary. It also holds when both openings are from the same subtree. In the diagnostic no duplicate-leaf shape ambiguity is allowed; applying it to any concrete source tree would require its actual parsing, shape, direction and hash rules, not an assumed replacement tree.

For a root whose full tree is known to Build, the following is executable:

    Build_frontier(ctx,R,L,Rchild,sigma):
        assert H_node(L,Rchild) == R
        K = H_mask(ctx,R,L,Rchild)
        return (R, sigma XOR XOF(ctx,K))
    Open_frontier(C,p):
        compute the canonical ordered top pair (l,r) from p
        reject unless H_node(l,r) == C.R
        return C.E XOR XOF(ctx,H_mask(ctx,C.R,l,r))

Use unambiguous domain separation. Honest output is the SAME frozen capability for every authentic path to this root, modulo a hash collision. Build need not enumerate leaves or future paths. This is a concrete normalization identity, not the requested Build_inc: it has a strictly different opening relation. The cryptographic release relation is possession of the frontier (or the resulting K), not even possession of an entire path. The latter distinction matters when the tree or its top children are public.

If a party knows L,Rchild from full source data, it directly recovers the capability from C without running Open or V, including on a FALSE challenge statement with such a publicly known tree. A single ordinary nonqualifying path to R also suffices. Collision resistance does not imply secrecy of internal nodes; no QROM security theorem for the original relation follows. This failure is independent of whether the actual native signature is unique.

## 2. Repair attempt: claim-specific path cut

Try placing the mask at the parent of a claim-specific leaf instead of at the root. This is a narrower cut: a proof for an unrelated leaf no longer necessarily reveals both children of that parent. For a fixed canonical binary commitment let i be the claim index and suppose a positive/nonmembership proof for i is supplied as original evidence. This is a diagnostic only; we do NOT assume a sparse burn registry exists or substitute one for the authenticated execution requirement.

Write u for the leaf digest at i and s for its sibling. Let path_rest be the higher siblings. Build knows the committed tree, hence u,s,path_rest. The proposed capsule for a fixed root is E=sigma XOR XOF(ctx,H_mask(ctx,R,i,u,s)). This releases for a proof of i, irrespective of whether its authenticated leaf is a valid burn, invalid burn or canonical absence. In particular, a positive authentic proof of a valid burn at i exposes exactly the mask when no challenge is justified. This is a false-instance attack in the proposed missing-burn branch, not an attack on the Merkle commitment.

Attempt to restrict the pad to the desired absence digest u_empty (or a public digest of the specific invalid authorization being asserted). Build can calculate the hypothetical pad H_mask(ctx,R,i,u_empty,s) without knowing whether the tree has that leaf. But given the ordinary positive proof, the attacker knows s and the public u_empty, and computes the very same pad. Adding the fixed root R or the upper siblings to the KDF does not prevent this calculation. The attacker need not produce a Merkle proof for the fabricated leaf, a collision, or a qualifying original certificate. Checking the reconstructed root after deriving the mask does not change the full public view.

Try deriving a *secret* from a deeper absent subtree not exposed by the positive path. If the canonical absence proof itself omits that secret, Open cannot reconstruct it. If it supplies a publicly determined empty-subtree hash, the attacker can substitute the same value. If it supplies nonpublic authenticated internal nodes, the offline builder needs to know those actual nodes, and a security argument must show that every unauthorized algorithm lacks them even with the ordinary public source data and related openings. Ordinary Merkle binding provides neither property. For invalid authorization (rather than canonical absence), the invalid leaf values can vary; the same public substitution issue holds for each publicly computable proposed mask input, and the common-value equation must be reestablished for varying leaf contents. No general nonmembership or historical burn conclusion is inferred from this diagnostic.

## 3. Future-root repair and source scope

For a genuine future competing Bitcoin history or Syscoin inconsistency, the source commitment whose frontier is reconstructed by the certificate can vary across qualifying original witnesses. A fixed Bitcoin anchor/header hash is not automatically a Merkle root opened by each descendant history. In particular the original predicate compares actual authenticated work/ancestry, or a finite burn refutation; it does not universally require a path to a single setup-chosen tree. No new source facts are asserted here.

Suppose one tries a public correction word T, so the fixed K satisfies

    K = T XOR H_mask(ctx,R_w,frontier_w)

for every qualifying future root R_w and its frontier. This reintroduces the already-recorded session mismatch, now across distinct original root/frontier pairs rather than across arbitrary witness strings. For two such distinct fixed fresh mask-domain inputs with independent outputs, simultaneous correctness demands equal outputs; the conditional probability is 2^-lambda in an ideal independent oracle, not a theorem about concrete SHA or adaptively correlated witnesses. Reject that repair unchanged, without fixtures or a hash-placement sweep.

Wrapping all future certificates under a new setup Merkle root does not solve it either: a root fixed at Build cannot be opened at an arbitrary future certificate leaf without either a genuine committed leaf/path already included by the builder or an equivocation mechanism. Hash binding is expressly the property used to make the original frontier common. Introducing a chameleon or private dynamic commitment would require a new implemented primitive and may break that property. A tree whose leaves are merely all possible proof types or public claim IDs exposes its frontier independently of proof validity.

The offline builder might know a fixed baseline's internal nodes and keep them hidden. This is not an admissible security assumption about public source data, maliciously retained source coins, or future evidence. Moreover hiding the baseline does not guarantee that EVERY qualifying alternate certificate reconstructs that same frontier. Neither an ordinary source commitment nor a proof of its authentication supplies the needed release correlation.

## 4. Handoff

The exact constructive property explored here is common-value recovery from multiple distinct actual paths. It does have an executable algebraic/hash normalization for a fixed committed tree, unlike the independent session correction. But its full-public release condition is frontier knowledge, which is strictly weaker than original challenge qualification. The claim-specific cut does not enforce the semantic leaf predicate, and future-root wrapping does not provide a fixed frontier. This is not a WKEM even for the original missing-burn branch, and not an advance meeting the notification gate.

A new construction using source commitments must find a serialized offline method that (i) computes a common secret-bearing mask before the future evidence exists, (ii) allows EVERY original witness to recover it even across varying source commitments, and (iii) makes it unavailable from ordinary authentic-but-nonqualifying source paths, publicly computable internal nodes, and arbitrary joint public/auxiliary data. These are algorithm and simulator requirements, not a proposed assumption. Do not continue with deeper cuts, more Merkle trees, another independent correction hash, or a synthetic hidden tree unless a new mechanism meets all three requirements. No generic impossibility claim, source-policy change, or ordinary PR comment. R316 coverage-only correction, R225 endpoint scope, malicious setup, native same-message security, three independent source grounds and deadline/network obligations unchanged.
