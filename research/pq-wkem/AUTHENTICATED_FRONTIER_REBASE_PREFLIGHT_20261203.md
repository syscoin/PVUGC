# Authenticated-frontier rebasing for original-source release — preflight, 2026-12-03

NONQUALIFYING. No original-source Build/Open or QPT/native-forgery theorem. No ordinary PR comment.

## Provenance and selection

Actual syscoin/PVUGC PR #1 start/rechecked head abdea5128996a6e7992650f33228f982e4b315f3, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion (R176/R177/R225), exact head commit file metadata, DUAL_MODE_SOURCE_HASH_GATE_PREFLIGHT_20261203.md (blob efa810dd7ac5f11b0680350f48e35829d0ea184b), CONDITIONAL_TRANSCRIPT_SAMPLING_RELEASE_PREFLIGHT_20261203.md and COMMUTING_ACTION_RELEASE_PREFLIGHT_20261203.md at that head. Scoped commit searches for state-indexed, prefix cover, GGM, streaming verifier, root reuse, native root, native verifier, signature substitution, Merkle rebase, Merkle update, root-preserving and frontier release returned no matches; this is not a historical novelty claim. Destination absent at rechecked head (contents 404). Static derivation only; no executed checker, external research, new Core-source claim or native signature implementation.

Exact missing operation: Build(x,S) must know one fixed release capability before any qualifying future ORIGINAL witness exists, and Open(C,w) must derive that SAME capability from every such witness without a public raw recovery path that bypasses the full authentication/relevance predicate. Preserve the three independent OR branches, including greater exact BTC work, finite burn refutation and mature Syscoin inconsistency/tag fault. Do not replace the relation with Merkle membership.

Try a whole-authenticated-frontier mechanism rather than per-gate labels or an additive evaluator. The mathematical change is to rebase a source commitment by a setup-chosen edit, so that the setup can compute a hidden new root from a known baseline tree while an opener can compute precisely that new root from an actual authenticated opening and public update hints. This uses actual source hash nodes as inputs, not independent invented OTS labels or a secret evaluator. No local label switching or affine interpolation is needed for correctness; even grant complete authentic paths to exclude the R176 fabricated-tag attack at the initial correctness stage. The new question is whether the *provenance* of an opening can be made essential to obtaining the rebased root, rather than merely the publicly usable frontier values. This is a preflight; a fixed-root subcase is used only to test the operation that would be required inside the ORIGINAL compiler.

## 1. Concrete rebasing candidate

For this diagnostic grant a complete authenticated binary Merkle tree T, a public root r, a fixed leaf index j and canonical path conventions. Let T have height h>=1. Use ordinary deterministic domain-separated leaf and internal-node hashes. The source root is supplied by the original source, not created for the capsule. Grant Build access to T (or the actual proof for j), even though full original setup is not guaranteed to have this. No new assumption about deployed burn registries or Core tag parsing. Context ctx includes chain/protocol/claim/withdrawal/amount/recipient/reserve/outpoint/authorization/replay/source anchors/height/LC depth/window/reset/deadline/capsule ID/exact native message and VK.

Attempt algorithms:
    Build(x,S):
        obtain actual T or path at j under the bound source root r
        sample a fresh replacement leaf digest z (domain separated)
        compute t'_d for d=0..h along j's edited path, where
          d=0 is root, d=h is edited leaf z
        let r'=t'_0
        publish U=(t'_1,...,t'_h)
        return C=(x,ctx,j,U,S XOR ExpandHash(ctx,r',|S|))

    Open(C,w):
        check the complete ORIGINAL predicate R_x(w)
        obtain an authentic membership opening (i,v,path_i) under r from w
        rebase path_i using U to get the new root r'
        return D XOR ExpandHash(ctx,r',|S|)

For i=j, use replacement z and the unchanged siblings. For i!=j, the first divergent bit of the two root-to-leaf paths is at depth d (1<=d<=h). The changed subtree is the j-side child at depth d. Replace the old sibling at that depth by t'_d, recompute upward through the common prefix. This gives exactly the edited root. All such openings can be different; no common full witness is required. The construction is classical PPT in the proof size when setup has the necessary original path. The key expansion is public and no oracle programming occurs. For the full original challenge relation, there is not necessarily an opening under the same fixed r in every qualifying witness. Grant this projection temporarily to test the candidate's strongest plausible application, not as a new qualification rule.

## 2. Raw recovery from an unrelated AUTHENTIC opening

Let L,R be the original children of root r. Suppose j is on the left; the right case is symmetric. U publicly contains L'=t'_1. Given ANY authentic membership proof under r, the adversary can recover the old right-child digest R:
- If i is in the left subtree, R is the final sibling in path_i.
- If i is in the right subtree, compute R from the old leaf and the lower siblings.

Consequently compute r'=H_node(L',R), then D XOR ExpandHash(ctx,r',|S|). This is exactly the setup-fixed capability. There is no need to construct a qualifying certificate, forge a source node, find a hash collision, predict a fresh oracle response, switch labels or extract an internal representation. The attack uses legitimate source data, potentially in the allowed source-retention auxiliary view, and ignores the honest Open check. It succeeds on hard-TRUE or FALSE instances of the FULL ORIGINAL relation whenever the candidate's bound tree and such nonqualifying authentic opening are available. It does NOT require the Merkle membership relation itself to be false. Ordinary authentic source openings do not prove the three original disjuncts.

This is a direct classical full-public recovery against the candidate, hence also rules out its proposed arbitrary-QPT guarantee. It is distinct from fabricated unauthenticated source data: the attack may use a perfectly authentic baseline opening, an unrelated transaction's membership, or other nonqualifying authenticated source material. No new Core-specific witness availability assertion is needed: the claimed compiler cannot exclude this permitted class of auxiliary inputs without narrowing the source-retention experiment. Adding a native VK, checking key, statement, other capsules or source commitment to the same view cannot remove the recovery algorithm. This is not an attack on Merkle binding, SHA, or native signatures.

## 3. Repair attempt: give only divergence-specific hints

Do not publish t'_1 automatically. Let U instead contain only a chosen subset of updated path nodes. For an opening at i!=j, define its divergence depth d as above. Once the updated node t'_d is publicly supplied, every genuine path at any i in the opposite child subtree of the same depth-d ancestor obtains r' by the same equation:
    r' = Fold(common-prefix directions, H_node(ordered(t'_d, old_i_child)), common-prefix siblings).

Here old_i_child is the old root of the opposite child subtree. All openings in that subtree determine the SAME old_i_child and the SAME common-prefix siblings. The equation uses no original leaf content once these values are computed. Hence, supplying a hint for one qualifying opening enables all unrelated authentic openings within that divergence class. The equality is exact, not a claim that the attacker can solve for hidden hash values. The classes are determined by positions relative to j, not by the full original claim/burn/work/relevance predicate. Selective withholding can only make this version complete if all qualifying openings have access to necessary hints and no unqualified opening in a covered class supplies the same frontier. No such partition follows from original source authentication; unrelated real source data may share the same frontier.

For i=j itself, the edited path is computed directly from z and its old siblings. This yields a further failure when trying to target a particular missing-burn leaf. In a diagnostic authenticated key-value tree with a fixed index j, let v_present be an authentic positive leaf and v_absent the distinguished absent leaf. The proposed rebase replaces the leaf by z, independent of which old value was there. Thus an authentic POSITIVE proof, which in this example does not establish the alleged absence, supplies the very same siblings used to compute the rebased root. The attacker computes the new root without proving absence and even without substituting any fake path. If one instead defines z=H_edit(public nonce,v_absent), the attacker can compute the same z from the public distinguished absent value, regardless of actual leaf contents. Verifying the old root in honest Open is not a cryptographic gate on the new-root computation. This is conditional on the illustrated data structure and edit rule; no assertion that such a sparse burn registry is deployed or that ordinary absence of a UTXO proves a historical burn failure.

A witness-dependent edit z(w) would need a new equality: all qualifying w, possibly with unrelated source histories, must yield an edited root r'_w with ExpandHash(ctx,r'_w)=the same precommitted pad. Setup must know the pad without future w. Public update hints from a fixed edit cannot implement this; simply requiring that equation restates the common-value release obligation. If a setup secret is used in the edit but not published, Open needs an actual serialized evaluator that uses qualifying original evidence to recover the edited digest. If it is published and the rest of the computation depends only on the public projection/frontier, the raw attack remains. These checks reject the specified repair, not every possible commitment transform.

## 4. Original OR scope and joint proof

The actual relation is not merely membership in one known source root. Competing authenticated BTC histories may have independent future roots and must establish exact cumulative work and relevance; finite burn refutation requires the correct authenticated evidence type; mature Syscoin fork/tag fault requires appropriate independently authenticated observations, ancestry and required LC maturity. It is not legitimate to assume all qualifying original witnesses supply a hidden node of the same fixed tree. If Build chooses a new random hidden frontier and requires future witnesses to open it, that adds an unrelated source credential and loses original completeness. If the frontier is already public baseline data, rebasing is publicly evaluable. Per-branch capsules would still need the same capability and independent hard-TRUE security for each branch; the root-rebasing operation fails even before that composition.

The public native signature/message and capsule context are only domain-separation inputs to the pad derivation in this attempt, not cryptographic enforcement of provenance. Recovered S is the same precommitted capability, so no separate accepted-native forgery reduction rescues the candidate. No proof of malicious capsule correctness, honest-erasure joint setup, multi-capsule security or QPT extraction is obtained.

## Disposition and next handoff

Reject fixed-edit frontier rebasing and its selective-hint repair before implementation. The exact missing operation is a compact public update/transport whose result depends cryptographically on the full ORIGINAL authenticated history predicate, not just on reusable Merkle frontier values. Do not repeat this candidate by changing Merkle arity, digest size, edit positions, salts, hint encodings or fixture size. A reason to revisit would be actual hash-only algorithms where every qualifying original certificate, including independent future histories, can transform a setup-fixed hidden state while nonqualifying authentic openings with overlapping frontiers cannot. An oracle providing this is not a construction. The derivation is a candidate-specific failure, not a general impossibility or a positive release result.

Keep all original OR branches, one initiating notary versus separate N-of-N setup, full context, original LC depth and source relevance unchanged. R316 remains stale-reference/coverage only; R225 requires explicit slot-global veto or truly activation-bound native message. No deployment assertion, lattice/group fallback, online issuer, fake source work or new opcode. No qualifying notification or ordinary PR comment. Publication is preservation only.
