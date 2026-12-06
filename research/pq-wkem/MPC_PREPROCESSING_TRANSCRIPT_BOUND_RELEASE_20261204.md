# Transcript-bound MPC preprocessing for source-dependent release — preflight, 2026-12-04

NONQUALIFYING. No implemented original-source Build/Open or full-public QPT proof. No ordinary PR comment.

## Provenance and selection

Actual PR #1 open, draft, unmerged, start and pre-write SHA 3662a36bb1955bc22b83ba2e78f5b823af00629b, branch research/pq-wkem-validation-20260918. Read actual PR metadata, five most recent returned substantive comments, exact head SOURCE_SUBTREE_KEY_REGRESSION_PREFLIGHT_20261204.md (blob 450868688e2a1026af24bccfbec59a7286b3fd17). Narrow commit searches for projective hash, reversible, randomized encoding, garbled RAM, Fiat Shamir, cut and choose, challenge binding and MPC in the head returned no results; this does not establish archive novelty. Exact destination lookup returned NOT_FOUND/404. No Core reads, new consensus claims, external search, or source changes.

Missing operation: serialized classical-PPT Build(x,S), independent of future original witnesses, and public Open(C,w) recovering the SAME frozen native cancellation capability S on every genuinely qualifying ORIGINAL certificate. Source admission must control recovery cryptographically, not just an optional honest-code check. All three OR grounds, exact claim/window binding and LC depth remain unchanged; abstract the bounded exact original verifier V_x as a deterministic circuit solely for this diagnostic.

Mathematical change: MPC-in-the-head-style view consistency and a whole-transcript hash challenge, reconstructing additive shares of S rather than an accept-bit label. To avoid R289 incompatible-local-witness splicing, refresh shares separately for each complete original transcript, with pairwise masks bound to the full certificate commitment and capsule context. Test whether this changes the cryptographic recovery algebra rather than merely its transcript verification. Unlike R327, the public corrections can be arbitrarily nonlinear; unlike reverse subtree regression, no hash collision is required for correct reconstruction. Closest attack is mixing exposed shares across incompatible transcripts. Reject before implementation if a public inverse normalization exists.

## Explicit refresh and attempted repair

Let S be L bits, either the frozen signature bytes or a mask protecting them. Work in F_2^L; take k>=3. Build samples independent a_1,...,a_(k-1), with a_k = S xor a_1 xor ... xor a_(k-1). Let ctx be an injective encoding of the full claim, capsule and frozen native message/VK. Let d=H("transcript",ctx,encode(w,T)), with canonical full original witness w and execution trace T. For each unordered pair (i,j), use a public seed p_ij and set

    r_ij(d)=H_L("pair-refresh",ctx,i,j,d,p_ij)
    b_i(d)=xor_{j!=i} r_min(i,j),max(i,j)(d)
    a_i(d)=a_i xor b_i(d).

H_L is domain-separated hash expansion. Each pair mask occurs twice; xor_i a_i(d)=S for every d. On one accepted transcript, full share reconstruction is correct. Unlike independent reusable wire labels, candidate shares are numerically bound to the whole transcript. The serialized mechanism supplying them only to legitimate views has not yet been assumed.

Try Fiat-Shamir selection c(d)=H("view-challenge",ctx,d), selecting a proper subset I(d) of opened views. Intended Open obtains a_i(d) for indices certified by their transcript views; valid original evidence must provide all necessary contributions. But for any covering collection of exposed indexed shares, one from each i, with possibly entirely different d_i, compute

    N_i(d_i,a_i(d_i))=a_i(d_i) xor b_i(d_i)=a_i
    S=xor_i N_i(d_i,a_i(d_i)).

This exact normalization holds for arbitrary nonlinear public refresh functions, any hash, all seeds and contexts. It does not require a collision, oracle programming, representation extraction or any linear approximation of H. Classical public evaluations suffice. If the release requires a separate verifier to reject mixed transcripts after reconstruction, it has already exposed S. Hashing the now-known S or comparing a native VK does not hide it again. The failure is conditional on public exposure of a covering collection on unauthorized transcripts; it does NOT prove every source-conditioned MPC scheme admits that exposure.

Fixed-preprocessing special case: if Build publishes responses for all challenges and each exposes a subset of one fixed share vector, the union exposes S when it covers all indices. If an index is absent from the union, complete original Open requires a separate source-dependent operation for that index. If responses encode views rather than raw shares, the argument applies only when each view recovers its corresponding share. This is not a general MPC-in-the-head or ZK attack.

Repair: replace public p_ij with hidden independent PRF keys k_ij, and use r_ij(d)=PRF(k_ij,ctx,i,j,d). This removes the public inverse N_i. In the ideal experiment of independent uniform pair masks, b(d) is uniform on the zero-sum subgroup: for any zero-sum b, freely choose the pair masks not incident to party k, then set each remaining r_ik to b_i xor the other incident masks. The final coordinate is forced by zero sum. Thus any strict subset of a_i(d) is uniform, for any fixed a. With independent masks across distinct d, arbitrary proper subsets across contexts have product-uniform marginals, even conditioned on S. This is an exact ideal-distribution argument, not real public security.

Now the exact missing operation is: publicly evaluate the refreshed shares (or enough appropriately controlled hidden pair masks) on a complete qualifying ORIGINAL transcript, without revealing k_ij or enabling public normalization for unauthorized contexts. A public seed restores the attack. A table covering every d is exponential; tables for known d do not cover future evidence. Retaining secret keys at an online evaluator is excluded. Merkle commitments establish consistency after opening but cannot compute a hidden PRF value. A proof of knowledge of the source witness can certify derivation of d but cannot itself supply the hidden values. Even with hidden seeds, enabling unrestricted public b_i(d) restores normalization. Directly exposing only a_i(d) under source-conditioned control requires a public constrained evaluator of the hidden data jointly with V_x. No independent hash-only implementation of it was obtained; naming such an evaluator or a WE for the masks would be circular.

The ideal simulator samples uniform shares for proper subsets, and a vector with xor S for complete openings. Complete openings must occur only given actual qualifying original evidence. The ideal experiment supplies neither a source compiler nor a real joint simulator of capsule, checking keys, native VK/message, context, auxiliary dependence, retained source coins, correlated sibling capsules or arbitrary coherent queries. No same-message forgery reduction, malicious setup or QROM claim follows.

## Handoff

Static construction/repair iteration, no executed checker: public normalization is an exact identity; the hidden-mask repair lacks the source operation before implementation. Do not implement larger fixtures, vary challenge length, change field or refresh hash, or tune view counts. These cannot repair the identity. Do not promote the independent-mask marginals into a security theorem. No generic impossibility, no change of original bridge premises, no correction of a prior accepted security claim, no positive result. Notification gate not met.

Select a genuinely different source-dependent release equation, not another public invertible refresh of fixed secret shares. It must cryptographically enforce original source admission and jointly simulate the real serialized object. Preserve all three OR grounds, actual LC coverage/depth, R316 coverage-only, R225 slot-global veto or activation-specific native message, pre-funding malicious setup and correctness, arbitrary QPT recovery/forgery, full auxiliary and sibling-capsule composition. No new challenge quorum or source signer. Expanded local note was written separately; no checker or timing claim. Research-only new file; contents create action lacks expected-head lease, so head was reread, no overwrite or force push.
