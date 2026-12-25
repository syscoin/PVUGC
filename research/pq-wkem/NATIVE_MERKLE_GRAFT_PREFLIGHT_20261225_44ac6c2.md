# Native Merkle graft and capability completion — 2026-12-25 UTC

Nonqualifying analytical construction preflight. No ordinary PR comment or notification.

## Scope and selection

PR #1 actual start: syscoin/PVUGC, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 44ac6c240eef1279b1529ea173911fc1846ad0df. Read metadata, substantive discussion tail R153/R176/R177/R225, single-head commit file metadata, ROOT_BOUND_GARBLING_TRANSPORT_PREFLIGHT_20261223_737400b.md (blob 1ce4e917d6b5108e2931a734e38dcb5a616331ee), and CHALLENGE_SWITCH_RESPONSE_ESCROW_PREFLIGHT_20261223_52d2280.md at that SHA. Rechecked unchanged head and destination absent (NOT_FOUND/404). No external web/literature, new Core source reads or claims, agents, actual native signatures, or executable tests. This is an algebraic preflight, not a test result.

Missing original-source operation: recover the SAME preauthorized cancellation capability from arbitrary later original evidence, without raw recovery from public setup. Explicit change from occurrence masks, additive evaluators and root-bound garbling: try to make the native hash-signature authentication tree itself transport the source opening, eliminating intermediate label transport entirely. Specifically, graft a source-authenticated subtree into a fixed native verification root and attempt to complete the native signature directly with original evidence. The proposed protection is possession of a full authentic source path, not local labels that can be mixed. This bypasses the *premise* of the R289 splice attempt only if the original source path actually supplies a missing secret native component. Check this before running a fixture or assuming a graft compiler. No new signature format or Bitcoin opcode is proposed.

## 1. Native path interface and candidate

Use a schematic native SLH-like hash-signature tree interface, not an assertion about deployment or the precise encoding of any specific implementation. Let a native verifier reconstruct a leaf L_N from message M, signature component s and public parameters, then fold a fixed-height authentication path with node hash F_N, address/level/index, and sibling nodes b_j:

    v_0 = L_N(VK,M,s)
    v_(j+1) = F_N(addr_j,order_j(v_j,b_j))
    v_h = P_N.

The actual native root P_N, public seed and message are fixed by setup and the cancellation graph. Freeze the signature randomness, message-derived path addresses and all other signature bytes when the exact capability S is precommitted. This interface abstracts one native tree path; satisfying it is necessary, not sufficient, for the full native signature.

Let the original authenticated certificate w contain a source opening to a source commitment P_S. Abstract its path as

    u_0 = L_S(w)
    u_(j+1) = F_S(src_addr_j,src_order_j(u_j,a_j))
    u_d = P_S.

The source verifier must separately establish the full ORIGINAL claim-specific three-ground relation, actual ancestry/work/maturity and relevance. Not every original certificate is even a single Merkle opening. To give the candidate its most favorable case, grant an authentic opening to one fixed source commitment for a branch where such a commitment is available, without asserting that every original witness has that structure. Future histories are not assumed committed by a fixed past anchor.

Candidate Build with honest native key and frozen S: publish its native checking data, the nonsecret portions of S, and a graft descriptor G specifying the omitted node/path/leaf component and the source commitment/positions. Candidate Open derives u and a from the actual w and grafts them into the omitted component(s), then reconstructs S. No native signing key is retained by a future issuer. The intended simulator on FALSE would replace omitted native secret material with an independent unknown value while preserving the full native VK/message distribution and public capsule. There is no such simulator yet; first ask whether the specified graft supplies useful completeness and secret dependence.

## 2. Three concrete graft orientations

A. Native sibling is an authenticated source subtree root.

At a selected native level choose the native sibling to equal P_S, with the remaining native path computed at setup. This is the natural graft with native hashes *above* the source tree. Suppose that Build can generate an otherwise valid frozen signature and VK with this sibling; this already grants more flexibility than ordinary seed-based key generation. The omitted component is exactly P_S. If P_S is a public fixed anchor/commitment, an arbitrary observer can fill the missing native component from x and G. Proving that a later opening recomputes the same P_S does not protect the already public bytes. If a source root is only disclosed by a later certificate and is not fixed at setup, the native path cannot be frozen to that value in the first place. Choosing a commitment to the unknown future root would require another independently instantiated mechanism by which Build learns or uses it. A public root is not the private authentication path.

B. Native signer path traverses the source tree.

Try to avoid A by making the missing components the interior source siblings, not the public root. Set v_t equal to the source root at graft height t=d and let the native verifier run the lower d steps on the original source data. This requires, simultaneously,

    L_N(VK,M,s) = L_S(w)
    F_N(addr_j,order_j(v_j,b_j))
       = F_S(src_addr_j,src_order_j(u_j,a_j))    for each aligned level

or some different explicit converter yielding a valid native path to the fixed P_N. A source opening supplies a_j and u_0, not a native message-specific leaf opening s or the native path semantics. Setting b_j=a_j and v_0=u_0 is not an identity for distinct framed hash inputs/functions. One cannot set a native address/domain to a source address without changing the native verification algorithm. Rehashing the source path with the native hash instead defines a NEW path root; it does not authenticate that root under the native VK chosen earlier.

For the exact direct-substitution template in an independent-domain classical random-oracle experiment, condition on the authentic source path and its source-domain hash transcript, and on a fixed target P_S, chosen independently of the native domain. Consider the final aligned native node call (even grant all lower nodes and a compatible native leaf for free). The probability that a previously unqueried lambda-bit native-domain output equals P_S is 2^-lambda. For q adaptively selected native-domain calls, the probability of any such equality is at most q/2^lambda, or (q+1)/2^lambda including an additional unqueried evaluation. This includes setup trying many native seeds/addresses, provided the conditioned source target is fixed independently of these native calls. It is a useful-completeness obstacle to the specified unconverted graft, not a general signature theorem or a concrete-SHA/QROM claim. It does not cover coincident hash domains/inputs or arbitrary extra correlated ciphertexts. If the source root is adversarially chosen *after* seeing native outputs, this conditional experiment does not apply. EVERY-witness correctness nevertheless includes independent honest source openings.

Granting exact domain alignment for free does not yet solve the first equation: an arbitrary source leaf need not be the native OTS public key for the fixed native address and message, and a Merkle inclusion path does not supply its message-specific signature. A native hash-based signature is not just a generic Merkle membership proof. Choosing a new source leaf with a native OTS key would change the source relation and exclude existing original witnesses. No inference about actual Core hash encodings is made.

C. Store a source-derived correction to complete the frozen native path.

Rather than demanding literal alignment, let Build fix the original native key and S, omit a native node b*, and publish a correction that maps each later source path to b*. Write the simplest direct reconstruction:

    b* = J(ctx,w) XOR Delta

where J is a public hash of a canonical original opening and Delta is a fixed setup correction. For two qualifying w0,w1 the required equality forces J(ctx,w0)=J(ctx,w1). Distinct framed canonical inputs do not provide this invariant; a public J that uses only their common fixed source anchor would make b* publicly computable as in A. A per-witness correction Delta(w) with varying J is a different proposal. Build does not know future paths, and no hash-only serialized compiler for Delta(w) has been supplied. In particular defining Delta(w)=b* XOR J(ctx,w) if R_x(w) else random is not public evaluable without b* unless an independent original release mechanism is already instantiated. Reject the fixed-mask and verifier-only variants before fixtures; the same gate would merely move the problem back into a hidden evaluator. A table of all source paths is not practical PPT setup.

## 3. Exact capability versus accepted native forgery

Even in an artificially aligned tree in B, arbitrary authentic openings can use different leaf positions and different interior siblings. They would supply different signature byte strings if inserted directly. A fixed native message alone does not make them the SAME precommitted S. If native digest randomness is held fixed then the native verification path addresses are fixed too; a source opening at a different address does not become that native opening by assertion. If digest randomness is allowed to vary, addresses may change but the fixed native root is still required; this changes exact-capability semantics and does not supply the missing leaf signature. Neither option provides a reduction from any accepted alternate native signature on the frozen message to actual qualifying original evidence. Ordinary EUF for a signature already exposed on that message would not resolve that issue.

In particular, even if a non-native verifier could accept an arbitrary source path as a cancellation authorization, this is not a permitted endpoint repair: Bitcoin is supposed to see ordinary native cancellation signatures with source verification off chain. A new source-aware signature format would alter the verification premise. No actual native signature, fake source proof, independent hash puzzle, or alternative source issuer has been constructed.

## 4. Next-step handoff

The native tree graft gives a concrete alternate transport interface but does not close the missing release operation. Its outer graft of a publicly committed root cannot keep the native omitted value secret; an interior graft must simultaneously translate the actual source opening into a native leaf signature/path at the fixed checking key and normalize all qualifying paths to the same frozen S. Independent-domain hashing does not implement that translation. The correction alternative needs the very source-dependent all-witness correlation that the original task requires. Do not rerun this template with longer paths, more salts, hash-domain choices, native parameter sweeps or a new artificial source leaf. A legitimate next change needs a nontrivial original-source-to-native completion mechanism under existing endpoint assumptions, or a different carrier. The full-public simulator must address arbitrary QPT recovery/forgery, source retention, auxiliary input, native context, sibling capsules/selective openings, and malicious setup, not merely hash preimages in the conditional local experiment. No complete Build_inc/Open_inc, full-public security argument, or general impossibility is claimed.

Retain all three original independently sufficient grounds, including authentic relevant Syscoin inconsistency without greater Syscoin work; R316 coverage regression only; actual maturity and authentication; one honest N-of-N separate from any qualified watcher; R225 explicit slot-global vs activation-bound native message; capsule correctness and DA before funding; timely enforceable Bitcoin inclusion. No change to consensus, production, schedule or source verification policy. Preservation is not research progress.
