# Authenticated reverse-path merge as a source-dependent release carrier — 2026-12-12

Nonqualifying construction/repair attempt. PR #1 syscoin/PVUGC open, draft, unmerged; branch research/pq-wkem-validation-20260918, start c3c57deb1d1a329fc258ba439be94c6b71181aeb. Read metadata, recent substantive comments through R225, exact head SOURCE_PAIRED_FUNCTION_EQUALIZATION_20261212_6eb6ae4.md (blob 9cb6bb0cb1a0bcaedf28020f9344e97dc0c8c677), SOURCE_MPC_VIEW_COMPLETION_20261212_df2f14c.md, SOURCE_EXACT_JOIN_PREFIX_DELEGATION_20261211_2226588.md and SOURCE_OR_CHALLENGE_TRANSFER_20261212_2db4ee5.md at start revision. No web, other repo, new Core source claim, whole PR diff, agent, native signature test or checker.

## Selection

The exact missing operation is still Build without future source certificates, public Open with each genuine qualifying certificate, recovering the same hidden native capability and no other authorization. Try leveraging a structural feature of actual anchored source histories: reverse traversal of authenticated parent pointers to a shared ancestor, rather than making different original witnesses equalize a synthetic verifier state. This changes the immediate predecessor's arbitrary-input paired hash correction equation: there is an actual common vertex in the input data, with different incoming edges. No per-wire label or additive private-coefficient evaluator is used. The motivation is a genuine deterministic merge rather than waiting for distinct random-oracle walks to collide. A walk initialized by H(w) and supported by a polynomial number of precomputed independent random endpoints is rejected without implementation: it has neither guaranteed coverage nor source-dependent access (the known random-hash collapse applies). No alternative hash puzzle is inserted.

Give the candidate the favorable setting of one fully authenticated relevant baseline path A, and each qualifying competing path B anchored at a common ancestor p with an actual first divergent child. A path contains ordered child serialization, hash, and authenticated predecessor link. Write h(v) for the authenticated vertex identifier and parent(v) for its actual predecessor hash. For the analysis these are abstract verified source objects, not an implementation of Bitcoin/Syscoin admission or a claim that a parent-header-only path is sufficient. Full work/depth, burn, tag, window, relevance and other checks are still required. This is an attempted source-specific carrier for the history-conflict ground, which would have to compose by OR with the other two grounds. It is not permission to limit the original relation to one fork topology, or to assume greater Syscoin work. R316 and R225 remain unchanged.

## Exact reverse-merge equations

Build chooses a uniform independent lambda-bit seed k and masks the same capability by E = sigma_cancel XOR KDF_payload(ctx,k) (length-matched expansion). Context includes claim and exact native message/VK and capsule bindings; no actual native signature is created here. The proposed path transport starts at the competing terminal observation, traverses its actual authenticated ancestors backward and ends at a common ancestor p chosen by the original policy. The objective is for Open to recover k at that vertex independent of which competing path it traverses, without giving a party holding only A the same ability.

First try a secret seed s_v at each vertex, with the reverse edge operation

    s_parent(v) = H_edge(ctx, h(parent(v)), canonical(v), s_v).

At the chosen p, s_p = k. This is not the ordinary verification equation h(v)=H_header(v); H_edge is a separate typed KDF, with unambiguous encodings. The honest header/pointer hash does not imply any identity involving the added secret seed. Build could provision s_v on known baseline edges and set k from them by forward hash evaluation. For a different, future child u of p, correctness requires

    H_edge(ctx,h(p),canonical(u),s_u) = k.

Open knows canonical(u) and its ancestry, but this does not provide s_u. If s_u is a public deterministic initialization from the competing evidence, or a seed carried by prior reverse steps from a public terminal initialization, this equality is not guaranteed. In the independent random-oracle idealization, for a fresh typed query fixed without seeing its answer, the probability that it equals the previously fixed k is 2^-lambda. For q classical fresh candidate seed queries, the union bound is q/2^lambda. This is only an illustrative classical fresh-query calculation, not a QPT bound or concrete SHA theorem. Even a single-edge extension of the merge has the unsatisfied equation; longer reverse traversal does not supply a missing preimage. If a polynomial number of source-unknown incoming edges were provisioned by inverting the hash, it would not cover all future branches either. The point is a correctness failure, not a lower bound on every source-specific construction.

An explicit conditional construction for a finite enumerated set of incoming child encodings would store, for each known child u,

    D_u = k XOR H_mask(ctx,h(p),canonical(u)),
    Open_u = D_u XOR H_mask(ctx,h(p),canonical(u)).

This has the desired same-value identity for all provisioned child encodings, with no label switch, but Build must know their canonical bytes. If a row is indexed only by the publicly committed h(u), its mask must still be computed from the child preimage; Build cannot compute that mask for unknown child bytes. Using only h(u) as a pad input allows the public reader to compute the pad, without the authentic child. If u is a known published baseline child, the row directly releases k to the baseline-only party. If the row is for a privately held baseline child, a malicious source retaining that child can open, irrespective of the actual fork predicate. No source independence is gained by erasure of a different setup party's tape.

## Repair using actual convergence, not a synthetic correction table

Reverse traversal of two branches genuinely converges at their common authenticated ancestor. Try using its serialized preimage as the common mask:

    M_p = H_mask(ctx,h(p),canonical(p)),
    D_p = k XOR M_p.

Here Build and every qualifying path containing p really can compute the SAME mask. The precise problem is that the baseline path also contains p, and any public or maliciously retained baseline data providing canonical(p) gives M_p without a competing history. This is a direct full-public/auxiliary recovery, including on a false fork assertion with the same authenticated prefix. The two incompatible children are preimages of their respective distinct child hashes, not two preimages of h(p); the shared predecessor field p is not a collision in the authenticated header hash. Treating sibling existence as an extra secret preimage of p would change the source relation. If the merge is exactly at the public anchor and its preimage were withheld, requiring it would neither follow from all original certificates nor be safe against source coin retention.

Try a two-input merge normalizer instead. For the fixed baseline child a and future distinct sibling b, let

    Q_a = H_child(ctx,h(p),canonical(a)),
    Q_b = H_child(ctx,h(p),canonical(b)),
    T_(a,b) = H_pair(ctx,h(p),sort(Q_a,Q_b)).

The sort is of two typed fixed-length hash values and ensures symmetry, not witness equality. Different admissible sibling b values have different pair inputs except on hash collisions. Thus Build cannot prepare a single D_p = k XOR T_(a,b) before b exists and satisfy all siblings with this formula. For two fixed distinct fresh pair inputs the equality of masks has probability 2^-lambda in the random-oracle idealization. Publishing a normalization table per possible b loses future-witness PPT provisioning. Publishing a common secret directly at p and putting sibling verification in an honest-code if-check permits the baseline-only attack just given. The attempted repair does not condition access on the actual authentication of b, even if its local parent equality is checked. The earlier first-different-tag-bit carrier is not retried: it would accept fabricated differing values unless authenticity is cryptographically inside release.

One other natural repair is transport using a reversible public XOR edge mask so the common-ancestor state is independent of the path by telescoping. If the edge differences are computed as public potentials F(h(v)) XOR F(h(parent(v))), then for a public terminal seed initialized as F(h(t)) XOR d the merged value is F(h(p)) XOR d. When d is public this is computable without any source path; when d is secret a public evaluator cannot initialize the unknown future terminal seed without a new source-dependent operation. A distinct public initialization per terminal hash requires coverage of all future terminal values. Reject this as the already-known public difference recurrence, without implementation, scaling or coefficient changes.

## Exact handoff

The original-source structure DOES give a common anchor, but not a common *secret* at that anchor and not a secret seed whose reverse transport is implied by the already authenticated header equation. The useful replacement equation to investigate is a cryptographic merge operation M(C,p,a,b,auth_a,auth_b) with a witness-independent classical PPT provisioning rule: its common value must be known at Build, yet not derivable from the anchor or either public baseline branch alone, and be identical for every qualifying authenticated sibling and any necessary later maturity/work evidence. Provisioning must include those predicates in the secret-bearing operation itself, not attach an ordinary verifier after recovering the pad. No such operation is constructed by the equations above. A fixed per-child correction or an ideal two-branch evaluator cannot be counted as this operation. If a candidate only supports claim-prefix forks it must still cover the full original applicable policy, including later observations when required and the independent burn/BTC-work grounds.

This is a failed analytical candidate, not a universal hash-only impossibility result, not a source relation correction, not a full-public QPT simulator/extractor, not a native endpoint or malicious setup proof. No fixtures were run because the proposed transport already fails correctness or allows direct recovery on the known baseline. No ordinary PR comment. Unique new path fetch at the start SHA returned NOT_FOUND (404). Contents create has no expected-head CAS; preserve all concurrent files using unique nonoverwriting path and verify the resulting commit/content if accepted.
