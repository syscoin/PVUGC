# Global witness-shift involution: construction and serialization preflight — 2026-12-07

NONQUALIFYING. No ordinary PR comment or user notification. The conditional ideal-interface calculation below is not a serialized WKEM or independent assumption.

## Selection and provenance

Actual syscoin/PVUGC PR #1 was open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, initial and rechecked head dce77a1d012e3f9116e0c296c42de992d3482f74. Read PR metadata (no diff used), the last five substantive comments ending in R225, and the exact-version previous note MPC_HIDDEN_TAPE_PREFLIGHT_20261207_0919794.md, blob 31b4112eed0d181ec0de15c7f641e2c652d0d5df. Narrow commit-message searches for permutation, point function, compute-and-compare, hidden lock, homomorphism and graph coloring returned no matches; not a novelty guarantee. Destination read on rechecked head returned NOT_FOUND / HTTP 404. No web, source changes, new Core claims, native signing, agents, executable checker or external research. This is a static mathematical construction/repair iteration.

Missing operation: Build must serialize, before future evidence exists, the same safe precommitted native capability for release by every qualifying ORIGINAL witness. All three independent OR grounds and claim/source admission stay unchanged. Denote the actual bounded canonical padded source verifier by R_x(w), w of length n; no reduction to a smaller/easier relation and no source verification implementation claimed here. If multiple grounds have different lengths, use a type and length with injective bounded padding checked by R_x. Choose a security parameter k <= n (padding can increase n), an injective fixed public embedding J:{0,1}^k -> {0,1}^n such as appending zeros.

Mathematical change relative to R289 and local reversible-frame schemes: no reusable wire labels, no per-occurrence evaluator, no local correction tables. Try a single whole-witness involution whose *entire* input is an ORIGINAL certificate or its hidden translation, and whose nonidentity moves have an explicit ORIGINAL extraction in either direction. This addresses global consistency at the interface rather than relying on local truth-table consistency. Distinct valid witnesses have distinct endpoints; there is no canonical witness requirement. First derive the exact operation and simulator, then attempt public serialization. Do not benchmark an ideal secret evaluator.

## 1. Exact global action and correctness

Choose s uniformly from {0,1}^k, independently of the source, native signature S, checking key, exact native message and context. On tagged n-bit strings define the permutation P_s:

    P_s(0,z) = (1,z XOR J(s)) if R_x(z)=1; otherwise (0,z).
    P_s(1,z) = (0,z XOR J(s)) if R_x(z XOR J(s))=1; otherwise (1,z).

For each valid w the two points (0,w) and (1,w XOR J(s)) are transposed. Different valid w yield disjoint pairs; tags prevent cross-side ambiguity even when s=0. All other points are fixed. P_s is an involution. For FALSE, it is precisely identity. Each nontrivial move corresponds to an ORIGINAL valid witness: w=z on side 0, w=z XOR J(s) on side 1. A reduction that sampled s can calculate either directly. There is no need for a volunteered execution trace, representation, or list of adversary queries.

Candidate outer ciphertext B = S XOR H_cap(ctx,s), where H_cap is an independently domain-separated random oracle with output the signature's fixed encoding length, ctx contains all required binding and an independent capsule identifier. If P_s were available in a usable public representation, Open on any qualifying w evaluates P_s(0,w), XORs the two n-bit strings, inverts J and unmasks B. All witnesses recover the SAME S. Different witnesses need not have identical intermediate states. On malformed input or fixed point Open returns failure; that honest-code check is not security.

The operation is easy with a secret interpreter containing s. That is NOT a public representation. No claim that this interpreter can be published.

## 2. Arbitrary coherent query extraction in the ideal-interface model

This calculation is conditional on a trusted ideal unitary for P_s, not on concrete SHA or a public executable. A quantum adversary A can make coherent queries to the reversible permutation (or the XOR-output oracle; identity replacement then means the corresponding identity-function oracle), interleaved arbitrarily with QROM calls. Consider an honest single capsule; allow arbitrary nonuniform advice and source-correlated auxiliary input independent of fresh s, including retained source-generation randomness. The source relation may use the separate H_source namespace; condition on it, not on H_cap. Native material and S can be correlated with each other but must precede independent s. Let win be any fixed efficiently testable native acceptance/recovery event (with the hidden exact S available to the experiment if necessary). Its predicate is not changed by replacing P_s.

Let q_P bound the number of permutation queries, padding to that many if necessary with unused fixed-point queries in the experiment. Define p_j as the probability of measuring an active input to the j-th P query in the execution with *all* P calls replaced by identity. These probabilities include all setup and QROM randomness. At a query, P and identity agree on the complement of the active subspace, hence for a normalized query state |psi>,

    ||(U_P - U_I)|psi>|| <= 2 ||Pi_active |psi>||.

With a hybrid having an identity prefix and real-permutation suffix, the pre-query state at the changed call is exactly the identity-prefix state. The suffix is a norm-preserving evolution (purify A and its coins/measurements). Trace distance and convexity/Jensen bound the change in win probability by 2 sum_j sqrt(p_j). The same bound holds after averaging classical setup, native correlations and oracle samples. Thus

    |Pr[win with P] - Pr[win with identity]| <= 2 q_P sqrt(p_ext),

where p_ext = (sum_j p_j)/q_P. For q_P=0 the difference is zero. Explicit extractor: run A with identity replacing P, choose j uniformly, stop immediately before that query, measure the tagged input, map it to w with known s as above and check R_x. It succeeds with probability exactly p_ext. No inspection of a classical query log, cloning, or classical rewinding is used. It works also if the adversary would recover the capability using superpositions rather than a classical P query. In the FALSE case p_ext=0 and the hybrid is exact. For a hard-TRUE distribution, a nonnegligible *difference* implies a QPT ORIGINAL finder in this ideal model.

Next remove the correlation of B with H_cap(ctx,s) after replacing P by identity. Equivalent sampling: choose B uniformly, set H_cap(ctx,s)=B XOR S, choose all other values uniformly. Compare with a completely random H_cap independent of B and s. In the latter experiment s is independent of the full query state, including source material, VK, B and advice. For q_H queries, the expected probability mass on the hidden address (ctx,s) is at most 2^(-k) per query. The same prefix hybrid gives

    |Pr[win with identity, programmed H] - Pr[win with identity, independent H]| <= 2 q_H 2^(-k/2).

This bound uses the random-oracle idealization and the specific independent fresh s experiment; it is NOT a theorem from SHA preimage resistance alone. Combining, with p_0 the independent-H/identity native baseline,

    Pr[win with ideal P] <= p_0 + 2 q_H 2^(-k/2) + 2 q_P sqrt(p_ext).

In particular, this treats a native recovery or accepted forgery event directly rather than presuming recovery exposes an internal representation. But p_0 still requires its own precisely scoped native security theorem: if the exact native signature has already been released on the same message by a sibling or other activation, no ordinary EUF conclusion follows. A same-message exposure cannot be waved away by native signature unforgeability. The above single-target bound does not cover malicious capsule construction, correlations depending on s, or arbitrary selective opening. Independent honest sibling seeds can be sampled by an ideal experiment, but a full multi-capsule and endpoint proof is not supplied. R225 remains.

## 3. Public serialization attempt, not an assumed ideal evaluator

The desired mathematical operation for left inputs is a global source-conditioned XOR shift:

    Eval(C,0,w) = (1,w XOR J(s)) if R_x(w)=1,
                  (0,w) otherwise.

The right side must evaluate a translated source predicate and return the inverse move. The obvious reversible public program literally contains s; its gate list or constants reveal s. Unlike an oracle, a serialized reversible circuit is not just an input/output interface. This is a complete-view failure even if the quantum query lemma is correct.

Attempted repair: encrypt the shift instead of embedding it as a constant, using a hash-only hidden-point lock. For a single known valid w, Build can publish h=H("match",ctx,w), E=J(s) XOR H("mask",ctx,w) of appropriate lengths; a caller with w matches h and obtains J(s). Separate hash domains, public h, and the hidden-point premise are needed. But the actual setup has no such future w, and a single known valid point is not all-witness correctness. For a finite list of known witnesses one can create separate locks; that is explicitly excluded as an exponential table or changed source scope, so no fixture is implemented.

Try instead to compress the left point locks into a common entry. If the mask address is derived solely from the public accepting bit, H("mask",ctx,1), a caller computes it without a witness, and the literal E leaks the shift. This is not a problem with checking the right-hand permutation: all capability bytes already escaped on the left. A witness-specific address H("mask",ctx,w) avoids that direct attack but requires Build to know the masks at all future valid w, or generate a compact correlation that lets every such mask decrypt the same shift. With H_cap and the mask oracle ideal and distinct witness addresses, an explicit finite patch list at Build can cover only addresses queried/programmed; listing even a single valid w exposes a certificate in a hard-TRUE experiment. This is only a limitation of literal point-lock/patch serialization, not a proof about arbitrary nonblackbox hash constructions.

One can avoid fixed per-witness masks by proposing a public translator T(C,w) with output J(s) for accepting w. To serialize T via publicly readable gated constants or ordinary garbling exposing both input labels brings back the known R289 splice/accept-bit injection. Merely using a high-arity gate on the complete witness removes local mixing only in the ideal interface; a literal hash-lock implementation again needs the unknown future witness keys. This family is rejected at the selection stage without larger tables, new labels, rank sweeps or another coefficient basis.

The exact remaining equation is to sample (C,s) in classical PPT given x only, with s fresh, and implement the left shift for every original witness while preserving its full-public security. The inverse side additionally needs evaluating R_x on a hidden translated input, but it is not even necessary for basic release. Indeed a serialized public P satisfying the required security would directly give Build/Open by the outer ciphertext above. This implication is not an independent hardness assumption or a construction: the left shift alone already contains the missing original gate. Do not assume hidden-shift hardness, secret code, an ideal source oracle or an obfuscated permutation as a replacement for hash-only Build.

## 4. Handoff and scope

This attempted global action avoids the prior local-splice premise at its ideal interface and gives a conditional QPT query-extraction argument. It fails public serialization; no actual hash-only Build/Open, original witness extraction from the full serialized public view, native signature, or malicious setup was produced. No code was executed: the proposed concrete serializations fail by direct public inspection or require unknown witness enumeration before any useful implementation. The permutation is a mathematical tool, not a discrete-log/group foundation. Do not treat the ideal query argument as a breakthrough, or run further ordinary reversible-frame, point-lock or exponential complete-state fixtures. It is useful only if an independently justified serialization with an appropriate simulator is subsequently constructed.

The original greater-BTC-work, authenticated finite burn-refutation, and qualifying SYS inconsistency/tag-fault grounds remain unmodified. No change to LC depth/maturity, no new Core assertions, R316 is coverage-only. Full claim/anchor/burn/recipient/replay/deadline/source/context binding, graph and capsule preauthorization/DA, one-honest N-of-N erasure, useful completeness, same-message native forgery and explicit slot-global veto or activation-bound endpoint all remain obligations. No online release authority, on-chain source verifier, generic NP claim or deployment claim.
