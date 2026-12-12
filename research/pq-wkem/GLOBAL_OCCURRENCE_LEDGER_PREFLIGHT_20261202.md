# Global occurrence-consistency ledger with hidden permutation coordinates — 2026-12-02

NONQUALIFYING. Static construction and explicit repair analysis. No ordinary PR comment, native signature, consensus test, executed checker or new Core claim.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged; actual start and rechecked head b16af87f8a17ce1f94ee2d608a17cba852286965, branch research/pq-wkem-validation-20260918. Read actual metadata, recent substantive comments including R225, exact head commit filename, TRACE_INDEXED_CYCLE_DISCLOSURE_PREFLIGHT_20261202.md (blob 5913117c93e2d56059f41346ea5310b3a96989fe), WHOLE_WITNESS_CONSTRAINT_PROPAGATION_PREFLIGHT_20261202.md, SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md, PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md, INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md, NATIVE_AUTH_PATH_GRAFT_PREFLIGHT_20261202.md and GLOBAL_ISOMORPHISM_TRANSPORT_PREFLIGHT_20261201.md at the actual head. Destination absent (404). No web, external literature, complete PR diff or other repository writes.

## 1. Selection: enforce occurrence consistency in the release product itself

Missing original operation: classical PPT Build_inc(x,S) before future qualifying ORIGINAL certificates exist; public Open_inc(C,w)=S for EVERY such w; joint full-public arbitrary-QPT recovery/accepted-native-forgery security. S is one frozen safe native cancellation capability; R_x is the unchanged independently sufficient OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest failures: R289 incompatible local label splicing, occurrence switching in public branching programs, R327 private-coefficient interpolation, and the preceding trace-indexed cycle's exposed endpoint keys. Explicit mathematical change: enforce ALL repeated-input consistency equations directly in the secret recovery state, simultaneously with every local nonlinear predicate. Do not rely on software refusing inconsistent row selections, and do not expose a separate acceptance flag. In contrast to the recent global isomorphism's affine independent-switch representation of a nonlinear gate, here each local nonlinear gate has its complete local truth table and a dedicated failure coordinate. The consistency constraints alone are affine. The intended invariant is that EVERY sequence of public local row selections yielding the exact terminal key specifies one complete valid original trace, even if the adversary selects incompatible occurrences. Permutations below are just a finite explicit representation, not a group-hardness assumption, discrete-log foundation or independent puzzle.

Compile the full bounded verifier to local predicates P_i on distinct variables in each scope U_i, with constant scope size, and include all original-input canonicalization, actual computation gates, output acceptance, and fixed inputs as local constraints. Use ordinary Boolean circuit gate truth tables and unit constraints, each individually satisfiable and nonconstant. Any repeated variable within one gate can be handled by its actual reduced-scope predicate; remove tautological constraints and represent an impossible constant by conflicting unit constraints on a fresh variable. Require that a satisfying assignment projects to the full original certificate and that every qualifying certificate efficiently extends to such an assignment by running the verifier. This is a formal compiler input, not a claim that real BTC/SYS consensus execution was tested.

For each variable v choose one reference occurrence r(v). For each other occurrence (i,v), create a consistency coordinate c(i,v) that tests equality with that reference. Let d be the number of constraints plus consistency coordinates. Give every coordinate a separate pair of points on a carrier of size 2d (add independent unused points if desired). Let t_i be the transposition for the failure of P_i, and t_c the transposition for consistency coordinate c. All these transpositions commute because they have disjoint supports. Randomly relabel all carrier points by a hidden uniform permutation pi, so factor labels and supports are not printed. Write products using any fixed consistent permutation composition convention.

For row a in {0,1}^U_i define the permutation A_i(a) as follows:

* Include t_i iff P_i(a)=0.
* For each occurrence (i,v) that is not the reference, include t_c(i,v) iff a_v=1.
* For each reference occurrence r(v)=(i,v), include ALL t_c(k,v) for its nonreference occurrences iff a_v=1.

The product contains a dedicated failure coordinate for each local predicate, and each consistency transposition occurs with total parity a_(i,v) XOR a_(r(v),v). Thus for ANY sequence of independently selected local rows a=(a_1,...,a_m),

    A_1(a_1)...A_m(a_m)=identity

if and only if the local rows form a single consistent satisfying assignment. Nonlinearity is not approximated by affine constraints. This equivalence holds on FALSE as well: no raw row sequence can yield identity on FALSE.

## 2. Serialized masked construction and the intended repair

Sample independent uniform permutations R_1,...,R_m on the ENTIRE carrier, not merely masks in the small commuting subgroup. Fix R_0=identity. Publish all masked row permutations

    T_i(a)=R_(i-1)^(-1) A_i(a) R_i.

Let K=R_m, D=S XOR ExpandHash("payload",ctx,Encode(K),len(S)). Publish T, the scopes and row indexing necessary for public evaluation, D, x, ctx and the ordinary native VK/message and related metadata. A carrier of polynomial size and explicit permutation tables give classical PPT Build; no unknown original witness is needed. If desired make carrier size large enough for K's nominal entropy; this does not repair the attack below. Canonical encoding of a permutation is its ordered image list. The only candidate cryptographic primitive here is the domain-separated hash expansion.

Open on a complete genuine w computes the canonical verifier trace, selects its local row in each table, and multiplies the selected T in order. Telescoping gives

    Product_i T_i(a_i) = (Product_i A_i(a_i)) R_m.

Every complete qualifying w gives K exactly. Conversely any sequence giving K must provide a complete consistent satisfying assignment, by right cancellation. In particular the earlier occurrence-switching attack cannot simply choose incompatible rows and obtain K; all consistency coordinates are part of the raw KDF input. No extraction is asserted for arbitrary attackers merely from this representation theorem. Public permutation multiplication and hash decryption need no secret evaluator.

First repair against obvious componentwise splicing: instead of exposing a direct product of separately indexed components, use the hidden global permutation pi and the independent full-carrier R_i above. Published T_i generally mix all points, and a raw coordinate of one T_i is not a coordinate of the final hidden consistency ledger. The question is whether this actually conceals the ledger from arbitrary manipulation of public tables.

## 3. Exact normalization and hidden-factor recovery

Choose any public reference row b_i in every table. Let B_0=identity and B_i=Product_(k<=i) T_k(b_k). Denote A_ref,i=Product_(k<=i) A_k(b_k). Then B_i=A_ref,i R_i. Compute the following PUBLIC permutation for every local row:

    E_i(a)=B_(i-1) T_i(a) T_i(b_i)^(-1) B_(i-1)^(-1)
          =A_ref,i-1 A_i(a) A_i(b_i)^(-1) A_ref,i-1^(-1)
          =A_i(a) A_i(b_i)^(-1).

The last equality uses commutation of the actual disjoint transpositions, not of the random full-carrier masks. Arbitrary R_i cancel. The hidden pi need not be recovered. Each E_i(a) is a product of disjoint transpositions; its ordinary permutation cycle decomposition exposes the actual participating unordered pairs of carrier points. For each pair t, record the set of table indices i in which it appears for at least one a. Every ledger transposition is detected because its local bit or predicate is nonconstant and the entire local table is public.

* If t occurs in exactly one table i, it is that table's predicate-failure transposition. For any local satisfying row a of P_i (found by inspecting its constant-size local truth table), t appears in E_i(a) exactly when P_i(b_i)=0. This determines whether t belongs to A_ref,m.
* If t occurs in exactly two tables i,k, it is a consistency transposition linking occurrences in different scopes. The variable identity need not be recovered, including when several consistency pairs share the same two table indices. Let 0_i,0_k denote the all-zero local rows. The consistency exponent on these two rows is zero. Therefore t appears in E_i(0_i) E_k(0_k) exactly when the reference rows' corresponding occurrences disagree. This determines whether t belongs to A_ref,m.

No other occurrence pattern exists in the specified compiler. A variable appearing only once creates no consistency coordinate. Every predicate is individually satisfiable and nonconstant, even if the conjunction is FALSE. This includes conflicting unit constraints, whose local satisfying rows can be found separately.

The attacker thus obtains A_ref,m as the product of the actual transpositions selected by the above tests. Recover

    K=A_ref,m^(-1) B_m

and unmask D. This recovers the exact S on FALSE or hard TRUE, without finding a valid original certificate, solving any native or hash problem, or supplying a row sequence yielding K. The attacker combines publicly normalized permutation differences, not incompatible raw local labels. On FALSE the recovered terminal permutation has NO representation as the stipulated valid raw row product, precisely why the representation-to-witness implication does not restrict the attacker.

Time is polynomial in the number and explicit size of tables and carrier: prefix products, inverses and cycle decompositions are ordinary permutation operations; local row inspection is constant-size. No hidden coordinate labels, secret random masks, builder tape, representation from the adversary, or hash-oracle query log is needed. This is a classical attack and therefore defeats the intended QPT claim for this concrete encoding. It is not a theorem about arbitrary noncommutative program encodings or concrete SHA, and no crypto primitive is broken. No fixture is needed to verify the exact normalization identity.

## 4. Noncommuting repair boundary

A possible repair is to put consistency checks in a single noncommuting product rather than in commuting disjoint factors. Merely replacing transpositions by arbitrary permutations destroys the identity-on-consistent-input equation: two equal-one occurrences contribute g and g^(-1) but intervening factors need not commute. For example g h g^(-1) h^(-1) need not be identity even when both paired equality checks are satisfied. Arranging all pairs consecutively would require reusing a local row selection in several positions or otherwise carrying its values across positions. Publishing those as separate selectable instructions reintroduces the very occurrence-consistency problem the ledger was intended to solve. A noncommutative design must actually construct a public serialized product/program that handles arbitrary overlapping constraint scopes and still gives ONE common secret for all complete valid traces. It must avoid a public factor decomposition or other arbitrary-computation normalization attack, and provide joint simulation of all public instructions and related capsules. No such repair is implemented here. Hashing intermediate permutation states breaks the existing telescoping correctness unless a new correlation is supplied; hashing the final K does not repair direct K recovery.

Reject disjoint-ledger factors even with arbitrary full-carrier masks and hidden factor coordinates. Do not repeat with larger permutations, different disjoint cycles, more consistency bits, another coordinate basis or additional fixtures. The useful new target, if continuing with occurrence consistency, is an explicit non-factorizable source-coupled public evaluator with the exact global trace consistency equation AND an arbitrary-QPT reduction, not merely a proof that correct representations yield witnesses. Do not assume a noncommuting hardness premise as a hash-only foundation.

## 5. Unchanged composition requirements

Original source scope remains exact same-anchor greater BTC cumulative work, finite authenticated burn refutation rather than absent ordinary membership paths, and qualified inconsistent SYS histories/independently authenticated complete relevant tag-fault carrier at actual LC maturity. R316 stale-reference coverage only, not an LC defect. No new Core/deployment claims. Preserve R225 slot-global versus activation-specific native endpoint choice, one-honest N-of-N erasure/setup distinct from notary and observers, graph/capsule binding, malicious setup and abort, useful capsule correctness and DA before funding, source-coin retention, native checking-key/context correlations, selective openings and related capsules, exact recovery versus arbitrary same-message accepted native forgery, and enforceable inclusion. No qualifying missing advance or generic impossibility claim.
