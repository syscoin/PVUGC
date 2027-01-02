# Read-many noncommuting word program with global occurrence fingerprints — construction/repair preflight

2026-12-31. Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 9b09df47066327ef12e47d1c686926ae924197aa. Read actual PR metadata, last substantive R153/R176/R177/R225 comments, exact start commit filename and SINGULAR_PATH_PRODUCT_PREFLIGHT_20261231_ea7b3ae.md (blob 41de1e93aeb0d46cce5a3cf9a524a3d4957f9315), PAIRED_PRG_FRONTIER_PREFLIGHT_20261231_528979a.md (c2812336443d1445df5abe1118761357d26d2b4a), CHALLENGE_SPLIT_EXTRACTION_PREFLIGHT_20261230_d5f255a.md (c11cde2ae629073de3f3ff5eb753c4e2e62ba979), FORWARD_COMMUTING_ACTION_PREFLIGHT_20261230_82b19f8.md (f569e506eb218a0207f63c34fff49639e2c73fad) at exact start SHA. Rechecked PR head unchanged and destination absent at that exact ref (GitHub NOT_FOUND 404). No external web/literature or new Core source claims.

## Selection before implementation

Missing original operation: serialize a polynomial-size public representation of whole-source acceptance that binds all occurrences of the same ORIGINAL witness/trace bit, returns a Build-known hidden terminal value on every genuine accepted word, and admits joint FALSE and hard-TRUE simulation. The previous singular product has a public linear search with exact zero rejection and no compact whole-state verifier; the paired PRG lacks coalescence; R289 allows independent local label selection. Mathematical change: compile the bounded original verifier into a read-many *noncommuting permutation word*, and append a global occurrence-consistency fingerprint to each instruction in the same hidden terminal group representation. Use a hash of the whole final permutation, not a public acceptance scalar, and do not give a separate public fingerprint-removal or consistency-decoding function. An inconsistent path no longer has the same terminal permutation as a consistent accepting path, even if the verifier word alone accepts. This checks a concrete different repair, not another low-degree coefficient or linear span experiment. Finite permutations are used only as explicit efficiently computable combinatorial encodings, not a discrete-log assumption, group-based cryptographic wrapper or alternative foundation.

Grant the unchanged bounded deterministic original three-ground relation R(x,w), all actual source authentication, relevance, claim and maturity checks. Compile the bounded deterministic verifier into Boolean gate constraints (with original witness and deterministic computation trace as inputs), then a CNF F_x(z) with constant-width clauses. Every satisfying assignment must decode a qualifying ORIGINAL w; every qualifying w has a satisfying extension. The extra fixed serialization sentinel t=1 is solely a checked encoding bit, not an additional challenge condition. Public x and ctx still bind the entire claim/source/window/native endpoint. This is a symbolic compiler from a bounded deterministic verifier, not an instantiated actual Core/source verifier. Simplify constants; the construction check below covers nonempty clauses over bits. An explicitly empty clause can be handled separately and is not needed for the counterexample.

## Actual polynomial-size word compiler and proposed Build/Open

Use permutations of five elements, with products interpreted rightmost action first. A literal can be encoded by a one-instruction word that returns a chosen 5-cycle g on truth, identity e otherwise. Given a word P for a predicate with outputs e,g, the word P^-1 g gives the opposite predicate with outputs e,g. Inverse means reverse instruction order and invert each selected permutation; constants are unconditional instructions. For conjunction use the word P Q P^-1 Q^-1, where P,Q produce respectively A,B on true, e on false, with [A,B]=A B A^-1 B^-1 a 5-cycle. Every desired target 5-cycle is obtainable from a fixed such pair by simultaneous relabeling of the five points (all 5-cycles are conjugate in S5). Use this recursively and De Morgan for disjunction. Balance the AND of clauses; depth is O(log |F_x|), and the constant-factor length recurrence gives polynomial length L. Repeated input occurrences remain distinct positions in the word, and the intended Open supplies the SAME bit at each occurrence. Constants have no consistency variable.

One explicit pair, cycle notation, is A=(1 2 3 4 5), B=(1 3 5 4 2), with [A,B]=(1 4 3 5 2)=gamma. Compile F_x to word P with target A. Compile the serialization sentinel t=1 to a one-instruction Q with target B. Top-level word is P Q P^-1 Q^-1. The accepting terminal verifier product is gamma, rejection e, on consistent assignments. In particular, Build can determine gamma even when x is FALSE, without any original witness.

Enforce occurrence consistency cryptographically in the proposed output representation as follows. For each input variable v, and each occurrence j after its first occurrence j0, make one disjoint two-point permutation coordinate. At j0 contribute the transposition to the power b_j0, and at j contribute that transposition to the power b_j; all other positions contribute identity. In that coordinate the final product is identity iff the two chosen bits agree. Taking all such coordinates yields fingerprint product f(a)=e iff the whole occurrence assignment a is globally consistent. All fingerprint coordinates associated with v are collectively denoted G_v. Distinct variable supports are disjoint, including the sentinel's. Unconditional constants contribute no fingerprint. Fingerprint checking here is inside the terminal permutation, not an honest-code postcheck. The whole product lives in S5 times the product of the G_v, represented as ordinary permutations on a disjoint union of O(L) points.

Let T_j,b=(P_j,b,F_j,b) be the combined instruction, using P_j,b here for the j-th verifier permutation of the top-level word. Sample independent secret permutations D_0,...,D_L of the whole ambient point set. Serialize M_j,b=D_(j-1) T_j,b D_j^-1 for both branches, plus ctx and c=sigma_cancel xor G(ctx,canonical(D_0 (gamma,e) D_L^-1)). G is a domain-separated hash expansion to the payload length; no hidden evaluator. Open computes W(a)=M_1,a1 ... M_L,aL for a consistent assignment from its original witness and deterministic trace and t=1. On each qualifying w this equals D_0 (gamma,e) D_L^-1 by telescoping, giving the exact same payload. Each inconsistent occurrence assignment instead has nonidentity fingerprint, so direct W(a) differs from the accepted terminal word (apart from hash collisions for the pad). Rejecting consistent assignments also differ. All setup/evaluation algorithms are classical polynomial time in the bounded circuit size, although quadratic-scale permutation serialization is not claimed practical. This is a concrete candidate for the missing gate, not a simulator or a security proof.

## Full-public correctness-to-security test

The product identity that prevents a direct split-mask splice does not prevent manipulation of complete public word products. On any FALSE F_x, the all-zero assignment makes the source word P evaluate to e and the sentinel t=0 makes Q=e. Its consistent fingerprint is e. Denote the all-zero full word product W0=D_0 D_L^-1.

An independent-occurrence evaluation of a compiled P can be made to output A without satisfying F_x. Here is a constructive induction, not an assumption of an accepted original witness. Every variable literal can be independently set to produce either output. Inversion/constant multiplication for NOT swaps the desired output. For a conjunction word, copies of the two operand subwords can be chosen independently: to produce its commutator target, set the first copies to their respective nontrivial targets and the inverse copies to their inverses; to produce identity, set at least one operand and its inverse to identity, with the other operand and its inverse matching. The same induction covers De Morgan OR. Repeated literals and contradictory unit clauses cause no obstruction because this is a word assignment, not a consistent formula assignment. Constant-simplified nonempty-clause CNF admits this construction even when unsatisfiable. The algorithm simply traverses the compiled word tree, whose size is polynomial. It is valid to know the compiler and original formula; secrecy of which instructions are copies is not a premise of the full public model.

Now evaluate two *complete* occurrence words, a and b, under the SAME serialized capsule:

* For a, choose only the first P copy to have independent-occurrence output A; leave the inverse P copy and both Q copies at the all-zero baseline. The verifier terminal product is A. Any inconsistency fingerprint is supported only on source/trace variables, because the sentinel remains zero at both occurrences.
* For b, choose only the first Q copy's sentinel occurrence to be 1; leave all P copies and the inverse Q copy at the baseline. The verifier product is B. Any inconsistency fingerprint is supported only on the sentinel variable.

These words need not represent any original certificate. Compute the public normalized permutations U=W(a) W0^-1 and V=W(b) W0^-1. By telescoping they are

    U = D_0 (A, f(a)) D_0^-1
    V = D_0 (B, f(b)) D_0^-1.

Since f(a) and f(b) have disjoint variable supports, they commute, even if each is individually noncommutative. Consequently their complete public commutator is

    U V U^-1 V^-1 = D_0 ([A,B], e) D_0^-1.

Multiplying this by W0 gives the exact Build-known terminal permutation D_0 (gamma,e) D_L^-1. Hashing its canonical encoding gives the actual DEM pad, and XOR recovers the exact supplied sigma_cancel on FALSE x. This is a straight-line classical PPT full-public attack with no original qualifying certificate, no adversary representation restriction, no oracle programming, and no hash inversion/collision or native forgery assumption. The independent permutations D_i need not be recovered or classified. It works with all group factors hidden in a common ambient permutation, not only when their coordinate labels are visible. It is a candidate-specific counterexample, not a theorem that all nonlinear word encodings fail. No actual original source instance was instantiated.

## Repair test: nonabelian consistency coordinates

Try giving each variable its own genuinely nonabelian fingerprint group, for instance using three selected occurrence factors g^b1, h^b2, (gh)^(-b3), whose product is identity on all-equal bits. Retain independent pair consistency factors to guarantee rejection of any inconsistent occurrence vector. This makes individual variable fingerprints noncommutative and removes the simpler strategy of taking derived subgroups merely to erase an abelian fingerprint. But it does not remove the exact cross-variable commutator above: regardless of the internal groups and their orders, source-only and sentinel-only fingerprints commute because they have disjoint supports. Thus the proposed repair fails unchanged. No need to enlarge dimensions or test additional group choices. Even if the outer extra sentinel were omitted, analogous separation would have to be excluded for every disjoint-support commutator that produces an accepting verifier element; the explicit attack here is for the specified top-level compiler, not a proof for every compiler without that sentinel.

A possible different architecture is a single genuinely coupled noncommuting fingerprint, so two disjoint sets of altered variables can induce noncommuting noise. But then one must give an explicit polynomial word generator whose fingerprint is identity for EVERY consistent assignment and whose joint evaluator remains secure even under arbitrary public group operations. Simply hashing the whole occurrence transcript outside the word provides a public correction/verification, not the missing secret-dependent coupled output. No such coupled generator or security reduction has been constructed here. Avoid another direct product, hiding the factor partition with a different random permutation, a new group order, or another exact occurrence table. The group-word compiler does not require a common original witness; the failed security is in the joint serialized evaluator.

## Executed calculation and handoff

Only the elementary commutator identity was independently calculated in local Python (container execution). Exact essential code and resulting tuples, zero-based images:

```python
def c(*p):
    d=list(range(5))
    for x,y in zip(p,p[1:]+p[:1]): d[x-1]=y-1
    return tuple(d)
def mul(a,b): return tuple(a[b[i]] for i in range(5))
def inv(a): return tuple(a.index(i) for i in range(5))
a=c(1,2,3,4,5); b=c(1,3,5,4,2)
v=mul(mul(mul(a,b),inv(a)),inv(b))
print(a,b,v)
s=0; seq=[]
for _ in range(5): seq.append(s+1); s=v[s]
print(seq,s+1)
```

Output of the essential print statements:
```
(1, 2, 3, 4, 0) (2, 0, 4, 1, 3) (3, 0, 4, 2, 1)
[1, 4, 3, 5, 2] 1
```

The invoked command additionally printed the irrelevant debug line "cycle [1, 0]" between the two essential outputs; it has no mathematical significance. The rest of the derivation is symbolic. No whole compiler/checker execution, actual source verification, native signature, agent, or QPT experiment was invoked. No proof of full-public FALSE or hard-TRUE security, native forgery reduction, malicious capsule setup, auxiliary or sibling composition. Preserve R289/R303/R327, R316 coverage correction, R225 endpoint scope, all three original grounds and network/DA constraints. The next missing operation remains a classical-PPT coupled source-dependent public evaluator with a joint simulator; do not treat a group-hardness assumption or an unspecified private coupled fingerprint generator as a hash-only solution. Nonqualifying construction/repair preflight, not a breakthrough, generic impossibility or archive-wide novelty assertion. No ordinary PR comment.
