# Whole-source commuting hash-permutation transport — construction and repair preflight

2026-12-21. PR #1 syscoin/PVUGC start 6f98fa74a0c817c5a6d9034ec13f227441145de4, open/draft/unmerged, same-repository branch research/pq-wkem-validation-20260918. Read metadata, recent returned substantive comments (through R225), head commit metadata, exact FSS_RESIDUAL_TREE_PREFLIGHT_20261221_b1931ad.md (blob c7ee68b5851104ea1938aab9a3d53f3840032047), and MPC_FIXED_TAPE_PREFLIGHT_20261221_3426e90.md. Bounded commit-message searches for Feistel/orbit/permutation, special soundness/double opening/sigma protocol/extractable commitment, and projective hash returned no matches; not a novelty determination. Target path absent (404) at rechecked start. No new Core claim or external search.

## Selection: transport a secret action along the entire original witness

Keep the same typed, claim/window-bound ORIGINAL three-ground relation R_x(w) and native cancellation capability sigma. The missing operation is a compact hash-only action Q_w, computable from an arbitrary ORIGINAL witness, which transports a public encoding of a secret action on a public anchor a to that action's value at a public point x. For every qualifying w, require Q_w(a)=x and Q_w(P_s(a))=P_s(x), where P_s is a hash-keyed permutation chosen by Build. This is the exact common-value transport equation, not an assumption we can use as a foundation. Mathematical change from R289/local-mask or FSS residual-tree approaches: a single action derived from the whole source, with no per-occurrence garbled labels, additive trace polynomial or accepting-prefix table. Need actual source mapping and security, not just correctness of an abstract commutative action.

Candidate Build: sample s, compute A=P_s(a), K=P_s(x), publish A and E=sigma XOR Expand(H(ctx,K)), with typed ctx and domain separation. Open: compute Q_w(A), use the same KDF, and recover sigma. Need a public description of Q from original source bytes and x, never a hidden evaluator; moreover it cannot simply take a verifier bit as the action. A simulator on FALSE must simulate the full A,E, native VK/message, source commitments, auxiliary input and correlated capsule distribution. A successful unauthorized recovery must yield the qualifying original certificate or an independent QPT hash/native break. We analyze honest correctness and the joint public distribution before claiming any such reduction. The transport would require that *all* valid witnesses map a to the same x; actual source commitments do not automatically provide this map. Grant that property only for the following diagnostic tests, without treating it as a substitute source relation.

## Candidate A: same-direction hash shears

On pairs of n-bit words, P_f(L,R)=(L,R XOR f(L)), Q_g(L,R)=(L,R XOR g(L)), f and g hash-keyed functions. They commute without any algebraic hardness assumption, and are efficiently invertible. For a=(l,r), x=(l,r XOR g(l)), A=(l,r XOR f(l)), the shared point is K=(l,A_R XOR a_R XOR x_R). Every ingredient is public. All correct witnesses produce the same K, but so does a classical observer with no witness, including a fabricated claim. Thus this is rejected analytically before tests. It is not the same attack as a portable occurrence-label splice: even the entire action leaks its translation at the public orbit coordinate. No secrecy simulator is possible for this candidate's proposed KDF mask.

## Candidate B: cross-coordinate Feistel shears, and the correction attempt

Change Q to act on the other coordinate: P_f(L,R)=(L,R XOR f(L)); Q_g(L,R)=(L XOR g(R),R). This removes the previous direct recovery of the second coordinate of K from a,x,A. It is not a discrete-log group construction. For a=(0,0), grant g(0)=delta != 0, so x=(delta,0). Write f0=f(0), fd=f(delta), z=g(f0). Then

A=(0,f0); K=P_f(x)=(delta,fd); B=Q_g(A)=(z,f0).

Commutation at this one anchor, not globally, suffices for the proposed release. It holds iff fd=f0 and z=delta. In the diagnostic independent random-function model, f0 and fd are independent uniform n-bit words, and g is independently uniform conditioned on g(0)=delta. If f0=0, z=delta deterministically; otherwise z is independently uniform. For N=2^n, exact probability B=K is (1/N)(1/N)+(1-1/N)(1/N)(1/N)=(2N-1)/N^3. Even honest correctness fails overwhelmingly. Domain-separated random-function idealization only; no statement that SHA satisfies this distribution exactly.

Repair attempt: publish a secret-action correction L(C,z) so the full-witness z repairs B to K, without publishing fd or portable mask material. Permit arbitrary nonlinear hash computation in L, not just an XOR correction. In the diagnostic distribution, conditional on the entire f table (thus on any independently chosen Build tape and capsule C constructed from f, public x,a and independent tape), z has the same law as a sample made using public f0=A_R: z=delta for f0=0, uniform otherwise. A simulator can sample z itself and execute L and the KDF. This joint-distribution equality, not merely a marginal entropy calculation, holds for any such C. If an Open restricted to this witness-dependent interface recovers sigma with probability p, a classical observer without g recovers with exactly p under this diagnostic distribution. The same argument extends to adaptive repeated evaluations at any public g-inputs if the sole conditioning is g(0)=delta and the builder's view is independent of the other g entries: use a lazy random-function table with that point fixed, rather than independent samples on repeated queries. This is an exact statement about the restricted random-function interface, not an arbitrary QPT extraction theorem. It does NOT apply when Open checks actual source authentication involving the g queries or the builder has source-dependent correlations with them. Those are precisely what need implementation; the repair cannot assume they are available. Simply requiring an honest-code R_x(w) test before L does not protect L. Publishing fd XOR f0 as a correction discloses fd immediately. Reject independent cross-shear and independently sampled nonlinear correction variants. The result does not rule out structured source-dependent noncommuting transports with a genuine jointly correlated correction.

## Candidate C: change coordinates to recover commutation without exposed translation

Conjugate the same-direction commuting shears by a common hash-Feistel permutation pi: P'=pi^{-1} P_f pi, Q'=pi^{-1} Q_g pi. This restores correctness of transport for abstract actions. If pi's public hash keys are available, anyone computes pi(a),pi(x),pi(A), reconstructs pi(K) by the same public XOR relation from candidate A, and inverts pi. If pi is secret, Open cannot generally compute Q'_w(A); publishing code with those keys readable defeats the repair. An independently justified implementation of only the witness-conditioned conjugated action, not the hidden pi or a raw translation, would be necessary. Ordinary public hash-Feistel encryption does not supply such a primitive. No further rounds/parameter sweep of these same constructions.

## Handoff

A genuine transport would need a source-defined action Q_{x,w} using full original authentication, a Build-secret action that can be evaluated on public a and x, and a compact public way to evaluate their common endpoint from the witness, with no publicly computable orbit coordinate or simulator of the witness-derived action. This is not implemented by the above proposals. In particular independent extra hash values from the source holder cannot repair correctness if they can be simulated from the public conditioned value and independent Build view. The next attempt must change that joint distribution using actual original source dependence, not use an independent hash puzzle or require all witnesses to have a common hash preimage. This preflight does not establish a general impossibility, native signature security, malicious setup, selective openings, or actual source consensus validation. All three OR grounds, LC admission/depth, R225 native endpoint scope and N-of-N trust boundaries unchanged. No qualifying constructive advance, no ordinary PR comment.

## Exact local checker (CPython, stdlib; enumerates only the relevant independent random-function values, not source evidence)

```python
from collections import Counter
from itertools import product
from fractions import Fraction

def check(n):
    N=1<<n
    delta=1
    # a=(0,0), x=(delta,0). Enumerate only relevant values.
    # f0=f(0), fd=f(delta), g(0)=delta. If f0=0,
    # g(f0)=delta; otherwise independent uniform.
    joint=Counter()
    commutes=0
    total=0
    for f0,fd,u in product(range(N), repeat=3):
        z=delta if f0==0 else u
        A=(0,f0)
        K=(delta,fd)
        B=(z,f0)
        # Q_g(P_f(a))=B, P_f(Q_g(a))=K.
        assert A[1]==B[1]
        joint[f0,fd,z]+=1
        total+=1
        commutes+=(B==K)
    for f0,fd,z in product(range(N),repeat=3):
        expected=(N if z==delta else 0) if f0==0 else 1
        assert joint[f0,fd,z]==expected
    p=Fraction(commutes,total)
    assert p==Fraction(2*N-1,N**3)
    print(f'n={n} N={N} cases={total} commutes={commutes} p={p}; exact conditional independence verified')
for n in (1,2,3,4):
    check(n)
```

Captured successful output:
```
n=1 N=2 cases=8 commutes=3 p=3/8; exact conditional independence verified
n=2 N=4 cases=64 commutes=7 p=7/64; exact conditional independence verified
n=3 N=8 cases=512 commutes=15 p=15/512; exact conditional independence verified
n=4 N=16 cases=4096 commutes=31 p=31/4096; exact conditional independence verified
```
