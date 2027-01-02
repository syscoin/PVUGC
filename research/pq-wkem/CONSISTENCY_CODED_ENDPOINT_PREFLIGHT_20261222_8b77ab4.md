# Consistency-coded noncommutative endpoint preflight — 2026-12-22 (nonqualifying)

## Selection and provenance

Actual PR #1 start 8b77ab4ef500c69a4269944a75183c7b562fa055, syscoin/PVUGC, open/draft/unmerged, research/pq-wkem-validation-20260918. Read actual PR metadata, substantive discussion tail (R153/R176/R177/R225), exact latest note EXACT_COVER_ATOMIC_FRONTIER_PREFLIGHT_20261222_6e32455.md (blob e75003c295a83bca2af4cf91ee602526cd5b0983), DUAL_SEED_FUNCTION_SHARE_PREFLIGHT_20261222_c3ddd7a.md at the start head, and COMMITMENT_FIXED_RESPONSE_TRANSFER_PREFLIGHT_20261222_ecddbf5.md at 867091e9e2e33f693fd93ef67ad7254528988583. Narrow searches for MPC-in-head, smooth projective hash, hash proof system, Schreier, simultaneous conjugation, Barrington, permutation, conjugation and branching program returned no matches; this is not a claim of historical novelty. The existing handoff already rejects group-hash carriers as solutions. This preflight tests a specific consistency-coding repair, not a return to group hardness or a new group-based cryptographic assumption. No web/literature search, new Core claim, full PR diff, production code, agent or native signing. Destination at the pinned start returned NOT_FOUND HTTP 404. Head rechecked before append. Single new note only; create-file API is create-only but has no expected-head field, so verify one-commit ancestry and exact bytes after the action.

Exact missing original-source operation: a serialized classical-PPT public computation with one frozen safe native output for every qualified ORIGINAL certificate, generated before future witnesses, with cryptographic authentication inside the release path and a simulator for the entire public capsule. The proposed mathematical change to an occurrence-switchable branching program is to bind every repeated input occurrence through a separate group coordinate in the SAME accepting endpoint, not an optional verifier check. Unlike simply exposing both per-wire labels, an inconsistent occurrence path cannot reconstruct the accepting endpoint even if it reconstructs the ordinary verifier's accepting projection. Masking the endpoint by noncommutative conjugation is intended to avoid the low-degree additive private-coefficient trace evaluator. Explicit permutation operations below are combinatorial computation only; the only proposed cryptographic primitive is the hash pad. No discrete-log group or lattice assumption. Do not presume a polynomial branching-program compilation of the full actual verifier; test the release carrier and its repair first.

## 1. Candidate serialization

Let a public sequence of two-choice instructions M[i,b] in a finite explicit invertible transformation group G compute an accepting endpoint P* for all qualifying input assignments. For the full original relation such a compiler would need polynomial size and witness-preserving admission for all three grounds. For repeated occurrences, extend G by consistency coordinates: for each occurrence after the first of a variable, add an independent residue b_j-b_first modulo q>2. This is achieved by adding the negative bit in the first occurrence instruction and the positive bit in the later instruction, using a direct-product coordinate. Require P*=(ordinary accepting product,zero consistency vector). For any sequence of bits, all consistency coordinates zero iff every repeated occurrence agrees. This exact property means the raw R289-style independent occurrence splice, as a path reaching the same terminal endpoint, does not apply unchanged.

Build samples private invertible R_0,...,R_L and publishes every T[i,b]=R_(i-1)^(-1) M[i,b] R_i, together with a framed context, compiler specification and C=S xor Expand(ctx, P_sec), where P_sec=R_0^(-1) P* R_L and S is the frozen capability. Hash expansion is domain-separated. No group assumption is used for S. Open on an original certificate would follow the compiled bit choices and multiply the T entries, telescoping to R_0^(-1) P(w) R_L. Every accepted original certificate obtains precisely P_sec and hence S, irrespective of the particular witness. Rejecting paths have a different endpoint whenever the underlying compiler satisfies the specified property. This correctness equation alone does not imply hiding of the endpoint under public inspection.

## 2. Explicit FALSE consistency-coded counterexample

Take the ordinary permutation commutator program for x AND NOT x. Let A and B be noncommuting explicit permutations, with alpha=[A,B]=A B A^-1 B^-1 != I. For four occurrences b1,...,b4, the ordinary product is

    A^b1 B^(1-b2) A^(-b3) B^(-(1-b4)).

Add tags (b2-b1,b3-b1,b4-b1) modulo 3. The zero-tag condition forces all four bits equal. For either consistent assignment the ordinary product is I, hence no choice path (including inconsistent ones) gives (alpha,0). This is an explicit FALSE instance of the carrier, not an assertion about a real compiled BTC/SYS instance.

For any private masks, let D0 be the public product at all-zero choices. Its unmasked product is (I,0), hence D0=R0^-1 R4. Let D1 switch only the first choice to 1, and D2 switch only the second choice. Then the public ratios

    X=D1 D0^-1 = R0^-1 (A,(-1,-1,-1)) R0
    Y=D2 D0^-1 = R0^-1 (B^-1,(1,0,0)) R0

are accessible even though no occurrence path qualifies. Their commutator [X,Y^-1] cancels every abelian consistency coordinate. It is R0^-1 (alpha,0) R0. Thus

    [X,Y^-1] D0 = P_sec.

The public capsule gives the exact preimage of its pad, no hash inversion, no source witness and no representation supplied by an adversary. The operation is not evaluation of an inconsistent occurrence path; it combines complete path products using inverses and a commutator. The entire consistency-coded carrier fails FALSE hiding before source composition. This cannot be repaired by hashing the consistency vector along with the endpoint, increasing its modulus, or increasing the permutation dimension.

## 3. Attempted repair: nonabelian consistency groups

Changing the tags to noncommuting group elements might prevent the particular commutator from canceling their consistency coordinates. To test this repair without another fixture, derive the general endpoint-recovery equations for the same public conjugation interface. Suppose all transformations, including the tags, have a publicly known faithful representation by invertible d-by-d matrices over an efficiently computable finite field, with polynomial d and bitlength. This includes explicit permutations of polynomial degree via permutation matrices; a polynomial number of explicit finite factors can be represented by block-diagonal matrices if each factor has such a representation. We do not assert every arbitrary succinct group representation has this property.

Let A_i=M[i,0], P_i=A_1...A_i, P_0=I, and P_base=P_L. Let D0=T[1,0]...T[L,0], and D_i be the public product switching only choice i. Direct multiplication gives

    Q_i=P_(i-1) M[i,1] A_i^-1 P_(i-1)^-1
    U_i=D_i D0^-1=R0^-1 Q_i R0.

For every vector b of occurrence choices, independently of consistency,

    P(b) P_base^-1 = product_i Q_i^(b_i)

in instruction order (induct on the number of positions; the intervening baseline prefix factors telescope). The target Q*=P* P_base^-1 is public. If even one original qualifying witness exists, Q* belongs to the algebra generated by Q_i and I. The same conclusion holds in some FALSE instances, but that is not necessary for the hard-TRUE issue.

Here is a classical PPT recovery algorithm for the explicitly represented group. Maintain a basis of the matrix algebra, represented as vectors of d^2 field elements, with paired matrices in the masked algebra. Start with (I,I). For each basis element (V,W) and generator pair (Q_i,U_i), form (V Q_i,W U_i); add it exactly when the first matrix is linearly independent of the current basis. Repeat until invariant under right multiplication by every generator. At most d^2 independent insertions occur. Induction gives W=R0^-1 V R0 for each retained pair. At saturation the span contains every finite product of the public generators, hence Q* on every TRUE instance. Ordinary field linear algebra finds coefficients a_j such that Q*=sum_j a_j V_j. Conjugation is linear in V, so

    sum_j a_j W_j = R0^-1 Q* R0.

Multiplying this by D0 gives R0^-1 P* R_L=P_sec. All computations operate on public matrices; no secret masks, exponent extraction, discrete logarithm or hash inversion. This is a direct public algebra-closure evaluator of the masked endpoint, not a supplied-representation security claim. The retained linear combination need not describe a consistent path or original certificate. It recovers on every TRUE instance within this explicitly represented family, even when the original certificate is computationally hard to obtain. We do not assume that such a compiler exists for all original instances, nor claim a general lower bound on succinct group-action encodings. For the proposed nonabelian-tag repair, any polynomial-degree explicit matrix implementation retains this exact attack on hard TRUE. No QPT simulator can promote that interface to a witness-dependent release merely by claiming hidden conjugation. A classical algorithm is already within QPT.

To escape this particular recovery algorithm would require, at minimum, a genuinely succinct hidden action for which the public paired-product linear closure is unavailable, while still preventing the independent occurrence splice and arbitrary multiplication/inversion paths, and supporting identical accepting endpoint across all original witnesses. Publishing a circuit consisting of explicit private permutation keys around public instructions exposes the masks; merely naming a hidden conjugation evaluator is not a construction. An explicit polynomial-width transition table also permits arbitrary inspection. No such succinct hash-only encoding and full-public simulator has been constructed here. Do not run more group-order, dimension, tag, basis or width sweeps absent a concrete new evaluator. The algebra argument concerns this particular exposed conjugation interface, not all nonblack-box uses of hash functions.

## 4. Executed exact finite diagnostic

Container CPython ran the exact script below once, exit 0. SHA256 of script bytes 4055075df52eb9d12b238ad00baa6d60cd92acc41108a77c7f5f3019c61f50c2. This tests the new consistency-coordinate repair rather than repeating a raw occurrence-splice fixture. The later nonabelian repair is rejected by the exact paired-algebra equations above; no additional fixtures or performance claims.

```python
import hashlib
import itertools
import random

N, Q = 5, 3
I = (tuple(range(N)), (0, 0, 0))
A = ((1, 2, 3, 4, 0), (0, 0, 0))
B = ((1, 3, 4, 2, 0), (0, 0, 0))

def mul(a, b):
    return (tuple(a[0][i] for i in b[0]),
            tuple((x + y) % Q for x, y in zip(a[1], b[1])))

def inv(a):
    return (tuple(a[0].index(i) for i in range(N)),
            tuple((-x) % Q for x in a[1]))

def product(xs):
    z = I
    for x in xs:
        z = mul(z, x)
    return z

def comm(a, b):
    return product([a, b, inv(a), inv(b)])

def with_tags(a, tags):
    return (a[0], tuple(t % Q for t in tags))

def xor(a,b):
    return bytes(x ^ y for x,y in zip(a,b))
def pad(x):
    return hashlib.sha256(b'consistency-endpoint-diagnostic-v1\0' + bytes(x[0]) + bytes(x[1])).digest()

# Four occurrences of one bit. The ordinary commutator checks x AND NOT x;
# the tag vector is (b2-b1,b3-b1,b4-b1), so zero requires consistency.
M = [
    [with_tags(I, (0,0,0)), with_tags(A, (-1,-1,-1))],
    [with_tags(B, (0,0,0)), with_tags(I, (1,0,0))],
    [with_tags(I, (0,0,0)), with_tags(inv(A), (0,1,0))],
    [with_tags(inv(B), (0,0,0)), with_tags(I, (0,0,1))],
]
TGT = comm(A,B)
assert TGT != I
assert all(product(M[i][b] for i,b in enumerate(bits)) != TGT
           for bits in itertools.product((0,1), repeat=4))
# Fixture masks: deterministic randomness solely for reproducibility.
rng = random.Random(20261222)
R = [(tuple(rng.sample(range(N),N)),tuple(rng.randrange(Q) for _ in range(3))) for _ in range(5)]
T = [[product([inv(R[i]), m, R[i+1]]) for m in row] for i,row in enumerate(M)]
endpoint = product([inv(R[0]),TGT,R[-1]])
S = hashlib.sha256(b'synthetic payload, not a native signature').digest()
C = xor(S,pad(endpoint))

# Full-public endpoint computation, no masks, native key, or valid path.
def public_recover(T, C):
    D0 = product(row[0] for row in T)
    D1 = product(row[int(i == 0)] for i,row in enumerate(T))
    D2 = product(row[int(i == 1)] for i,row in enumerate(T))
    X = mul(D1,inv(D0))
    Y = mul(D2,inv(D0))
    candidate = mul(comm(X,inv(Y)),D0)
    return candidate,xor(C,pad(candidate))

recovered,plain = public_recover(T,C)
assert recovered == endpoint and plain == S
print('consistent original assignments: 2, accepting: 0')
print('independent occurrence paths: 16, accepting full consistency-coded endpoint: 0')
print('public transported commutator recovers exact setup endpoint and synthetic payload')
print('target permutation:',TGT[0])
```

Captured stdout:
```
consistent original assignments: 2, accepting: 0
independent occurrence paths: 16, accepting full consistency-coded endpoint: 0
public transported commutator recovers exact setup endpoint and synthetic payload
target permutation: (3, 1, 0, 2, 4)
```

## Disposition

Rejected this explicit masked-endpoint carrier and its explicit-matrix nonabelian consistency repair. No new security assumption or generic impossibility theorem. No original-source compiler or end-to-end Build_inc/Open_inc, native signature, full-public FALSE or arbitrary hard-TRUE extraction reduction, malicious setup, multi-capsule or same-message forgery proof. The missing operation remains an actual compact public hash-only evaluator for the original relation, not just a correctness identity. Future work must change the public representation/evaluation mechanism rather than tuning this family. Preserve all three independent grounds, R316 maturity and actual authenticated ancestry correction, R225 native endpoint slot scope, distinct one-honest setup and observer roles, timely evidence and enforceable inclusion. No greater Syscoin work, second notary, online issuer, new source semantics or on-chain source verifier. No ordinary PR comment or qualifying notification. Preservation is not progress.
