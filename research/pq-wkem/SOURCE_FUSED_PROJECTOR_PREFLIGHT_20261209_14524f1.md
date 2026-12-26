# Fused noncommutative projector compiler — 2026-12-09

Nonqualifying construction/repair attempt, not an ORIGINAL WKEM. No ordinary PR comment.

## Continuity and preflight selection

Actual PVUGC PR #1 is open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 14524f18dcb421f9033d451f99a993f76ba9a76b. Read PR metadata, relevant substantive comments through R225, exact head note SOURCE_SEPARATOR_GLUE_PREFLIGHT_20261209_73f44dd.md (blob a52ea1b2dcb7054ce4c90d17c86e2cce5b5cf6b1). Narrow commit searches for noncommutative, branching program, projector and tensor train returned no hits; not a historical novelty claim. No web, agents, whole PR diff or new Core source claim. Before write, re-read same head and verified this path absent (NOT_FOUND/404).

Missing operation: a serialized public correction that normalizes all authentic, globally consistent ORIGINAL source traces to one secret mask without making the witness searchable in polynomial time or allowing inconsistent partial evaluations. Previous separator gluing uses explicit reachable rows; it makes witness search efficient in the size of the public capsule, and cannot enumerate large separators. R327 additive/low-degree private coefficients and R289 split masks are already rejected. The mathematical change attempted here is **noninvertible orthogonal projectors in a multiplicative, noncommutative sequence with changing entangled bases**. Inconsistent local choices annihilate the state instead of yielding a sum of compensating errors. In a compressed version fuse both endpoints of every local constraint into one matrix so no independent per-edge endpoint ciphertexts are exposed. This avoids the old affine correction equation and the direct split of a single edge into independent endpoint contributions; it does NOT guarantee security. First test whether public representation permits a different splice at an intermediate cut. No repeated degree/basis/hash placement tuning.

## Candidate and mathematical repair

For the stress test let a Boolean constraint system be graph 2-coloring, with n vertices and m ordered edges. This is a synthetic consistency stress test only; it is not asserted to represent any ORIGINAL bridge certificate. A general compiler would need an exact relation circuit/constraint reduction including all source checks and three OR grounds. Let F=GF(2^lambda), D=2^n, V=F^D with standard basis e_b indexed by complete Boolean assignments b. For each edge i=(u,v) and local valid choice c in {0,1}, define diagonal projector P[i,c] e_b=e_b if b_u=c and b_v=1-c, zero otherwise. More general finite local constraints can use the same diagonal projector for each allowed local assignment.

Sample a uniformly nonzero K in F and invertible R_i. Put v0=R_0 times the all-ones column, M[i,c]=R_i P[i,c] R_(i-1)^(-1), U=K times all-ones row times R_m^(-1). Serialize v0, all M[i,c], U, edge order and any factor representation described below. The candidate secret mask for the fixed native cancellation would be a domain-separated H(ctx,K); no native key or signature is needed for the stress test, since recovery of K suffices to refute this candidate. Do not use an honest-code validation gate as security. For a local-choice word c, the public scalar U M[m,c_m] ... M[1,c_1] v0 equals K for a complete consistent coloring (each vertex constrained), zero for every inconsistent word. Proof: the gauges cancel and the product of projectors selects exactly the mutually consistent basis assignments. For a complete assignment it selects exactly one coordinate, and for an inconsistent assignment none. Hence every qualifying synthetic witness recovers the same K. No scalar additive coefficients or reusable seed evaluation oracle appear. This does not itself prove QPT security.

Full matrices have exponential dimension. There is also a public deterministic forward search in polynomial time in the full representation: at each level keep a basis of reachable vectors, each basis member selected from actual row-products with an associated backpointer. Apply every allowed row to each basis member, select an independent subset spanning the images, and retain their actual word backpointers. By linearity this spans all reachable vectors. At the end a basis vector with nonzero U value supplies a consistent word (under the exact zero/nonzero property). This is why the explicit representation is not a practical hard-TRUE capsule, not a lower bound against all encodings.

Compression/repair: make each R_i a tensor product across a partition, with a genuinely dense invertible matrix on the two endpoints of edge i and independent invertible singleton matrices elsewhere; R_0 is singleton-product. Then each public M[i,c] can be fused into tensor blocks across the union of the partitions for adjacent times, with the current endpoints in one block. For adjacent incident edges, the largest block is three vertices; for disjoint edges, two blocks of two. No individual hidden R_i or its inverse need be serialized. v0 and U have product representations; absorb K into one terminal factor. This is polynomial-size classical Build, and a valid witness can propagate a product state in the changing private gauge, splitting/fusing along the published small blocks; exact field arithmetic only. With a true consistent prefix the state in the original basis is a product of fixed coordinate vectors and unconstrained all-ones vectors; R_i entangles only its current block. The compact evaluator need not materialize D coordinates. In fact no fixed-seed retagging or split of a single dense edge factor is needed to attack it.

## Complementary cut splice (decisive failure of compressed repair)

Take the false 5-cycle with edges (0,1),(1,2),(2,3),(3,4),(4,0). Every complete ordinary local-choice word is inconsistent; all public scalar evaluations on words are zero. At the cut after edge (1,2), the published gauge partition separates vertex 0 from all other vertices. Evaluate two ordinary valid prefixes: p=choices (0,1) sets vertices 0,1,2 to (0,1,0); q=(1,0) sets them to (1,0,1). In the private gauge these states have true product decompositions A0 tensor B0, A1 tensor B1 across the cut. Unassigned vertices 3,4 remain all-ones before the gauge. In the public representation extract any exact rank-one decompositions a0 tensor b0, a1 tensor b1; hence a_j=alpha_j A_j and b_j=alpha_j^(-1) B_j for some unknown nonzero alpha_j. For explicit small blocks a factorization is ordinary matrix flattening with a nonzero pivot; in the compressed product representation the factors can be obtained directly and normalized at will. No knowledge of either alpha is necessary.

Form the two complementary hybrids a0 tensor b1 and a1 tensor b0, rather than trying to choose a legal global prefix. Their original-basis assignments each violate the prefix but can satisfy the suffix, because vertex 0 has been reset while vertex 2 retained the opposite prefix. Suffix choices (1,0,1) for the first hybrid set (v2,v3,v4,v0)=(1,0,1,0); (0,1,0) for the second set (0,1,0,1). Complete the public matrix calculation with those suffixes and U. The two scalars are respectively z=K alpha0/alpha1 and w=K alpha1/alpha0. Therefore zw=K^2. In GF(2^lambda), the inverse of squaring is the public map x -> x^(2^(lambda-1)), requiring lambda-1 repeated squarings. Recovery of the exact K is deterministic even though no consistent coloring exists. All field operations, including decompositions and hybrid evaluation, use the public capsule. The unknown factors introduced by public normalization cancel across complementary evaluations. A nonzero K is chosen only to exclude a degenerate zero key. This attack also handles the independent rescaling freedom of serialized tensor factors.

The mathematical change from R289 is important: every edge row here is jointly fused, ordinary word evaluation on every invalid trace gives exactly zero, and the two successful splice scalars are individually wrong by unknown factors. Multiplication of complementary scalars and a Frobenius inverse removes the factors. So semantic correctness of all word evaluations is not enough, and one cannot base a full public simulator solely on an ordinary-word evaluation interface. This is a classical public-representation attack on this candidate, hence also defeats a QPT claim. No claim of general quantum extraction, concrete SHA insecurity or arbitrary tensor-network impossibility.

The attack does not extend as written to arbitrary entangling partitions that keep the relevant variable in a joint block across every cut. The next possible repair is a gauge that preserves the live source-dependency separator in a *single opaque state* from its first use until its last, while retaining a polynomial serialized correction. Explicit dense matrices on b live binary variables cost 4^b field elements, and a product decomposition across a cut reintroduces this attack when compatible prefixes permit complementary reassignment. An overlapping compact entangling circuit without exposed private factors might evade the exact splice, but public representation must not expose gauges/inverse operations or permit local contraction edits, and a simulator for all public tensors with native VK/context remains missing. Do not count a secret evaluator or assumption of opaque entangling matrices as a construction. Do not scale this fixture or vary its gauge basis to reproduce the same failure.

## Actual checker

Local CPython, standard library, deterministic seed 20261209, GF(2^8) (toy AES polynomial). Exact executable below. It materializes the small full matrices rather than an optimized compressed implementation; the attack uses the known public cut and ordinary prefix evaluations, not setup secrets. The compressed-case extension is the algebraic argument above, not a measured production test. Actual local script SHA256 eca0be09b74312312d1eba1ef48a83a95097e98bb942c4679e845bd45c2f515e, Git blob 9e63ee42866b8333a1c4f58636563c8993351efe. Save the following fenced body with terminating LF as fused_projector_checker.py, then run python fused_projector_checker.py.

```python
"""Synthetic noncommutative fused-projector preflight. No original source verifier."""
import random
from functools import reduce
from itertools import product
from operator import xor

rng = random.Random(20261209)
N = 5
D = 1 << N
EDGES = [(0,1),(1,2),(2,3),(3,4),(4,0)]
# GF(2^8), AES polynomial. Toy only.
def mul(a,b):
    z=0
    while b:
        if b&1: z^=a
        a=((a<<1)^ (0x11b if a&128 else 0)) &255
        b>>=1
    return z
def powf(a,n):
    r=1
    while n:
        if n&1:r=mul(r,a)
        a=mul(a,a);n>>=1
    return r
def inv(a):
    assert a
    return powf(a,254)
def dot(a,b):return reduce(xor,(mul(x,y) for x,y in zip(a,b)),0)
def mv(A,v):return [dot(row,v) for row in A]
def mm(A,B):return [[dot(row,col) for col in zip(*B)] for row in A]
def eye(n):return [[int(i==j) for j in range(n)] for i in range(n)]
def inverse(A):
    n=len(A); a=[r[:] + e for r,e in zip(A,eye(n))]
    for j in range(n):
        p=next((i for i in range(j,n) if a[i][j]),None)
        if p is None: raise ValueError('singular')
        a[j],a[p]=a[p],a[j]; z=inv(a[j][j]); a[j]=[mul(z,v) for v in a[j]]
        for i in range(n):
            if i!=j:
                z=a[i][j];a[i]=[x^mul(z,y) for x,y in zip(a[i],a[j])]
    return [r[n:] for r in a]
def randmat(n):
    while True:
        a=[[rng.randrange(256) for _ in range(n)] for _ in range(n)]
        try:return a,inverse(a)
        except ValueError:pass

def bits(i):return [(i>>(N-1-v))&1 for v in range(N)]
B=[bits(i) for i in range(D)]
def index(b,block):return reduce(lambda x,y:(x<<1)|b[y],block,0)
def tensor_embed(blocks,matrices):
    return [[reduce(mul,(a[index(b,p)][index(c,p)] for p,a in zip(blocks,matrices)),1) for c in B] for b in B]
def gauge(edge):
    blocks=([list(edge)]+[[v] for v in range(N) if v not in edge]) if edge else [[v] for v in range(N)]
    pairs=[randmat(1<<len(p)) for p in blocks]
    return tensor_embed(blocks,[p[0] for p in pairs]),tensor_embed(blocks,[p[1] for p in pairs])

def build(K):
    gs=[gauge(None)]+[gauge(e) for e in EDGES]
    start=mv(gs[0][0],[1]*D)
    rows=[]
    for i,(u,v) in enumerate(EDGES):
        d={}
        for c in (0,1):
            # R_i P_(u=c,v=1-c) R_(i-1)^-1; mask columns first.
            mask=[int(b[u]==c and b[v]==1-c) for b in B]
            left=[[mul(x,m) for x,m in zip(r,mask)] for r in gs[i+1][0]]
            d[c]=mm(left,gs[i][1])
        rows.append(d)
    end=[mul(K,dot([1]*D,col)) for col in zip(*gs[-1][1])]
    return start,rows,end

def advance(v,rows,choices):
    for r,c in zip(rows,choices):v=mv(r[c],v)
    return v

def factor_at_v0(v):
    # Exact rank-one decomposition of 2 x 16 cut. Public calculation.
    a=[v[:D//2],v[D//2:]]
    i,j=next((i,j) for i in range(2) for j in range(D//2) if a[i][j])
    x=[a[r][j] for r in range(2)]
    y=[mul(inv(a[i][j]),z) for z in a[i]]
    assert tensor(x,y)==v
    return x,y

def tensor(x,y):return [mul(a,b) for a in x for b in y]

def attack(C):
    start,rows,end=C
    p=advance(start,rows[:2],[0,1]) # 0,1,0
    q=advance(start,rows[:2],[1,0]) # 1,0,1
    a,b=factor_at_v0(p); c,d=factor_at_v0(q)
    # Opposite v0 chosen from other prefix, retain rest.
    # h01 has v0=0,v2=1; suffix 1,0,1 yields v4=1,v0=0.
    z=dot(end,advance(tensor(a,d),rows[2:],[1,0,1]))
    w=dot(end,advance(tensor(c,b),rows[2:],[0,1,0]))
    assert z and w
    return powf(mul(z,w),128),z,w

if __name__=='__main__':
    for trial in range(3):
        K=rng.randrange(1,256); C=build(K)
        # No ordinary path can recover a key on this false graph.
        assert all(dot(C[2],advance(C[0],C[1],p))==0 for p in product((0,1),repeat=len(EDGES)))
        got,z,w=attack(C)
        assert got==K
        print(f'trial={trial} false_graph_paths=32 all_zero=True splice_outputs=({z:02x},{w:02x}) recovered={got:02x} key={K:02x}')
    print('PASS synthetic exact field arithmetic; no ORIGINAL-source or security theorem tested')
```

Actual output:
```text
trial=0 false_graph_paths=32 all_zero=True splice_outputs=(e0,c4) recovered=4a key=4a
trial=1 false_graph_paths=32 all_zero=True splice_outputs=(78,ac) recovered=71 key=71
trial=2 false_graph_paths=32 all_zero=True splice_outputs=(e8,67) recovered=ae key=ae
PASS synthetic exact field arithmetic; no ORIGINAL-source or security theorem tested
```

No original source relation or network/maturity policy modified. R316 remains coverage-only; R225 native endpoint scope is unresolved. The candidate fails before native signing, malicious setup, correlated sibling capsules and QROM simulation. No notification or PR comment. No claim of successful practical ORIGINAL release.
