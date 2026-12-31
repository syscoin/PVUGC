# Product-action coupling and public kernel transport — preflight, 2026-12-31

Actual PR #1 syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918, starting and prewrite observed head 75e279b1315ff397e95d63e1884eadbfe1fd7059. Read PR metadata, recent substantive discussion (including R153/R176/R177/R225), exact head commit filename and COUPLED_WORD_ORBIT_PREFLIGHT_20261231_675ee4d.md (blob 561796e5b439f70f585025f329dddedbeba39102). Destination absent at that head (NOT_FOUND, HTTP 404). No external literature/web, new Core source claims, or agents. The previous note uses an invariant verifier five-point orbit; its direct colored-orbit recovery works even with a coupled fingerprint orbit of size 12. This iteration does not repeat that direct-sum construction.

## Selection before implementation

Missing original operation: publicly evaluate a prebuilt secret release map from the original certificate, with cryptographic global occurrence consistency and a full joint simulator. Change the explicit action from a disjoint verifier and coupled-fingerprint track to their Cartesian product action, so that verifier points no longer appear as an invariant five-point subaction. A selected row acts simultaneously on both coordinates; no public point has a verifier-only state. Keep the global equality track, which is independently necessary to reject cross-copy mismatch. The direct five-point colored-orbit attack in the preceding note is no longer applicable. This is a test of removing the exposed subaction, not a change of parameters, new group-hardness assumption, or an original-source qualification change.

## Candidate

Use the previous note's same known bounded read-many verifier word V with sentinel, verifier target gamma, coupled track F and global equality track J. For each position and bit, replace the old direct sum by

    T[j,b] = (V[j,b] × F[j,b]) ⊕ J[j,b].

Here (v × f)(i,k)=(v(i),f(k)), so the explicit point count is 5*Nc+Ng. Gauge permutations D[j] are independent on this entire point set. Serialize M[j,b]=D[j] T[j,b] D[j+1]^-1 and mask a Build-known payload under domain-separated hash expansion of K=D[0] ((gamma × id) ⊕ id) D[L]^-1. Open computes the genuine original witness/trace occurrence word and multiplies the corresponding serialized rows, then hashes the result to unmask the payload. If the previously assumed word compiler is correct, every globally consistent accepting original word reaches K. Inconsistent words have a nonidentity J track. This gives a polynomial-size explicit candidate evaluator without private online state, not an independent security assumption or a proved WKEM. No source verifier was actually instantiated here; the finite checker below uses a FALSE symbolic formula to test the proposed encoding, and a synthetic payload rather than a native signature. No source authentication, endpoint, or qualification semantics are changed.

## Joint public view obstruction discovered during preflight

For the public all-zero occurrence vector let W0 be the serialized product and v0 the known verifier shadow. For each single-coordinate flip j compute the public relative product G_j=W_j W0^-1 and shadow h_j=v_j v0^-1. The zero baseline has identity fingerprint tracks. Thus the G_j are simultaneously conjugated by D[0] from the Cartesian product action and the separate global track. The actual action on verifier coordinates gives a homomorphism from the paired generated group to H=<h_j>, a subgroup of S5. In particular H has at most 120 elements regardless of Nc. This statement concerns the proposed explicit product compiler; arbitrary unrelated permutations need not admit this homomorphism.

There is no five-point orbit in the fixture. However, the small **quotient** is efficiently traversable. Breadth-first search on H using left multiplication finds one public representative r_h in <G_j> with shadow h, starting at r_e=e. Inverses are reachable by positive powers in this finite group. For each h and j form

    k_(h,j) = r_(h_j h)^-1 G_j r_h.

These have identity verifier shadow and generate the kernel: along any word of generators replace every prefix by its shadow representative; the resulting consecutive Schreier factors telescope (inverse-generator factors are inverses of the corresponding positive-generator factors). This is a polynomial computation in L and the serialized point count, since the quotient is constant-sized. It requires neither a witness nor any hidden permutation.

On the product component suppose the projected kernel acts transitively on the fingerprint coordinate. Then the five verifier fibers are exactly five kernel orbits. Because the kernel is normal, every G_j permutes all kernel orbits. Their induced colored graph contains the known transitive five-point verifier quotient. Find the matching map by enumerating the image of one verifier point and propagating all colored edges, as in the previous note but now on quotient orbits. Require uniqueness (checked in fixture). The global track only gives quotient orbits of size at most two.

To lift the target shadow gamma*v0^-1 while keeping the fingerprint unchanged, solve the colored kernel-action isomorphism between each source and target fiber. For each possible image of one point, propagate all kernel generator edges and test consistency/bijection. There are at most Nc images per fiber. An isomorphism exists because the actual product coordinates supply the identity-on-fingerprint bijection. If the kernel action on a fiber has trivial centralizer, this isomorphism is unique: the quotient of any two such bijections commutes with every kernel generator. The uniqueness test is explicit, not an unproved assumption about random groups. Use those five unique maps to build U, identity outside the product component. Then

    U = D[0] (((gamma*v0^-1) × id) ⊕ id) D[0]^-1,
    U W0 = K.

The full public capsule therefore admits a deterministic classical polynomial-time recovery under the stated structural conditions, with no hash inversion/collision, no adversary representation assumption, and no original certificate. The previous direct orbit test fails, but recovering fibers and equivariant transports in the normalized kernel defeats this particular attempted repair. This is not a theorem about arbitrary entangled or noninvertible actions, nor proof that the original BTC/SYS relation itself has an exploitable capsule. It invalidates a generic security claim for this product encoder on the exhibited synthetic FALSE relation.

## Exact executed checker

CPython, standard library only, fixed RNG for reproducibility (not cryptographic randomness). Executed in local container. Source SHA256 as measured locally: cb64545b12a44f4dfdbe635bcef7f8752ebe9ffacb0c6754b91292499ab8f81d. Code below, including final newline, is the executed source.

```python
import itertools, random, hashlib
from collections import deque

def ident(n): return tuple(range(n))
def mul(a,b): return tuple(a[b[i]] for i in range(len(a)))
def inv(a):
    r=[0]*len(a)
    for i,x in enumerate(a): r[x]=i
    return tuple(r)
def prod(xs,n):
    r=ident(n)
    for x in xs:r=mul(r,x)
    return r
def comm(a,b):return prod((a,b,inv(a),inv(b)),len(a))
def cyc(n,*p):
    a=list(range(n))
    for i,j in zip(p,p[1:]+p[:1]):a[i]=j
    return tuple(a)
def block(*ps):
    out=[]
    for p in ps:
        k=len(out);out.extend(k+x for x in p)
    return tuple(out)
def cart(v,f):return tuple(v[i]*len(f)+f[j] for i in range(len(v)) for j in range(len(f)))
def word(rows,bits,n):return prod((r[b] for r,b in zip(rows,bits)),n)
def orbits(gens,n):
    remaining=set(range(n));out=[]
    while remaining:
        seed=min(remaining);seen={seed};todo=[seed]
        for a in todo:
            for g in gens:
                b=g[a]
                if b not in seen:seen.add(b);todo.append(b)
        out.append(seen);remaining-=seen
    return out

a=cyc(5,0,1,2,3,4);b=cyc(5,0,2,4,3,1);p=comm(a,b)
q=next(cyc(5,0,*r) for r in itertools.permutations(range(1,5)) if all(i!=j for i,j in enumerate(comm(p,cyc(5,0,*r)))))
target=comm(p,q);e=ident(5)
P=[(e,a),(b,e),(e,inv(a)),(inv(b),e)]
V=P+[(e,q)]+[tuple(inv(x) for x in row) for row in reversed(P)]+[(e,inv(q))]
L=len(V);groups=[[0,1,2,3],[5,6,7,8]];source=groups[0]+groups[1]
local_pairs=[(g[0],j) for g in groups for j in g[1:]]
global_pairs=[(source[0],j) for j in source[1:]]+[(4,9)]
nc=2*len(local_pairs);ng=2*len(global_pairs);N=5*nc+ng;s=cyc(nc,*range(nc))
def marks(pairs,n,j,bit):return prod((cyc(n,2*i,2*i+1) for i,pair in enumerate(pairs) if bit and j in pair),n)
T=[]
for j,row in enumerate(V):
    rr=[]
    for bit,v in enumerate(row):
        f=marks(local_pairs,nc,j,bit)
        if bit and j==4:f=s
        if bit and j==9:f=inv(s)
        rr.append(block(cart(v,f),marks(global_pairs,ng,j,bit)))
    T.append(rr)
rng=random.Random(20261231)
def perm():
    x=list(range(N));rng.shuffle(x);return tuple(x)
D=[perm() for _ in range(L+1)]
M=[[prod((D[j],t,inv(D[j+1])),N) for t in row] for j,row in enumerate(T)]
z=[0]*L;W0=word(M,z,N);v0=word(V,z,5)
K=prod((D[0],block(cart(target,ident(nc)),ident(ng)),inv(D[-1])),N)
# Public attacker: only serialized rows, known verifier shadow and target.
def recover(M,V,target):
    n=len(M[0][0]);l=len(M);z=[0]*l;base=word(M,z,n);vb=word(V,z,5)
    G=[];H=[]
    for j in range(l):
        x=z.copy();x[j]=1
        G.append(mul(word(M,x,n),inv(base)));H.append(mul(word(V,x,5),inv(vb)))
    allorbs=orbits(G,n);assert all(len(o)!=5 for o in allorbs)
    # Schreier representatives in the known shadow (at most 120 elements).
    reps={ident(5):ident(n)};todo=[ident(5)]
    for h in todo:
        for a,g in zip(H,G):
            k=mul(a,h)
            if k not in reps:reps[k]=mul(g,reps[h]);todo.append(k)
    ker=list({prod((inv(reps[mul(a,h)]),g,reps[h]),n) for h in todo for a,g in zip(H,G)})
    fibers=orbits(ker,n)
    # Identify the product component: five equal-size kernel orbits permuted transitively by G.
    idx={u:i for i,o in enumerate(fibers) for u in o}
    Q=[tuple(idx[g[min(o)]] for o in fibers) for g in G]
    q_orbs=orbits(Q,len(fibers));matches=[]
    for o in q_orbs:
        if len(o)!=5:continue
        for k in o:
            f={0:k};todo2=[0];ok=True
            for a in todo2:
                for h,g in zip(H,Q):
                    b=h[a];c=g[f[a]]
                    if b in f:ok &= f[b]==c
                    else: f[b]=c;todo2.append(b)
            if ok and len(set(f.values()))==5:matches.append(f)
    assert len(matches)==1
    f=matches[0];u=list(range(n));iso_counts=[]
    for i in range(5):
        A=fibers[f[i]];B=fibers[f[target[inv(vb)[i]]]]
        a0=min(A);isos=[]
        for b0 in B:
            m={a0:b0};queue=[a0];ok=True
            for a in queue:
                for k in ker:
                    b=k[a];c=k[m[a]]
                    if b in m:ok &= m[b]==c
                    else: m[b]=c;queue.append(b)
            if ok and set(m)==A and set(m.values())==B:isos.append(m)
        iso_counts.append(len(isos));assert len(isos)==1
        for a,b in isos[0].items():u[a]=b
    return mul(tuple(u),base),sorted(map(len,allorbs)),len(reps),sorted(map(len,fibers)),iso_counts
rec,old_orbits,shadow_size,kernel_orbits,iso_counts=recover(M,V,target)
assert rec==K
for z,t in itertools.product(range(2),repeat=2):
    bits=[z if j in source else t for j in range(L)]
    assert word(T,bits,N)==ident(N)
msg=bytes(range(32));ctx=b'product-action-fixture-only'
def pad(k):return hashlib.sha256(ctx+bytes(k)).digest()
C=bytes(a^b for a,b in zip(msg,pad(K)))
assert bytes(a^b for a,b in zip(C,pad(rec)))==msg
print('normalized public orbit sizes:',old_orbits)
print('shadow group size:',shadow_size)
print('kernel orbit sizes:',kernel_orbits)
print('equivariant bijection counts:',iso_counts)
print('public recovery exact:',rec==K)
print('all coherent words reject: True')
```

Actual output:

```
normalized public orbit sizes: [2, 2, 2, 2, 2, 2, 2, 2, 60]
shadow group size: 60
kernel orbit sizes: [2, 2, 2, 2, 2, 2, 2, 2, 12, 12, 12, 12, 12]
equivariant bijection counts: [1, 1, 1, 1, 1]
public recovery exact: True
all coherent words reject: True
```

## Handoff

Reject the product-action repair. Merely removing an invariant verifier point orbit is insufficient when a small public shadow quotient and uniquely determined kernel transports remain. Do not retune fingerprint sizes, gauges or Cartesian multiplicities. A subsequent genuinely different evaluator must remove the recoverable quotient/transport mechanism, not assume it hidden by coordinate conjugation. It must still furnish the same Build-known target for every original witness, with polynomial classical serialization and an independent full-public QPT simulator/extractor. A noninvertible transition evaluator would need a concrete way to propagate witness-bound secret state without exposing selectable labels or a full exponential state table; do not treat that as constructed. Retain R289/R303/R327, corrected R316 maturity scope, R225 slot-global versus activation-specific native binding, and all original source/DA/network/three-OR-ground premises. No new claims on Core or native signature deployment. No original release security, arbitrary hard-TRUE extraction, malicious setup, correlated auxiliary or sibling security, or native forgery proof established. No ordinary PR comment or user notification is warranted. Archive-wide novelty not asserted.
