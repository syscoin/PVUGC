# Coupled word fingerprint and public orbit recovery — construction/repair preflight

2026-12-31. Actual syscoin/PVUGC PR #1 open, draft, unmerged; branch research/pq-wkem-validation-20260918; start and last prewrite observed head 675ee4dae52d17ead1883559796b2049f5210e6f. Read metadata, recent substantive top-level comments (R153/R176/R177/R225), exact head commit's filename, and WORD_PROGRAM_FINGERPRINT_PREFLIGHT_20261231_9b09df4.md at start (blob ce4e7e8e1002a9f5a9dc9071f0463461ce231948). Destination checked absent at start (NOT_FOUND, GitHub 404). No external literature/web, no new Core source claims, no agents.

## Selection before calculation

Missing original operation: a serialized classical-PPT public release of one Build-known native capability for every genuinely accepting original source word, with global consistency and a joint simulator. The immediately preceding noncommuting word proposal's source-only and sentinel-only noise factors commute, so its public commutator cancels the entire fingerprint. Change that exact algebraic property: put the source consistency comparisons in a common permutation action and let the sentinel cyclically permute ALL points of that action. Inconsistent source choices can no longer commute with the sentinel. Keep global equality checks separately to guarantee direct rejection of mismatched copies. This is a concrete coupled fingerprint generator, not a new group-hardness assumption; permutations are explicit combinatorial data. Test whether the full serialized evaluator can still recover the target from its public interface even if the closest split commutator now fails.

## Build and Open candidate

Grant the same bounded deterministic original source verifier and exact claim binding, and its symbolic polynomial read-many word compiler from the preceding note. No source admission or maturity policy is replaced. Let P be its known verifier word with output e on rejection and a fixed 5-cycle p on acceptance, and use the top-level word P Q P^-1 Q^-1, with sentinel t, Q=q if t=1 else e, and [p,q]=gamma a known nonidentity 5-cycle. Consistent input bits include the original witness and its deterministic trace. Add the following tracks to the *same* selected instructions:

1. Global pair consistency: for every variable compare each occurrence with its first occurrence, using one disjoint two-point transposition coordinate per equality, including both sentinel reads. Identity iff all repeated bits agree.
2. Coupled track: inside each of P and P^-1 separately, for every within-copy pair (first occurrence, later occurrence), allocate a disjoint two-point transposition coordinate, each selected by the bit at its corresponding instruction. The total coupled track has N_c points. Each whole copy has coupled output identity on internally consistent choices. At Q select an N_c-cycle s if t=1 else e, and at Q^-1 its inverse if t=1 else e. The cycle acts across ALL coupled coordinates; the resulting group action is transitive, and source-only deviations need not commute with s. Use at least six coupled points (dummy fixed-consistent comparisons can pad small examples); no 5-point orbit there. Constant instructions contribute identity to these two tracks.

Every globally consistent occurrence word has both fingerprint tracks identity, even when t=1. Global pair checks also force every inconsistent word to have a nonidentity global track. Both correctness and direct rejection remain valid. The previous source/sentinel commutator specifically no longer erases the coupled noise whenever the first-copy nonidentity product of pair transpositions fails to commute with s.

Let T_j,b be the block permutation on all three tracks for each instruction. Build samples independent uniform gauge permutations D_0,...,D_L on all N points and publishes M_j,b=D_(j-1) T_j,b D_j^-1, with ciphertext sigma xor G(ctx, encode(K)), K=D_0(gamma,e,e)D_L^-1. G is domain-separated hash expansion. Open derives the consistent occurrence word from the original witness, multiplies the selected M, and uses that product to recover sigma. Every qualifying original certificate gives K, not a witness-specific capability. This is polynomial-size explicit serialization (not practical sizing), with no private evaluator. It has no proved security or malicious setup.

## New full-public obstruction: normalized colored orbit recovery

The failure below does NOT require computing the preceding split commutator. It applies even if the coupled fingerprint factors are kept private or rearranged by a secret permutation, so long as their normalized action has no matching verifier orbit.

Use a public baseline occurrence vector a0 (zeros at every variable occurrence), and its known verifier product v0, public encoded product W0. For each instruction j with two options, evaluate the full public word with only that bit changed, Wj. Compute Gj=Wj W0^-1. Let hj be the corresponding **known verifier-only** changed-word product times v0^-1, computed solely from the public word compiler. By cancellation of the gauges,

    Gj = D0 (hj, fj, gj) D0^-1,

where fj,gj are the coupled and global relative products, not needed by the recovery algorithm. Each fingerprint track in the baseline is identity for all-zero consistent choices. W0 = D0 (v0,e,e) D_L^-1, including when v0 is not identity.

Consider the directed edge-colored graph on N points, with a color j edge u -> Gj(u). The five-point verifier track is hidden by D0, but its graph is the known graph i -> hj(i). If the latter is transitive, any graph isomorphism from it into the public graph is completely determined by the image of one point. Enumerate at most N possible images; follow colored edges and propagate the map; reject inconsistent or noninjective maps. This finds every matching five-point orbit and its isomorphisms in polynomial time, without solving general graph isomorphism. If the verifier track has a unique matching map f (or if all matching maps induce the same target permutation), compute the public permutation U, acting by

    U(f(i)) = f((gamma v0^-1)(i))

on that orbit, and by identity elsewhere. Then U=D0 (gamma v0^-1,e,e) D0^-1, so U W0=K exactly. Hashing K decrypts sigma. In particular, the coupled track's orbit has size N_c > 5 because the single-sentinel normalized word acts there by the full cycle; all global equality orbits have sizes at most two. Therefore no five-point fingerprint orbit exists. When the known verifier normalized generators generate a transitive action with trivial centralizer (e.g. A5 in its natural action), the matching map is unique. A5's natural centralizer is trivial since its point stabilizer acts transitively on the other four points. The colored graph algorithm also detects the required uniqueness directly, without this fact.

This is a deterministic classical public recovery procedure under these structural conditions, independent of the random gauges, no hash collision/inversion, no adversary-state assumption, no original witness. It is not an argument that every source verifier or every nonlinear encoding has this structure. On a FALSE original relation whose compiled word meets the conditions, it would recover the native payload. Here we independently instantiate only a FALSE symbolic formula, not an actual BTC/SYS certificate relation. The synthetic test is sufficient to reject any generic security claim for this specific compiler; no claim that actual Core code or bridge is vulnerable.

## Executed local checker

Executed CPython in container, initially a functionally equivalent draft then cleaned exact code below (SHA256 8b317e905588892bf34998f6fb496748edf70fba3a3277a333c3535167085f0c). The fixture uses z AND NOT z, all four consistent (z,t) words reject. It explicitly verifies the previous split commutator does NOT reach the key after coupling, then public colored-orbit recovery reaches the exact Build key and decrypts a synthetic 32-byte message. Fixed RNG is solely for reproducibility; the algebraic recovery is gauge-independent. The verifier shadow has unique matching map. No real signature, source verification, QPT simulation, or performance claim.

```python
import hashlib, random, itertools

def ident(n): return tuple(range(n))
def mul(a,b): return tuple(a[b[i]] for i in range(len(a)))
def inv(a): return tuple(a.index(i) for i in range(len(a)))
def prod(xs,n):
    r=ident(n)
    for x in xs: r=mul(r,x)
    return r
def comm(a,b): return prod((a,b,inv(a),inv(b)),len(a))
def cyc(n,*p):
    a=list(range(n))
    for i,j in zip(p,p[1:]+p[:1]): a[i]=j
    return tuple(a)
def block(*ps):
    out=[]
    for p in ps:
        k=len(out)
        out.extend(k+x for x in p)
    return tuple(out)
def swap(n,i,j): return cyc(n,i,j)

a=cyc(5,0,1,2,3,4); b=cyc(5,0,2,4,3,1); p=comm(a,b)
q=next(cyc(5,0,*r) for r in itertools.permutations(range(1,5)) if all(i!=j for i,j in enumerate(comm(p,cyc(5,0,*r)))))
target=comm(p,q)
# P Q P^-1 Q^-1, P=z AND NOT z. Each pair of rows is ordered by bit 0,1.
e=ident(5); P=[(e,a),(b,e),(e,inv(a)),(inv(b),e)]
V=P+[(e,q)]+[tuple(inv(x) for x in row) for row in reversed(P)]+[(e,inv(q))]
L=len(V); groups=[[0,1,2,3],[5,6,7,8]]; source=groups[0]+groups[1]
# Coupled track: within-copy equality checks AND one cycle mixing all coordinates.
# Global track: all occurrence equalities, including the two sentinel reads.
local_pairs=[(g[0],j) for g in groups for j in g[1:]]
global_pairs=[(source[0],j) for j in source[1:]]+[(4,9)]
nc=2*len(local_pairs); ng=2*len(global_pairs); N=5+nc+ng
s=cyc(nc,*range(nc))
def marks(pairs,n,j,bit):
    return prod([swap(n,2*i,2*i+1) for i,pair in enumerate(pairs) if bit and j in pair],n)
T=[]
for j,row in enumerate(V):
    rr=[]
    for bit,v in enumerate(row):
        f=marks(local_pairs,nc,j,bit)
        if bit and j==4: f=s
        if bit and j==9: f=inv(s)
        rr.append(block(v,f,marks(global_pairs,ng,j,bit)))
    T.append(rr)
# Independent random gauge permutations (fixed test RNG, not production randomness).
rng=random.Random(20261231)
def perm():
    x=list(range(N)); rng.shuffle(x); return tuple(x)
D=[perm() for _ in range(L+1)]
M=[[prod((D[j],t,inv(D[j+1])),N) for t in row] for j,row in enumerate(T)]
def word(rows,bits,n): return prod([row[bit] for row,bit in zip(rows,bits)],n)
zero=[0]*L; W0=word(M,zero,N); V0=word(V,zero,5)
assert V0==e
K=prod((D[0],block(target,ident(nc),ident(ng)),inv(D[-1])),N)
# Prior commutator: independent first P, first sentinel. Now coupled noise survives.
x=[1,0,1,0,0,0,0,0,0,0]; y=[0,0,0,0,1,0,0,0,0,0]
assert word(V,x,5)==p and word(V,y,5)==q
prior=mul(comm(mul(word(M,x,N),inv(W0)),mul(word(M,y,N),inv(W0))),W0)
assert prior!=K
# Public attacker: inputs M,V and target only. No T,D,s, or pair labels.
def recover(M,V,target):
    N=len(M[0][0]); L=len(M); z=[0]*L
    base=word(M,z,N); vb=word(V,z,5)
    G=[]; H=[]
    for j in range(L):
        v=z.copy(); v[j]=1
        G.append(mul(word(M,v,N),inv(base)))
        H.append(mul(word(V,v,5),inv(vb)))
    def orbit(gens,i):
        seen={i}; queue=[i]
        for a in queue:
            for g in gens:
                b=g[a]
                if b not in seen: seen.add(b); queue.append(b)
        return seen
    assert len(orbit(H,0))==5
    left=set(range(N)); orbs=[]
    while left:
        o=orbit(G,min(left)); orbs.append(o); left-=o
    matches=[]
    for o in orbs:
        if len(o)!=5: continue
        for k in o:
            f={0:k}; todo=[0]; ok=True
            for a in todo:
                for h,g in zip(H,G):
                    b=h[a]; c=g[f[a]]
                    if b in f: ok &= f[b]==c
                    else: f[b]=c; todo.append(b)
            if ok and len(set(f.values()))==5: matches.append(f)
    assert len(matches)==1
    f=matches[0]; u=list(range(N))
    for i in range(5): u[f[i]]=f[target[inv(vb)[i]]]
    return mul(tuple(u),base),sorted(map(len,orbs)),len(matches)
rec,orbits,nmatches=recover(M,V,target)
assert rec==K
ctx=b'fixture-only'; msg=bytes(range(32))
def pad(k): return hashlib.sha256(ctx+bytes(k)).digest()
C=bytes(a^b for a,b in zip(msg,pad(K)))
assert bytes(a^b for a,b in zip(C,pad(rec)))==msg
# All four consistent (z,t) combinations reject and have identity fingerprint.
for z in (0,1):
    for t in (0,1):
        bits=[z if j in source else t for j in range(L)]
        assert word(T,bits,N)==ident(N)
print('P target',p,'Q target',q,'accept target',target)
print('prior split commutator reaches target:',prior==K)
print('public normalized orbit sizes:',orbits,'unique shadow matches:',nmatches)
print('public orbit recovery reaches target:',rec==K)
print('recovered synthetic payload:',bytes(a^b for a,b in zip(C,pad(rec))).hex())
```

Actual output of both executions:
```
P target (3, 0, 4, 2, 1) Q target (1, 2, 3, 4, 0) accept target (2, 4, 3, 1, 0)
prior split commutator reaches target: False
public normalized orbit sizes: [2, 2, 2, 2, 2, 2, 2, 2, 5, 12] unique shadow matches: 1
public orbit recovery reaches target: True
recovered synthetic payload: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Handoff

Do not merely add more coupled tracks, random gauges, larger orbit sizes, or opaque factor names. Even a duplicate matching verifier orbit is not a security solution: it leaves finitely many public candidate maps/keys in the explicit action, and a public native checking predicate may identify the payload. More precisely a single transitive shadow has at most N possible embeddings (each determined by one image), and every candidate can be tried with identity outside the chosen orbit when the target is identity on other tracks. This closes that proposed ambiguity repair as well, subject to the explicit conjugation/identity-track model and public payload validation. A genuinely entangled verifier/fingerprint action would have to avoid a known recoverable verifier subaction and still provide an explicit Build-known accepted target and global consistency for all original witnesses. No construction or independent QPT proof for that is given. Do not assume hardness of a group problem or a private evaluator as foundation.

Keep R289/R303/R327, R316 corrected coverage, R225 slot-global versus native activation binding, all three original grounds and original network/DA/source authentication unchanged. No full-public FALSE or hard-TRUE security, native forgery reduction, malicious setup, auxiliary or sibling composition established. Nonqualifying intermediate candidate; no ordinary PR comment, no notification, no claim of archive-wide novelty or practical WKEM.
