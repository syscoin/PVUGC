# Nonlocal selection-forbidden oriented cycle — 2026-12-11

Research only. No qualifying original-source release result; no ordinary PR comment.

## Selection and provenance

Start bc1ebfbf2f27f257e0b61347a93d255e1ee8f901, syscoin/PVUGC PR #1, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments through R225, and exact head note SOURCE_ORIENTED_COVER_20261211_8504328.md (blob 12113bc92ac9345d2b76118533a5e322feff5a09). No web, agents, new Core source claims or consensus tests.

Missing operation: serialized public evaluation of the SAME capability from every qualifying ORIGINAL witness, with a joint simulator and arbitrary unauthorized recovery reduction. Explicit mathematical change from previous common-flag and disjoint two-cycle repairs: allow a single directed cycle spanning ALL vertices, with two distant occurrences conditioned on incompatible choices of the SAME cover. No global triangular ordering or disjoint pair-block decomposition exists. Test whether joint public orientation is concealed rather than assuming a hard residual algebra problem.

## Candidate

At the same conditional witness-preserving X3C reduction interface as the previous note, index n vertices cyclically, n divisible by 3 and n>3. Let A uniform invertible over a prime field, K=det A. For each triple e and v in e, publish local rows r[e,v]=a[v]+c[e,v] a[(v+1) mod n], mixed within e by independent U[e] with det=1. Rows of A are a[v]. Choose two distinct special vertices a,b, and occurrence families F_a,F_b of triples containing a but not b and b but not a respectively, such that EVERY cross pair intersects. At these special vertices enable c only for the respective families; elsewhere enable c for every occurrence. Enabled c are independent nonzero field samples, disabled c=0. The public data consist of the indexed mixed triples, x, context, capsule, native verification data and signature masked with a domain-separated hash expansion at (context,K), as in preceding note. Only polynomial public data and operations; no private evaluator. The cycle order and families can be public; test this construction as stated before considering secrecy of supports. No new hardness assumption on field arithmetic.

For a genuine exact cover I, the selected vertex-ordered row transformation T_I has diagonal 1 and one possible cyclic successor entry per row. Its determinant is 1+(-1)^(n-1) product_v c[I(v),v]. Both specials cannot have nonzero coefficients: their selected distinct triples would intersect. Hence det T_I=1. The orientation-corrected determinant of the stacked public blocks is K for EVERY cover, even if covers choose entirely different triples. This is a genuinely nonlocal dependency in the union of row occurrences; there is no common triangular flag. The relation reduction, actual source verifier, native signature/capsule and hash pad were not implemented. Every-cover equality alone does not establish source authentication inside the key path.

## New public attack (dual-line reconstruction, no clean blocks)

Consider the six-vertex FALSE instance E consisting of all triples containing at least two elements of C={0,2,4}, in cyclic order 0,1,2,3,4,5. Any two triples intersect in C; no cover exists. Signed integer incidence has all-ones vector: coefficients +1 on (0,1,2),(2,3,4),(0,4,5), -1 on (0,2,4), zero elsewhere. Choose specials a=1,b=3, each family consisting of triples with at least two C vertices and excluding the other special. Cross intersections are guaranteed even in the complete-triple TRUE control. In the FALSE instance every row occurrence is enabled: every coefficient is nonzero. No clean blocks, no pair decomposition, and the union support contains the full cycle.

For each j, collect the rows of public blocks whose triple excludes j and pred(j). They annihilate column j of A^(-1) since their latent coordinates lack j. Let W_j be their joint right nullspace. If dim W_j=1 choose any nonzero column X_j in W_j. Then X=A^(-1)D for invertible diagonal D. In this FALSE fixture, the dimension-one condition holds with probability at least 1-12/(p-1) over independent enabled coefficients:

* For every j, excluding j and pred(j) leaves two C vertices and two outside C. There are exactly two eligible triples, sharing those two C vertices. For each shared C vertex, the corresponding underlying shear rows occur in both row spaces. If the two independently sampled coefficients differ, their span recovers both a[v] and a[succ(v)]. This is a statement about the span of the public mixed blocks, not access to unmixed rows.
* If j is in C, these recovered coordinates include the two surviving C vertices, pred(j), and one surviving outside vertex. The remaining outside vertex's shear row supplies its coordinate since its successor is a surviving C vertex.
* If j is outside C, the four recovered coordinates include the two surviving C vertices and both surviving outside vertices. The row at the outside predecessor of pred(j) has nonzero coefficient into pred(j), giving the fifth coordinate.
* Thus the union spans exactly the five-dimensional subspace with latent coordinate j zero. There are two coefficient-inequality events per j, twelve total; each fails with probability 1/(p-1). Union bound suffices despite overlap between events.

Compute m_e=det((B_e X)[:,e]) in canonical triple vertex order. The latent restricted shear has determinant one: a directed 6-cycle cannot be wholly contained in a triple. U_e has determinant one. Thus m_e=product_{v in e} D_v and det X=(det A)^(-1) product_v D_v. For signed incidence c_e, recover

    K=(product_e m_e^(c_e))/det X.

This uses only public row blocks and the public relation, no source witness, SHA inversion, native forgery or hidden coefficient access. Negative powers are field inverses. On this fixed false instance the failure bound is negligible for a growing prime field. This attack is distinct from the previous common flag reconstruction: it uses dual annihilators of excluded supports, not a global filtration or unmasked intersection lines. The same proof works for any instance with these dimension-one support conditions and a signed incidence solution. No claim all possible cyclic encoders satisfy them.

Hiding the cycle order alone is not a generic repair: at fixed n=6, enumerate all cyclic orders (constant-size list), perform the dimension and minor tests, and retain the candidate K for each successful order. The real order contributes the correct candidate with the above probability for the stated alternating order. If hiding randomizes the order, this fixed alternating order has constant probability, sufficient to violate negligible FALSE security for this random-order variant. A native verification key/message can identify an accepted unmasked signature among candidates; even without it a random candidate gives inverse-constant recovery probability. This does not claim polynomial enumeration for growing n or attack an arbitrary source-specific compiler image.

No full-public simulator can prove FALSE hiding for this candidate; the recovery algorithm already contradicts it at its stated generic X3C interface. Do not enlarge the cycle, field, fixture or coefficient sample counts in another run. No proof of impossibility of source-specific hash release. A genuinely new candidate needs a source-dependent public evaluation with an independent hash-based extraction argument, not another latent determinant basis. The entire original three-ground relation, R316 correction, R225 endpoint binding, malicious setup, useful completeness, arbitrary QPT FALSE/hard-TRUE/native forgery, sibling capsules, selective openings, malicious retained coins, and concrete hash-versus-QROM distinction remain unchanged and unsolved.

## Exact local checker

Executed CPython offline. Deterministic small field/seed, only functional algebra control, not QPT security or original-source evidence. Earlier exploratory choice of special vertices 0,2 with a fixed shared vertex gave dual dimensions [1,1,1,1,2,2], so the public attack did not recover in that preliminary control. Changed families to the pairwise-intersecting majority families above, giving all enabled rows on the FALSE control. Final exact executed checker and output below.

```python
from itertools import combinations
from random import Random
P=101; N=6
rng=Random(20261211)
def rr(A,n=N):
    A=[list(r) for r in A]; i=0; piv=[]
    for j in range(n):
        k=next((k for k in range(i,len(A)) if A[k][j]%P),None)
        if k is None: continue
        A[i],A[k]=A[k],A[i]; A[i]=[v*pow(A[i][j],-1,P)%P for v in A[i]]
        for k in range(len(A)):
            if k!=i:
                c=A[k][j]; A[k]=[(a-c*b)%P for a,b in zip(A[k],A[i])]
        piv.append(j); i+=1
    return A[:i],piv

def null(A):
    R,piv=rr(A); out=[]
    for j in range(N):
        if j in piv: continue
        v=[0]*N;v[j]=1
        for i,k in enumerate(piv): v[k]=-R[i][j]%P
        out.append(v)
    return out

def det(A):
    A=[list(r) for r in A]; n=len(A); d=1
    for j in range(n):
        k=next((k for k in range(j,n) if A[k][j]%P),None)
        if k is None:return 0
        if j!=k:A[j],A[k]=A[k],A[j];d=-d
        a=A[j][j];d=d*a%P
        for k in range(j+1,n):
            c=A[k][j]*pow(a,-1,P)%P
            A[k]=[(x-c*y)%P for x,y in zip(A[k],A[j])]
    return d%P

def matmul(A,B):return [[sum(x*y for x,y in zip(a,b))%P for b in zip(*B)] for a in A]
def randmat():
    while True:
        A=[[rng.randrange(P) for _ in range(N)] for _ in range(N)]
        if det(A):return A

def active(e,v):
    if v==1:return len(set(e)&{0,2,4})>=2 and 3 not in e
    if v==3:return len(set(e)&{0,2,4})>=2 and 1 not in e
    return True

def build(E,A):
    B=[]
    for e in E:
        rows=[]
        for v in e:
            c=rng.randrange(1,P) if active(e,v) else 0
            rows.append([(x+c*y)%P for x,y in zip(A[v],A[(v+1)%N])])
        for k in range(9):
            i=k%3;j=(k+1)%3;c=rng.randrange(P)
            rows[i]=[(x+c*y)%P for x,y in zip(rows[i],rows[j])]
        B.append(rows)
    return B

def allcovers(E):return [(i,j) for i,j in combinations(range(len(E)),2) if len(set(E[i]+E[j]))==N]
def recover(E,B,c):
    spaces=[]
    for j in range(N):
        rows=[r for e,b in zip(E,B) if j not in e and (j-1)%N not in e for r in b]
        spaces.append(null(rows))
    dims=list(map(len,spaces))
    if dims!=[1]*N:return dims,None
    X=list(map(list,zip(*(a[0] for a in spaces))));d=det(X)
    if not d:return dims,None
    minors=[det([[r[j] for j in e] for r in matmul(b,X)]) for e,b in zip(E,B)]
    if 0 in minors:return dims,None
    k=pow(d,-1,P)
    for m,z in zip(minors,c):k=k*pow(m,z,P)%P
    return dims,k

Eall=list(combinations(range(N),3));E=[e for e in Eall if len(set(e)&{0,2,4})>=2]
c=[{(0,1,2):1,(2,3,4):1,(0,4,5):1,(0,2,4):-1}.get(e,0) for e in E]
assert [sum(z for e,z in zip(E,c) if v in e) for v in range(N)]==[1]*N
assert not allcovers(E)
A=randmat();B=build(E,A)
print('false',E, 'det',det(A),'recover',recover(E,B,c))
A=randmat();B=build(Eall,A); values=[]
for i,j in allcovers(Eall):
    v=Eall[i]+Eall[j]; s=(-1)**sum(v[k]>v[l] for k in range(N) for l in range(k+1,N));values.append(s*det(B[i]+B[j])%P)
assert all(x==det(A) for x in values)
print('all-cover',det(A),values)
```

Observed stdout (exit 0):
```
false [(0, 1, 2), (0, 1, 4), (0, 2, 3), (0, 2, 4), (0, 2, 5), (0, 3, 4), (0, 4, 5), (1, 2, 4), (2, 3, 4), (2, 4, 5)] det 22 recover ([1, 1, 1, 1, 1, 1], 22)
all-cover 57 [57, 57, 57, 57, 57, 57, 57, 57, 57, 57]
```

Preservation plan: fresh one-file contents create on actual draft branch after absent-path check and immediate head recheck; no ordinary PR comment. The available previous metadata did not supply a base tree SHA for expected-head transaction. Verify returned commit and readback separately. No claim of completion.
