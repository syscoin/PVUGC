"""Scoped combinatorial upper bound for nested binary seed groups.
No cryptographic code or claims of SUF. Integer arithmetic throughout decisions.
"""
from math import comb, log2
from functools import lru_cache
from itertools import product
from collections import Counter

KMIN=45431606191426968608694723229580
KREF=3307506442500997944281898101581310

def choose(n,k):
    return comb(n,k) if 0<=k<=n else 0

@lru_cache(None)
def upper(W,V):
    if W<1: return 0
    # L<=W: apply SCD to original uncompressed product.
    plain=choose(V+W-1,W-1)
    # L>W: every canonical cut has at least one compressed subtree.
    # r internal stop decisions, at most W-1 expansion decisions.
    # Sum over d singleton leaves using hockey-stick; r=W,d=0 handled too.
    nested=0
    for r in range(1,min(W,V//2)+1):
        nested+=choose(W+r-1,r)*choose(V-2*r+W-r,W-r-1)
        nested+=choose(2*r-1,r) # all-terminal collapsed cut, d=0
    return max(plain,nested)

# Exact cut count / canonical word polynomial for small actual trees.
# A tree is a positive cap at a leaf, or a pair of trees.
@lru_cache(None)
def poly(t):
    if isinstance(t,int): return t, Counter({(1,s):1 for s in range(t+1)})
    a,P=poly(t[0]); b,Q=poly(t[1]); C=Counter()
    for (w,x),p in P.items():
        for (v,y),q in Q.items():
            if x==a and y==b: continue # unique all-full word is replaced by root seed
            C[w+v,x+y]+=p*q
    C[1,a+b]+=1
    return a+b,C

@lru_cache(None)
def shapes(n):
    if n==1:return (1,)
    return tuple((x,y) for a in range(1,n) for x in shapes(a) for y in shapes(n-a))

def leaves(t):
    return [t] if isinstance(t,int) else leaves(t[0])+leaves(t[1])

def assign(t,it):
    return next(it) if isinstance(t,int) else (assign(t[0],it),assign(t[1],it))

def brute(t,word):
    if isinstance(t,int):
        x=next(word);return 1,x,x==t
    a,x,p=brute(t[0],word);b,y,q=brute(t[1],word)
    return (1 if p and q else a+b),x+y,p and q

def checks():
    cases=0; bounds=0
    for n in range(1,8):
        for s in shapes(n):
            for caps in [(1,)*n,(2,)*n,tuple(1+i%3 for i in range(n))]:
                t=assign(s,iter(caps));S,P=poly(t);B=Counter()
                for w in product(*(range(c+1) for c in caps)):
                    f,z,_=brute(t,iter(w));B[f,z]+=1
                assert P==B;cases+=1
                for W in range(1,n+1):
                    for V in range(S+1):
                        count=sum(P[k,V] for k in range(1,W+1))
                        assert count<=upper(W,V),(t,W,V,count,upper(W,V))
                        bounds+=1
    print('tree coefficient crosschecks',cases,'fixed-rank capacity comparisons',bounds)

def min_v(w,K):
    lo,hi=0,10001
    while lo<hi:
        m=(lo+hi)//2
        if upper(w,m)>=K:hi=m
        else:lo=m+1
    return lo

def allocation(K):
    # A value 10001 is a lower bound if true minimum exceeds range.
    costs=[0]+[min_v(w,K) for w in range(1,121)]
    dp={0:(0,())}
    for k in range(1,6):
        nxt={}
        for w in range(k,121):
            nxt[w]=min((v+costs[w-u],p+(w-u,)) for u,(v,p) in dp.items() if u<w)
        dp=nxt
        if k>=3:
            print('layers',k,'suffix lower at 86 fields',dp[86], 'min fields at 2049',next((w for w,(v,p) in dp.items() if v<=2049),None), 'at 1686',next((w for w,(v,p) in dp.items() if v<=1686),None))

if __name__=='__main__':
    checks()
    for W,V in [(21,399),(20,444),(22,399),(21,444),(17,410),(18,410),(19,410)]:
        p=choose(V+W-1,W-1);u=upper(W,V)
        print('W,V',W,V,'plain log2',log2(p),'nested envelope log2',log2(u),'gain',log2(u)-log2(p))
    print('relaxed alphabet',KMIN,log2(KMIN));allocation(KMIN)
    print('reference min alphabet',KREF,log2(KREF));allocation(KREF)

@lru_cache(None)
def balanced(d,T,V):
    """Maximum SCD level size with d positive caps, total <=T, rank <=V.
    Pair smoothing on unequal caps; monotonicity under increasing caps.
    """
    if d==0:return int(V>=0 and T>=0)
    if T<d or V<0:return 0
    q,r=divmod(T,d);S=min(V,T//2)
    # Two types of cap; inclusion-exclusion on bounded weak compositions.
    return sum((-1)**(i+j)*choose(d-r,i)*choose(r,j)*choose(S-i*(q+1)-j*(q+2)+d-1,d-1)
               for i in range(d-r+1) for j in range(r+1))

def capped_upper(W,V,T):
    plain=balanced(W,T,V)
    # If L<=W, relax by adding zero-only coordinates; balanced positive caps
    # attain the maximal coefficient when T>=W, by pair smoothing incl zero.
    # L>W, at least one compressed internal node; each fixes >=2 positive caps.
    nested=0
    for r in range(1,min(W,V//2,T//2)+1):
        for d in range(W-r+1):
            w=d+r
            nested+=choose(w+r-1,r)*balanced(d,T-2*r,V-2*r)
    return plain,nested,max(plain,nested)

if __name__=='__main__':
    for W in (19,20,21,22):
        a,b,u=capped_upper(W,399,950)
        print('top capped W',W,'plain',log2(a),'nested',log2(b),'max',log2(u),'meets ref',u>=KREF,'meets relaxed',u>=KMIN)

@lru_cache(None)
def maskpoly(t):
    # leaf caps irrelevant, count full-leaf masks by (fields, full leaves)
    if isinstance(t,int): return 1,Counter({(1,0):1,(1,1):1})
    a,P=maskpoly(t[0]);b,Q=maskpoly(t[1]);C=Counter()
    for (w,x),p in P.items():
        for (v,y),q in Q.items():
            if x==a and y==b: continue
            C[w+v,x+y]+=p*q
    C[1,a+b]+=1
    return a+b,C

def tree(n,comb_tree=False):
    if n==1:return 1
    k=1 if comb_tree else n//2
    return tree(k,comb_tree),tree(n-k,comb_tree)

def forest_masks(L,block,comb_tree=False):
    P=Counter({(0,0):1})
    for off in range(0,L,block):
        _,Q=maskpoly(tree(min(block,L-off),comb_tree))
        C=Counter()
        for (w,x),p in P.items():
            for (v,y),q in Q.items(): C[w+v,x+y]+=p*q
        P=C
    return P

@lru_cache(None)
def coeffs(d,c,V):
    if d==0:return (1,)+(0,)*V
    a=coeffs(d-1,c,V);b=[];s=0
    for j in range(V+1):
        s+=a[j]-(a[j-c] if j>=c else 0)
        b.append(s)
    return tuple(b)

def rank_counts(L,c,V,mask_counts):
    result=[0]*(V+1)
    for t,m in mask_counts.items():
        if t*c>V or not m:continue
        a=coeffs(L-t,c,V)
        for j in range(V-t*c+1):result[j+t*c]+=m*a[j]
    return result

def mask_checks():
    nchecks=0
    for L in range(2,7):
        for block in range(2,L+1):
            for skew in (False,True):
                P=forest_masks(L,block,skew)
                for c in (1,2,3):
                    V=L*c
                    for W in (L-1,L):
                        M=Counter()
                        for (w,t),m in P.items():
                            if w<=W:M[t]+=m
                        A=rank_counts(L,c,V,M);B=Counter()
                        trees=[tree(min(block,L-off),skew) for off in range(0,L,block)]
                        for x in product(range(c+1),repeat=L):
                            it=iter(x);w=sum(brute(assign(t,iter([c]*len(leaves(t)))),it)[0] for t in trees)
                            if w<=W:B[sum(x)]+=1
                        assert A==[B[j] for j in range(V+1)]
                        nchecks+=1
    print('mask-polynomial exact checks',nchecks)

def screen(W,V,T,maxL,cmax):
    best=None;profiles=0;rank_evals=0
    for L in range(W+1,maxL+1):
        for block,skew in [(2,False),(3,False),(4,False),(6,False),(8,False),(12,False),(L,False),(L,True)]:
            P=forest_masks(L,block,skew);M=Counter()
            for (w,t),m in P.items():
                if w<=W:M[t]+=m
            for c in range(1,min(cmax,T//L)+1):
                a=rank_counts(L,c,V,M);k=max(a);s=a.index(k)
                profiles+=1;rank_evals+=V+1
                if k and (best is None or k>best[0]):best=(k,L,block,skew,c,s)
    print('actual uniform-cap forest screen W,V,T,Lmax,cmax',W,V,T,maxL,cmax,'profiles',profiles,'rank evaluations',rank_evals,'best',best,'bits',log2(best[0]))

if __name__=='__main__':
    mask_checks()
    screen(21,399,950,34,64)
    screen(20,444,10**9,34,64)
