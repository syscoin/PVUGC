from math import comb,prod,log2
from functools import lru_cache
from fractions import Fraction
from itertools import combinations_with_replacement
B=3744996; G=395263
K0=3932138059078085353945536883126920
K1=3314937321959258818499682779276580
# Optimistic uniform lower threshold for every layer, including new layer count.
# Use min of reference raw code cardinalities. Exact count at central sum.
@lru_cache(None)
def central(L,C):
    q,r=divmod(C,L); s=C//2; ans=0
    for j in range(min(L-r,s//(q+1))+1):
        for k in range(min(r,(s-j*(q+1))//(q+2))+1):
            t=s-j*(q+1)-k*(q+2)
            ans+=(-1)**(j+k)*comb(L-r,j)*comb(r,k)*comb(t+L-1,L-1)
    return ans
@lru_cache(None)
def mincost(L,K):
    if central(L,B)<K:return None
    lo,hi=0,B
    while lo<hi:
        m=(lo+hi)//2
        if central(L,m)>=K:hi=m
        else:lo=m+1
    assert central(L,lo)>=K and (lo==0 or central(L,lo-1)<K)
    return lo
# For fixed work capacities c_i, continuous leaf counts (even noninteger) give
# upper bound on product. Top cost t=min(G,B/d) if all d trees rebuilt at sign.
def bound(cs):
    d=len(cs); t=min(Fraction(G),Fraction(B,d))
    return t*((B-t)/(d-1))**(d-1)/prod(cs)
# For varied d the most favorable grant all 86 WOTS chain fields independently
# of path wire; even more optimistic than actual, since extra depth costs bytes.
def optimize(d,K,maxslots=86):
    C={L:mincost(L,K) for L in range(1,maxslots+1)}
    # DP: min product of C for exactly d positive lengths summing <=maxslots
    dp={0:(1,())}
    for i in range(d):
        nd={}
        for s,(p,ls) in dp.items():
            for L,c in C.items():
                if c is None or s+L>maxslots:continue
                x=(p*c,ls+(L,))
                if s+L not in nd or x<nd[s+L]:nd[s+L]=x
        dp=nd
    if not dp:return None
    p,ls=min(dp.values()); cs=tuple(C[L] for L in ls)
    v=bound(cs)
    return ls,cs,v

def brute(L,C):
    from itertools import product
    q,r=divmod(C,L); caps=[q]*(L-r)+[q+1]*r
    return sum(sum(x)==C//2 for x in product(*(range(c+1) for c in caps)))
if __name__=='__main__':
    for L in range(1,5):
        for C in range(9):assert central(L,C)==brute(L,C)
    print('36 tiny central-count checks passed')
    base=512*960*512*416
    print('baseline positions',base,'bits',log2(base))
    for K in [K1,K1//4,K1//16,K1//256]:
        print('threshold',K,'entropy',log2(K))
        for d in range(2,8):
            a=optimize(d,K)
            if a is None:continue
            ls,cs,v=a
            print('layers',d,'L',ls,'C',cs,'bound bits',log2(v),'gain',log2(v/base),'exact',v)

@lru_cache(None)
def minverify(L,K):
    # Number of nonnegative length-L words of fixed sum V <= binom(V+L-1,L-1).
    if comb(2049+L-1,L-1)<K:return None
    lo,hi=0,2049
    while lo<hi:
        m=(lo+hi)//2
        if comb(m+L-1,L-1)>=K:hi=m
        else:lo=m+1
    return lo

def verify_bounds(K,maxslots=86,maxd=12):
    dp={0:(0,())}; vals={L:minverify(L,K) for L in range(1,maxslots+1)}
    out={}
    for d in range(1,maxd+1):
        nd={}
        for s,(v,ls) in dp.items():
            for L,m in vals.items():
                if m is None or s+L>maxslots:continue
                x=(v+m,ls+(L,))
                if s+L not in nd or x<nd[s+L]:nd[s+L]=x
        dp=nd
        if dp:out[d]=min(dp.values())
    return out

if __name__=='__main__':
    KH=119837
    # ceil((1-2^-128)*2^144/(KH*B)); individual necessary mean cost gate.
    num=(2**128-1)*2**16; den=KH*B
    kmin=(num+den-1)//den
    print('fresh trial lower threshold',kmin,'bits',log2(kmin))
    for K in [K1,K1//16,kmin]:
        print('V min threshold',log2(K))
        for d,(v,ls) in verify_bounds(K).items():print(d,v,ls,'fits all verify',v<=2049,'fits reference outer',v<=1686)
    for d in range(2,7):
        a=optimize(d,kmin)
        if a:print('relaxed fresh gate product',d,a[:2],log2(a[2]),log2(a[2]/base))
    # General per-word probability cap 2^-127, not tied to reference's 144-bit field.
    # ceil((1-2^-128)*2^127/B) = ceil((2^128-1)/(2*B)).
    gen=(2**128-1+2*B-1)//(2*B)
    print('general per-word gate threshold',gen,'bits',log2(gen))
    vb=verify_bounds(gen)
    print('general min verify by layers',vb)
    for d in range(2,5):
        ls,cs,v=optimize(d,gen)
        print('general outer position upper',d,ls,cs,log2(v),log2(v/base),v)
    # Exact test: even 16x lowered code count and up to 4 levels cannot add 4 bits.
    for K,gain in [(K1,3),(K1//16,4),(gen,4)]:
        assert max(optimize(d,K)[2] for d in range(2,5)) < base*2**gain
    assert vb[5][0]>2049
    # Any >=5-layer allocation could concatenate its extra digits into five
    # groups with no more total verification steps; therefore 5-level rejection
    # covers all larger layer counts, not merely the enumerated count range.
    print('exact product and five-layer exclusion gates passed')
    for K in [gen,K1//16,K1]:
        for cap in [2049,1686]:
            for slots in range(86,121):
                v,ls=verify_bounds(K,slots,5).get(5,(10**9,()))
                if v<=cap:
                    print('five-layer minimum chain fields',K,cap,slots,v,ls)
                    break
            else: raise AssertionError('search range exhausted')
