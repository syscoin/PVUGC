from math import comb
from functools import lru_cache
from seed_groups import KMIN,K0,K1

@lru_cache(None)
def envelope(W,V):
    # Mark t >=1 groups whose starts can be disclosed. k>=2 homogeneous
    # arity. Bound their number by floor((W+t)/2), rank cost by 2t,
    # and remaining free dimensions by W-t. Ignore cap limits entirely.
    # t=0 ordinary arbitrary antichain is included.
    return max((comb((W+t)//2,t)*comb(V-2*t+W-t-1,W-t-1),t)
               for t in range(min(W-1,V//2)+1))

def minV(W,K,limit=10000):
    if envelope(W,limit)[0]<K:return limit+1
    lo,hi=0,limit
    while lo<hi:
        m=(lo+hi)//2
        if envelope(W,m)[0]>=K:hi=m
        else:lo=m+1
    return lo

def dp(K,Wmax=120):
    mins=[0]+[minV(w,K) for w in range(1,Wmax+1)]
    tab=[[0]+[10**9]*Wmax]
    for d in range(1,7):
        tab.append([min((tab[-1][w-v]+mins[v] for v in range(1,w+1)),default=10**9) for w in range(Wmax+1)])
    return mins,tab

def main():
 for K in (KMIN,min(K0,K1)):
    v,t=dp(K)
    print('K',K,'single bounds',[(w,v[w],envelope(w,v[w])[1]) for w in (18,19,20,21,22,23,24)])
    print('layers',[(d,min(t[d][:87])) for d in (3,4,5,6)])
    print('min fields for 5',next((w for w in range(1,121) if t[5][w]<=2049),None))
    print('min fields for 5 at1686',next((w for w in range(1,121) if t[5][w]<=1686),None))
if __name__=='__main__': main()
