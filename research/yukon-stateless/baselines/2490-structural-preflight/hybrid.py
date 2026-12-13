"""Mixed guard orientation screening in the abstract FTS depth/route model."""
from screen import upol
from math import comb,log2
from functools import lru_cache
from heapq import nlargest

@lru_cache(maxsize=20000)
def two_families(nA,cA,nB,cB):
    a=upol(nA,cA)
    for _ in range(nB):
        s=0; b=[]
        for j in range(len(a)+cB):
            if j<len(a): s+=a[j]
            if j-cB-1>=0: s-=a[j-cB-1]
            b.append(s)
        a=b
    return tuple(a)

def candidates(n=29,E=277):
    # Worst-case old few-time signer allowance, excluding its top matched tree.
    # Max route depth support preserves the 512-owner architecture.
    for nA in range(n+1):
        for nB in range(n-nA+1):
            nC=n-nA-nB
            for cB in ((0,) if nB==0 else (2,4,6,8,10,12,14)):
                for cA in ((0,) if nA==0 else (10,12,14,16,18,20,22,24,26)):
                    # A necessary-but-optimistic deterministic build guard
                    # lower bound, letting expensive guards have only 64 owners
                    # and with no leaf/hash framing. No whole-signer claim here.
                    if 2*64*nB*cB+64*nA*cA>896540:continue
                    for h in range(nA+1):
                        S=E-nB*cB-h*cA
                        if S<0: continue
                        if S>(nA-h)*cA+nB*cB+20: continue
                        pol=two_families(nA-h,cA,nB,cB)
                        limit=min(S,((nA-h)*cA+nB*cB+20)//2)
                        N=sum(pol[max(0,limit-20):limit+1])
                        if N==0:continue
                        R=2**(nB+nC)*comb(nA,h)
                        yield(log2(R*N),log2(R),N,R,nA,nB,nC,cA,cB,h,limit)
def main():
    all=list(candidates())
    print('abstract profiles',len(all))
    for h in (14,16,18,20,21,22,23,24,25,26,27,28,29):
        rs=[x for x in all if x[1]>=h]
        if rs:print('route bits >=',h,max(rs),'encoding,route,N,R,nA,nB,nC,cA,cB,h,S')
    print('max route choices at >=114 raw bits',max((x for x in all if x[0]>=114),key=lambda p:p[1],default=None))
if __name__=='__main__': main()
