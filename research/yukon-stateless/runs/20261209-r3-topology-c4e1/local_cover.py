#!/usr/bin/env python3
"""Exact scoped sufficient two-history cover count, no crypto operations.
Uniform iid fixed-sum depth words; target and X full-route match, Y only
needs to match the final owner and leaf. Does not estimate whole-game SUF.
"""
from math import log2
from itertools import product

def words(caps,S):
    a=[1]+[0]*S
    for c in caps:
        a=[sum(a[max(0,t-c):t+1]) for t in range(S+1)]
    return a

def dom(caps,S):
    d=[[0]*(S+1) for _ in range(S+1)];d[0][0]=1
    for c in caps:
        e=[[0]*(S+1) for _ in range(S+1)]
        for t,row in enumerate(d):
            if not any(row): continue
            pre=[0]
            for x in row: pre.append(pre[-1]+x)
            for i in range(min(c,S-t)+1):
                er=e[t+i]
                for u in range(i,S+1):
                    er[u]+=pre[u-i+1]-pre[max(0,u-c)]
        d=e
    return d

def count(A,B,S):
    da,db=dom(A,S),dom(B,S)
    na,nb=words(A,S),words(B,S)
    n=words(A+B,S)
    out=[]
    for s in range(S+1):
        k=0
        for t in range(s+1):
            a=sum(da[t][u]*nb[s-u] for u in range(s+1))
            b=sum(db[s-t][u]*na[s-u] for u in range(s+1))
            k+=a*b
        out.append((n[s],k))
    return out

def brute(A,B,S):
    a=[x for x in product(*(range(c+1) for c in A+B)) if sum(x)==S]
    k=sum(all(t[i]<=x[i] for i in range(len(A))) and all(t[i]<=y[i] for i in range(len(A),len(A+B))) for t,x,y in product(a,repeat=3))
    return len(a),k

if __name__=='__main__':
    for A,B in [([1],[2]),([2,1],[2]),([2,2],[1,2]),([1,1,2],[1,2])]:
        v=count(A,B,sum(A+B))
        assert all(x==brute(A,B,s) for s,x in enumerate(v))
    print('4 tiny families: every sum exact against exhaustive triples')
    rows=count([6]*26,[6]*3+[20],97)
    for s in [46,62,66,86,97]:
        n,k=rows[s]; e=3*log2(n)-log2(k); base=e+35+12+log2(138600)
        print('sum',s,'N',n,'K',k,'conditional exponent',round(e,9),'base exponent',round(base,9),'top-only b9',round(base+9,9),'persistent b9',round(base+18,9))
    print('best base exponent all sums',max((3*log2(n)-log2(k)+47+log2(138600),s) for s,(n,k) in enumerate(rows)))
    for mode in [1,2]:
        for b in range(8,31):
            passing=[s for s,(n,k) in enumerate(rows) if (k<<127)<=n**3*(138600<< (47+mode*b)) and (1<<127)<=n*(138600<<(35+b))]
            if passing:
                s=max(passing,key=lambda s: rows[s][0]); print('mode',mode,'min b',b,'best sum',s,'raw bits',round(log2(rows[s][0])+29+b,9));break
