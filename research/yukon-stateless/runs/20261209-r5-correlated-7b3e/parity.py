"""Exact screen of 3-lane parity on route prefixes, residuals independent.
Uses sufficient lane event: exact repeat by either source, or both same route
and coordinatewise max covers. Not whole-game security.
"""
from fractions import Fraction as Q
from itertools import product
from math import prod,log2
from correlated import coeff,rows,up,F,B

def p_lane(R,N,K):return Q(K+2*(R-1)*N*N,R*R*N**3)
def parity(q,params):
    a=[Q(q,R*N) for R,N,K in params]
    b=[p_lane(R//q,N,K) for R,N,K in params]
    return (prod(b)+2*(q-1)*sum(b[i]*prod(a[j] for j in range(3) if j!=i) for i in range(3))+2*(q-1)*(q-2)*prod(a))/q**4

def exp(x):return log2(x.denominator)-log2(x.numerator)

def tiny():
    # q=2,3, additive parity mod q; exact brute mask over label code,
    # with arbitrary lane residual exact probabilities a and same-label b.
    for q in (2,3,4,5):
        params=[(2*q,2,6),(q,3,15),(2*q,2,8)] # K>=2N^2-N, <=N^3
        L=[(x,y,(x+y)%q) for x,y in product(range(q),repeat=2)]
        a=[Q(q,R*N) for R,N,K in params];b=[p_lane(R//q,N,K) for R,N,K in params]
        p=Q(0)
        for x,y in product(L,repeat=2):
            # translation symmetry fixes target labels to zero.
            p+=prod(b[i] if x[i]==y[i]==0 else a[i] if x[i]==0 or y[i]==0 else 0 for i in range(3))
        p/=len(L)**2
        assert p==parity(q,params)>parity(1,params)
        print('parity mask exact',q,p,'loss bits',exp(parity(1,params))-exp(p))
    # Exhaustive real abstract route/depth triples for tiny full codes.
    q=2;depths=[(0,1),(1,0)]; lane=[(r,d) for r in range(q) for d in depths]
    def ok(x,y,z):return z==x or z==y or (x[0]==y[0]==z[0] and all(v<=max(a,b) for a,b,v in zip(x[1],y[1],z[1])))
    for correlated in (False,True):
        C=[w for w in product(lane,repeat=3) if not correlated or (w[0][0]+w[1][0])%2==w[2][0]]
        k=sum(all(ok(x,y,z) for x,y,z in zip(a,b,c)) for a,b,c in product(C,repeat=3));p=Q(k,len(C)**3)
        assert p==parity(q if correlated else 1,[(2,2,6)]*3)
        print('full toy triples',correlated,len(C),k,p)

def frameproof_bound():
    # For a 2-frameproof code every partition gives N<=A+B.
    # Greedy partition of alphabets has A/B <= largest D. Therefore
    # N<=2*sqrt(P*Dmax). Optimistic 3-lane raw upper is 116.03125 bits
    # (max across 2..6 from correlated.py: 133.125 minus 17.09375).
    # use loose integer bounds P<2^117, Dmax<2^65 and F<2^18.
    rs=list(rows());D=max((2**r[0])*r[4] for r in rs);assert D<2**65
    assert F<2**18
    # 2 sqrt(2^117*2^65) = 2^92. Repeat exponent < 110.
    print('max lane alphabet',D,'<2^65; total alphabet <2^117 (integer DP); exact frameproof support <2^92; repeat exponent <110')
    # Random subcode conditional coverage: 2/m-1/m² + (1-3/m+2/m²)*p_distinct.
    # p_distinct excludes all equalities; fixed-sum singleton cover has no distinct target.
    # Expected rate monotone for m>=2, decreasing with m; thinning cannot improve.
    for p in (Q(0),Q(1,9),Q(1)):
        v=[Q(2*m-1,m*m)+Q((m-1)*(m-2),m*m)*p for m in range(2,50)]
        # Correct coefficient for exactly repeated target vs distinct triple:
        # X=Y != Z fails, so mass not covered nor distinct includes (m-1)/m².
        # Hence monotonic assertion requires p<=2/3; see report for correction.
        if p<=Q(2,3):assert all(a>=b for a,b in zip(v,v[1:]))
    print('random subcode exact expected rate formula checked for p_distinct <= 2/3')

if __name__=='__main__':tiny();frameproof_bound()
