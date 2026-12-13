"""Exact regression checks for arbitrary label-law theorem, independent residuals.
Model only; no signing/verification implementation or Lean certificate.
"""
from fractions import Fraction as F
from itertools import product
from math import prod,lcm,log2
from random import Random

def lane(R,N,K):
    return F(K+2*(R-1)*N*N,R*R*N**3)

def check(qs,params,weights):
    # params=(full routes R, fixed sum words N, same-route covered triples K).
    k=len(qs);C=list(product(*(range(q) for q in qs)));W=sum(weights)
    assert len(C)==len(weights) and W>0
    a=[F(q,R*N) for q,(R,N,K) in zip(qs,params)]
    b=[lane(R//q,N,K) for q,(R,N,K) in zip(qs,params)]
    e=[max(F(0),y-2*x) for x,y in zip(a,b)]
    rho=prod(1-x/2 if y<2*x else F(1) for x,y in zip(a,b))
    # integerize the three possible coordinate factors (0, a, b), then count.
    den=[lcm(x.denominator,y.denominator) for x,y in zip(a,b)]
    A=[int(x*d) for x,d in zip(a,den)];B=[int(x*d) for x,d in zip(b,den)]
    ww=[(v,w) for v,w in zip(C,weights) if w]
    total=0
    for (x,wx),(y,wy),(z,wz) in product(ww,repeat=3):
        m=prod(B[i] if x[i]==y[i]==z[i] else A[i] if x[i]==z[i] or y[i]==z[i] else 0 for i in range(k))
        total+=wx*wy*wz*m
    p=F(total,W**3*prod(den))
    p0=prod(lane(*t) for t in params)
    # Nonnegative expansion under independent uniform label law.
    pplus=prod(2*x/q+y/q**2 for x,y,q in zip(a,e,qs))
    assert p>=rho*pplus>=rho*p0>=p0/2**k
    return p/p0,rho

def main():
    n=0;minimum=None
    qs=(2,2,2);params=[(4,2,6),(2,3,15),(4,2,8)]
    for mask in range(1,256):
        ratio,rho=check(qs,params,[(mask>>i)&1 for i in range(8)])
        n+=1;minimum=min(ratio,minimum) if minimum is not None else ratio
    print('all nonempty binary 3-lane label supports',n,'minimum ratio',minimum)
    rng=Random(2026120905);n=0;minimum=None
    for k in (2,3,4):
        for _ in range(20):
            qs=[rng.choice((2,3)) for _ in range(k)]
            params=[]
            for q in qs:
                R=q*rng.choice((1,2,4));N=rng.randrange(1,6);K=rng.randrange(2*N*N-N,N**3+1)
                params.append((R,N,K))
            w=[rng.randrange(0,8) for _ in range(prod(qs))];w[0]+=1
            ratio,rho=check(qs,params,w);n+=1;minimum=min(ratio,minimum) if minimum is not None else ratio
    print('weighted label laws',n,'seed',2026120905,'minimum ratio',minimum)
    # Prior run's independent-family exponent upper bounds; arbitrary correlations
    # of prefix labels can improve by at most k bits (coarse, uniform in parameters).
    old=[104.4375,107.375,104.75,101.9375,98.8125]
    for k,v in enumerate(old,2): print('prefix arbitrary',k,'exponent upper',v+k,'gap',127-v-k)
if __name__=='__main__':main()
