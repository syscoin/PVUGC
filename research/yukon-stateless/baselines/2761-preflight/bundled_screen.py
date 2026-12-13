#!/usr/bin/env python3
"""Planning model for the 2,761-byte bundled search. Not a security/cost proof."""
from math import exp, fsum, lgamma, log, log1p, ceil, sqrt, log2
from itertools import product
from screen import T, remWeight

BASE_HARD = 68_514_927_792
CYCLE_CAP = 2**36
CTR_CAP = 623523
K_HIT_144 = 119837
FOLD_ORDERS_A = ([0,1,2,3,4,5,6,7,8], [5,4,3,6,7,8,2,1,0], [8,7,6,2,1,0,3,4,5])

def mask(d, order):
    return sum(1 << j for j in order[:d])

def fold_count_A():
    L,W,V,_,total,old=T[0]
    masks=[[mask(d,o) for d in range(W)] for o in FOLD_ORDERS_A]
    a,b,c=masks
    val=sum(remWeight(L-3,W,V,i+j+k,(i,j,k).count(W-1))
            for i,j,k in product(range(W),repeat=3)
            if (i,j,k).count(W-1)<=2 and a[i]|b[j]|c[k]==511)
    return total,old,val

def poisson(mu):
    lo=max(0,int(mu-14*sqrt(mu))-1)
    hi=int(mu+14*sqrt(mu))+2
    return [(q, exp(q*log(mu)-mu-lgamma(q+1))) for q in range(lo,hi)]

def screen():
    total,old,new=fold_count_A()
    p=K_HIT_144 * new / 2**144
    rejects=1-new/total
    refused=rejects**21
    print('candidate words',new, 'old',old,'accepted',new/total,
          'old_nohit',exp(CTR_CAP*log1p(-K_HIT_144*old/2**144)),
          'new_at_old_cap',exp(CTR_CAP*log1p(-p)), 'mean_tries',1/p,
          'ideal_refusal_tail_cap_21',refused)
    target=2**-19
    options=[]
    for K in (64,128,256,512,1024,2048):
        b=7+K.bit_length()
        for n in range(12400,13501,20):
            mu=n*n/2**b
            dist=poisson(mu)
            for C in range(626000,640001,50):
                # Old 62 own cycles plus 130 per extra judge call;
                # 140 allowance per enumerated pair; 336 per extra
                # search-tree entry, four child-list cap increments.
                bound=BASE_HARD+26*(192*(C-CTR_CAP)+140*ceil(C/K)+(130+206)*4*(n-7991))
                if bound>=CYCLE_CAP:
                    break
                fail=fsum(w*exp(min(K*q,C)*log1p(-p)) for q,w in dist)+refused
                if fail <= target:
                    options.append((CYCLE_CAP-bound,K,b,n,C,fail,mu))
                    break
    for K in (64,128,256,512,1024,2048):
        g=[x for x in options if x[1]==K]
        if g:
            print('passes heuristic',max(g),'ordered: residual cycles,K,b,n,C,fail,ideal mean pairs')
        else:
            print('no feasible points',K)
    print('passing grid rows',len(options), 'target', target)
if __name__=='__main__':
    screen()
