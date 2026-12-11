#!/usr/bin/env python3
"""Benign parameter/encoding arithmetic for Yukon PR 698. Not a signature implementation."""
from itertools import combinations_with_replacement, product
from math import comb, log2, ceil
from functools import lru_cache

T = [(21,54,444,512,3932138059078085353945536883126920,3930526883419144316374457391066171),
     (22,43,399,960,3314937321959258818499682779276580,3307506442500997944281898101581310),
     (21,54,444,512,3932138059078085353945536883126920,3930526883419144316374457391066171),
     (22,43,399,416,3314937321959258818499682779276580,3307506442500997944281898101581310)]
@lru_cache(None)
def card(L,W,V):
 if V<0 or V>L*(W-1): return 0
 return sum((-1)**j*comb(L,j)*comb(V-j*W+L-1,L-1) for j in range(min(L,V//W)+1))
def rawpareto(L0,W0,V0,N,n0):
 for delta in (1,2,3,4,5):
  L=L0-delta
  choices=[]
  for W in range(4,257):
   if card(L,W,V0)<n0: continue
   lo=0; hi=min(V0,L*(W-1)//2)
   while lo<hi:
    mid=(lo+hi)//2
    if card(L,W,mid)>=n0: hi=mid
    else: lo=mid+1
   if card(L,W,lo)>=n0: choices.append((W,L*(W-1),lo))
  base=L0*(W0-1)
  exactV=[x for x in choices if x[2]<=V0]
  capV=[x for x in choices if x[2]<=V0-ceil(delta*16*4121/5024)]
  med=exactV[0] if exactV else None; bound=capV[0] if capV else None
  yield {'drop':delta, 'first_equal_count':med,'with_verify_cut':bound,'added_leaf_chain_comps':(med[1]-base) if med else None}
@lru_cache(None)
def remWeight(n,w,V,s,j):
 """Number of ordinary tuples that hit residual sum and allow <=2 tops globally."""
 u=w-1; t=V-s
 return sum(comb(n,k)*card(n-k,u,t-k*u) for k in range(3-j) if k<=n)
def mask(d,o,m):
 return sum(1<<((o+i)%m) for i in range(min(d,m)))
def fold3(L,W,V,n0,nskip):
 m=(L-3+1)//2; target=(1<<m)-1
 combos=[]
 for tup in product(range(W),repeat=3):
  j=tup.count(W-1)
  if j<=2:
   wt=remWeight(L-3,W,V,sum(tup),j)
   if wt:combos.append((tup,wt))
 choices=[]
 for a,b in combinations_with_replacement(range(m),2):
  m0=[mask(x,0,m) for x in range(W)]
  m1=[mask(x,a,m) for x in range(W)]
  m2=[mask(x,b,m) for x in range(W)]
  good=sum(w for (i,j,k),w in combos if (m0[i]|m1[j]|m2[k])==target)
  choices.append((good,a,b))
 good,a,b=max(choices)
 return dict(L=L,W=W,V=V,m=m,offsets=[0,a,b],accepted=good,old_accepted=nskip,
             log2_ratio=log2(good/nskip),ratio=good/nskip,acceptance=good/n0,
             triples=len(combos),tested_offsets=len(choices))
if __name__=="__main__":
 for label,(L,W,V,N,n0,q) in [('lower-A',T[0]),('top-B',T[-1])]:
  assert card(L,W,V)==n0
  print(label, 'raw WOTS Pareto',list(rawpareto(L,W,V,N,n0)),flush=True)
  for V2 in (V-2,V-1,V,V+1):
   print(label,'3-chain staggered fold',fold3(L,W,V2,card(L,W,V2),q),flush=True)
 print('Verifier gate',[(s,(4121*s)//5024) for s in (2762,2761,2760,2759,2758,2757,2500,2499)],flush=True)
