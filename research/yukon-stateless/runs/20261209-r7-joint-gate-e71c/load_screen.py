#!/usr/bin/env python3
"""Optimistic family exclusion screen at half the minimum ideal iid load.
Use only >=2 same-route matches and exactly-one match with exact word.
Ignore verifier cost and charge a downward-rounded direct build budget.
This is a conditional coverage model, not a full security theorem.
"""
from pathlib import Path
from fractions import Fraction
from math import log2
import numpy as np
B=32
F=138600
ALLOC=1002680
UNIT=32

def up(den,num):return (den**B).bit_length()-(num**B).bit_length()+1

def row_screen(d):
 P=(2**(d+9))*4864*2176
 q=(2**40*25)//(2*P)
 # q>=4 in entire screened range.
 nmax=(2499-31)//16-93-d
 # Grant all direct allocation to leaves, ignore grouping and tree hashes.
 cap=ALLOC//(2**d*UNIT)
 opts={}
 for path in sorted(Path('.').glob('counts-*.txt')):
  for line in path.read_text().splitlines():
   h,c,g,s,N,K=map(int,line.split());R=1<<h
   build=R*(g+1)+(2*R-2)*c+R-1
   b=build//UNIT
   if b>cap:continue
   # P(M=1)=q*(R-1)^(q-1)/R^q, P(M>=2)=1-P(M=0)-P(M=1).
   den=R**q;one=q*(R-1)**(q-1);many=den-(R-1)**q-one
   p=Fraction(many*K+one*N*N,den*N**3)
   score=up(p.denominator,p.numerator)
   key=h+1,b
   if score>opts.get(key,(-1,None))[0]:opts[key]=(score,(h,c,g,s))
 # For small d, n-only DP grants free signing work, hence a valid relaxation.
 if d<=4:
  a=[-10**8]*(nmax+1);a[0]=0
  for n in range(1,nmax+1):
   a[n]=max((a[n-m]+v[0] for (m,b),v in opts.items() if m<=n),default=-10**8)
  val=max(a)
 else:
  # Unbounded knapsack: each new lane uses at least five fields, so process n upward.
  a=np.full((nmax+1,cap+1),-100000000,dtype=np.int32);a[0,0]=0
  for n in range(1,nmax+1):
   for (m,b),(score,row) in opts.items():
    if m>n:continue
    src=a[n-m,:cap+1-b];dst=a[n,b:]
    np.maximum(dst,np.where(src>=0,src+score,-100000000),out=dst)
  val=int(a.max())
 bound=Fraction(val+up(F,1),B)
 print('d',d,'qhalf',q,'fields',nmax,'build cap units',cap,'opts',len(opts),
       'optimistic exponent upper',float(bound),'below 127',bound<127,
       'scope','free build' if d<=4 else 'rounded build; no verifier cost',flush=True)
 return bound
if __name__=='__main__':
 for d in range(1,10):row_screen(d)
