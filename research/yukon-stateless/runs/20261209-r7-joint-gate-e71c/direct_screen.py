#!/usr/bin/env python3
"""Direct bottom FTS forest: conservative raw-field format, conditional iid screen.
No cryptographic signature implementation or resource certificate.
Counts from the preserved R4 forest.cpp, restricted new ranges.
"""
from pathlib import Path
from fractions import Fraction
from math import prod,log2,ceil
import numpy as np
F=138600
B=32
MAXS=2499
# 65 WOTS starts fit 129 bits each (reference radix 140*2^121 >2^128).
# Pack them into ceil(65*129/8)=1049 bytes, zero padding. All 28 upper
# authentication values, d direct path values, n forest edge/guard values
# are 16-byte fields. Three 1-byte upper nonces, 3-byte layer-1 counter,
# 16-byte salt (reference range checked, pad zeros).
def wire(d,n):return (65*129+7)//8+16*(28+d+n)+3+3+16
# Conservative reference non-FTS model 1732 minus only layer-0 suffixes 444;
# retain its other costs as slack. Direct path consumes d-1, aggregate roots
# via one framed H over k*16 + 16 bytes, so ceil((k+1)/4) compressions.
def overhead(d,k):return 1732-444+d-1+(k+4)//4
# Lower bound on B*log2(d/n). Floors not needed for exact feasibility result.
def low(den,num):return (den**B).bit_length()-(num**B).bit_length()-1

def read(maxh):
 rows=[]
 for h in range(4,maxh+1):
  for line in Path(f'counts-{h}.txt').read_text().splitlines():
   h,c,g,s,N,K=map(int,line.split());R=2**h
   p=Fraction(K+2*(R-1)*N*N,R*R*N**3)
   build=R*(g+1)+(2*R-2)*c+R-1
   v=h*c+s+h
   rows.append((h,c,g,s,N,K,p,v,build,low(p.denominator,p.numerator)))
 return rows

def screen(d,maxh,rows):
 nmax=(MAXS-31)//16-93-d
 # search generous ceiling then filter exact size-specific cap.
 vmax=MAXS*4121//5024-overhead(d,1)
 opts={}
 for row in rows:
  h,c,g,s,N,K,p,v,build,q=row
  key=h+1,v
  if (q,-build) > opts.get(key,(-10**9,0,None))[:2]:opts[key]=(q,-build,row)
 opts=[(n,v,val[0],val[2]) for (n,v),val in opts.items()]
 shape=(nmax+1,vmax+1);neg=-100000000
 a=np.full(shape,neg,dtype=np.int32);a[0,0]=0
 parents=[]; out=[]
 for k in range(1,11):
  e=np.full(shape,neg,dtype=np.int32); sel=np.full(shape,-1,dtype=np.int32)
  for i,(n,v,q,row) in enumerate(opts):
   if n>nmax or v>vmax:continue
   cand=a[:-n,:vmax+1-v]+q;dest=e[n:,v:];ss=sel[n:,v:]
   mask=(cand>dest)&(a[:-n,:vmax+1-v]>=0)
   dest[mask]=cand[mask];ss[mask]=i
  a=e;parents.append(sel)
  if k<2:continue
  best=max(((int(a[n,v]),n,v) for n in range(nmax+1)
             for v in range(max(0,min(vmax,wire(d,n)*4121//5024-overhead(d,k)))+1)),default=(neg,0,0))
  score,n,v=best
  if score<0:continue
  nn,vv=n,v;chosen=[]
  for j in range(k-1,-1,-1):
   i=parents[j][nn,vv];assert i>=0
   dn,dv,_,row=opts[i];chosen.append(row);nn-=dn;vv-=dv
  assert (nn,vv)==(0,0)
  P=prod(r[6] for r in chosen)/F
  raw=prod((2**r[0])*r[4] for r in chosen)
  # Upper leaf-position weight totals retained; bottom routing changes 512 ->2^d.
  digest_count=(2**(d+9))*4864*2176*raw*F
  build=(2**d)*(sum(r[8] for r in chosen)+(k+4)//4)+(2**d-2)
  S=wire(d,n);V=overhead(d,k)+v
  print('d',d,'maxh',maxh,'k',k,'S',S,'verify',V,'cap',S*4121//5024,'build',build,
        'conditional exp',log2(P.denominator)-log2(P.numerator),'raw entropy',log2(raw),'digest bits',log2(digest_count),
        'choices',[(r[0],r[1],r[2],r[3]) for r in chosen],flush=True)
  assert V<=S*4121//5024 and S<=MAXS
  # Exact integer comparisons for both screens, not whole-game security.
  ok=P.numerator*(1<<127)<=P.denominator
  extra=P.numerator*(1<<(127+2*(9-d)))<=P.denominator
  if ok and digest_count<=2**256:
   out.append((score,n,v,k,S,V,build,P,raw,chosen,extra))
 return out

if __name__=='__main__':
 for d in (1,2,3,4):
  maxh=8 if d>=3 else 10
  rows=read(maxh);print('rows',len(rows),'d',d,flush=True)
  out=screen(d,maxh,rows)
  # Full conservative direct build only; exclude upper WOTS, counter searches, retry.
  feas=[x for x in out if x[6]<=1002680]
  if feas:
   x=max(feas,key=lambda x:x[0]);print('best screened within direct build allocation',d, 'S,V,build',x[4:7], 'extra screen',x[-1], 'exp',log2(x[7].denominator)-log2(x[7].numerator),flush=True)
