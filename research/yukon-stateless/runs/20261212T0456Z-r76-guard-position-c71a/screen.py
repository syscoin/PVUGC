from itertools import product
from math import prod
import json

def words(caps):
 a=[1]
 for c in caps:
  b=[0]*(len(a)+c)
  for i,x in enumerate(a):
   for j in range(c+1):b[i+j]+=x
  a=b
 return a
# For each group size and zero count, maximize distinct word count at fixed verification cost.
# near-balanced caps: all differ by <=1, plus terminal zeros.
def front(d,z,maxcost):
 out={}
 for c in range(1,maxcost+1):
  for n in range(d-z):
   caps=[c]*(d-z-n)+[c+1]*n+[0]*z
   s=sum(caps)
   if s+d>maxcost:continue
   for t,N in enumerate(words(caps)):
    cost=s+t+d
    if cost<=maxcost and (cost not in out or N>out[cost][0]):out[cost]=(N,caps,t,cost)
 return list(out.values())
rows=[]
for r in (3,4):
 d=3*r-1; budget=34*r-13; target=2*47**r
 for z in (0,1,2):
  for a in range(2,d-1):
   b=d-a
   for za in range(z+1):
    zb=z-za
    if za>=a or zb>=b:continue
    A,B=front(a,za,budget),front(b,zb,budget)
    combos=[(x[0]*y[0],x,y) for x in A for y in B if x[3]+y[3]<=budget]
    if not combos:continue
    best=max(combos)
    good=[(n,x,y) for n,x,y in combos if n>=target]
    cheap=min(good,key=lambda v:(v[1][3]+v[2][3],-v[0])) if good else None
    rows.append(dict(r=r,split=[a,b],zeros=[za,zb],budget=budget,target=target,best=best,cheap=cheap,feasible=len(good),pairs=len(combos)))
print(json.dumps(rows,indent=2))
