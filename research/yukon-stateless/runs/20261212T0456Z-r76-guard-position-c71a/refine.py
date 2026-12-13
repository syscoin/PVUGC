# Reuse exact capacity frontend, enumerate every balanced-cap pair in the 5+6 split.
from itertools import product
from math import prod
import sys

def words(caps):
 a=[1]
 for c in caps:
  b=[0]*(len(a)+c)
  for i,x in enumerate(a):
   for j in range(c+1):b[i+j]+=x
  a=b
 return a

def profiles(d,z,budget):
 for total in range(d-z,budget-d+1):
  c,n=divmod(total,d-z)
  caps=[c]*(d-z-n)+[c+1]*n+[0]*z
  for t,N in enumerate(words(caps)):
   cost=total+t+d
   if cost<=budget:yield N,caps,t,cost
A=list(profiles(5,0,123));B=list(profiles(6,1,123));seen=set()
for n,a,t,c in A:
 for m,b,u,e in B:
  if c+e<=123 and n*m>=2*47**4:
   p=(4,5,6,t,u,*a,*b)
   if p not in seen:print(*p);seen.add(p)
