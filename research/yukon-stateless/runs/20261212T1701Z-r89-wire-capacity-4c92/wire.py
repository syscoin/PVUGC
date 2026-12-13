#!/usr/bin/env python3
import math,json
T=1<<128;M=135<<120;h=108098
rads=[1]*4+[10,9,10,12,422,524,91,79,91,79,8,1,143]+[135]*168
p=math.prod(rads);fixed=2599*8
ceildiv=lambda a,b:-(-a//b)
caps=[ceildiv(M,5*2**19*h)]+[ceildiv(135*2**119,t) for t in (48784,56181,48784,56181)]
other=p//(524*91**2*79**2)*math.prod(caps[1:])
base=1<<(fixed-496)
def card(r):return base*other*ceildiv(M,r*2**19*h)
def nbytes(n):return ((n-1).bit_length()+7)//8
lo,hi=1,4096
while lo<hi:
 m=(lo+hi)//2
 if nbytes(card(m))<=2755:hi=m
 else:lo=m+1
r=lo;cn=2**59+135;cd=135*2**179
print(json.dumps(dict(tail_bits=math.log2(p),tail_bytes=nbytes(p),rectangular_bits=fixed+math.log2(p),exact_carry_bits=math.log2(card(5)),exact_carry_bytes=nbytes(card(5)),min_residue_for_one_byte=r,min_root_stages_same_local_bill=ceildiv(r*cd,cn*T),root_profiles=[dict(residue=i,bits=math.log2(card(i)),bytes=nbytes(card(i))) for i in (5,7,9,11,31,60,r-1,r)]),indent=2))
