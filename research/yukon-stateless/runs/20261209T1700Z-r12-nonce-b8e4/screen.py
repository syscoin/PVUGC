from fractions import Fraction as F
from math import isqrt, log2
from collections import Counter
# 416 WOTS leaves, 320 deepest; 208 nonce tips.
# Fixed topology: 160 deep tips at depth 8, 48 shallow at depth 7.
def shape(d=0,i=0):
    if d==8 or (d==7 and i>=80): return (2 if d==8 else 0, [])
    a,x=shape(d+1,2*i); b,y=shape(d+1,2*i+1)
    tipchildren=(d==7 or (d==6 and 2*i>=80))
    return a+b,x+y+[(a+b,not tipchildren)]
w,groups=shape(); assert w==320 and len(groups)==207
# q=0..n-1, all terms nonnegative; union over adaptive cross-pair comparisons
D=2**128
def sumprod(n):
    m=n//2
    return m*(m-1)*(4*m+1)//6+(m*m if n%2 else 0)
def cost(b):
    M=2**b; n=isqrt(4*M)
    if n*n<4*M:n+=1
    return F(n*(D-1),D)-F(sumprod(n),M)
assert all(sumprod(n)==sum(q*q//4 for q in range(n)) for n in range(200))
for b in range(15):
    M=2**b
    assert cost(b)==sum(max(F(0),F(D-1,D)-F(q*q//4,M)) for q in range(2*isqrt(M)+4))
# exact dual upper for max weighted matching bits. Unmatched groups have b=0.
# use floor(1024 cost) to allow conservative integer budgets.
opts=[(b,int(1024*cost(b))) for b in range(30)]
assert opts[-1][1]>10360*1024
counts=Counter(groups)
for budget in [9528,9944,10360]:
    best=None
    for u in range(1,4097): # multiplier u/1024 on (unscaled) group cost
        # objective scaled by 1024^2
        obj=u*budget*1024
        picks=[]
        for (w,match),n in counts.items():
            s,b,c=max((w*b*1024**2-u*c,b,c) for b,c in (opts if match else opts[:1]))
            obj+=n*s; picks.append((w,match,n,b,c))
        if best is None or obj<best[0]:best=(obj,u,picks)
    v=F(best[0],1024**2*320)
    print('budget',budget,'bound',v,float(v),'gain above 48',float(v-48),'u',best[1],'picks',best[2])
print('groups',counts)
# A stronger tail bound for equality matching. On a path of q misses,
# sum of conditional hazards <= q^2/(4M), each hazard <= q/M.
# By concavity of log(1-x), product of miss probabilities >=
# (1-q/M)^ceil(q/4), for q<M. Pad any stopped algorithm with fresh draws.
# Fixed-point downward rounding makes evaluation rigorous.
P=2**40
def powlo(a,n):
    v=P
    while n:
        if n&1:v=v*a//P
        a=a*a//P;n//=2
    return v
def cost2(b):
    M=2**b; stride=max(1,isqrt(M)//128); end=min(M-1,5*isqrt(M)); prev=0
    # q=0 exactly; subtract one scaled unit per q to cover delta
    tot=P-1
    while prev<end:
        q=min(end,prev+stride)
        p=powlo((M-q)*P//M,(q+3)//4)
        union=max(0,P-(q*q//4)*P//M-1) # M<=2**40
        tot+=(q-prev)*max(union,p-1,0)
        prev=q
    return max(cost(b),F(tot,P))
opts2=[(b,int(1024*cost2(b))) for b in range(30)]
print('stronger cost examples',[(b,float(cost(b)),float(cost2(b))) for b in (0,1,4,7,10,15,19,24)])
for budget in [9528,9944,10360]:
    best=None
    for u in range(1,4097):
        obj=u*budget*1024
        picks=[]
        for (w,match),n in counts.items():
            s,b,c=max((w*b*1024**2-u*c,b,c) for b,c in (opts2 if match else opts2[:1]))
            obj+=n*s; picks.append((w,match,n,b,c))
        if best is None or obj<best[0]:best=(obj,u,picks)
    v=F(best[0],1024**2*320)
    print('stronger budget',budget,'bound',v,float(v),'gain above 48',float(v-48),'u',best[1],'picks',best[2])
# finite tip nonce cap: Jensen lower no-match probability (1-1/M)^(nL*nR).
for cap in [14,127,128]:
    feasible=[]
    for b in range(1,12):
        M=2**b
        if (M-1)**(cap*cap)*D <= M**(cap*cap): feasible.append(b)
    print('nonce cap',cap,'maximum necessary match bits',max(feasible,default=0))
# Permit previously unmatched tip-pair nodes to match too; uniform nonce cap.
# Find minimum cap satisfying the necessary Jensen tail inequality.
from math import prod
thresholds={0:1}
for b in range(1,9):
    M=2**b; lo,hi=1,129
    while lo<hi:
        mid=(lo+hi)//2
        if (M-1)**(mid*mid)*D <= M**(mid*mid):hi=mid
        else:lo=mid+1
    thresholds[b]=lo
print('nonce thresholds',thresholds)
fixed=120*133+4125+3+4*104+80+88+128-121*17
rad=prod([623523,1,1,1,11,11,11,14,45,2128,194,164,194,164,4,512,155])*140**151
# Only integer matching bits can be recovered along a deep path. Grant ideal
# repacking of original fixed envelope, and exact radix scaling for nonce.
def dual(budget,tip_max):
    best=None
    for u in range(1,4097):
        obj=u*budget*1024
        for (w,match),n in counts.items():
            obj+=n*max(w*b*1024**2-u*c for b,c in (opts2 if match else opts2[:tip_max+1]))
        if best is None or obj<best[0]:best=(obj,u)
    return F(best[0],1024**2*320),best[1]
for budget in (9944,10360):
    for b,cap in thresholds.items():
        if cap>127:continue
        v,u=dual(budget,b)
        gain=int(v)-48
        # for each cap tier, use its smallest cap, optimistic wire scale
        n=2**fixed*(rad//14)*cap*140*2**120
        minbytes=(( (n-1).bit_length() - gain)+7)//8
        print('variable nonce',budget,b,cap,'bound',float(v),'gain',gain,'min extra Merkle bytes',minbytes,'u',u)
# With unchanged tip rules and nonce cap 14, check exact integer exclusion.
for budget in (9944,10360):
    v,u=dual(budget,0);gain=int(v)-48
    assert (2**fixed*rad*140*2**120) > 2**(8*2499+gain)
    print('fixed nonce+rules exclusion',budget,'gain',gain,'minimum bytes',((2**fixed*rad*140*2**120-1).bit_length()-gain+7)//8)
# Original leaf-work budget without overlap (WOTS and nonce domains distinct).
# A cap of 1 has no choice at ANY node, so positive matching bits are impossible.
# For all other caps, check smallest cap in each necessary tier, 2..127.
for b,cap in thresholds.items():
    cap=max(cap,2)
    if cap>127:continue
    v,u=dual(9528,b);gain=int(v)-48
    n=2**fixed*(rad//14)*cap*140*2**120
    assert n>2**(8*2499+gain)
    print('old no overlap',b,cap,'bound',float(v),'gain',gain,'minimum bytes',((n-1).bit_length()-gain+7)//8)
# All old reference path flags use all 4125 low-stream bits.
bs=[[6,8,8,6,6,5,4],[6,8,8,6,5,4,4,4],[5,8,8,6,6,4,4],[19,7,6,5,4,3,4],[19,8,10,4,4]]
for s1 in (0,1):
    for s3 in (0,1):
        h=[9,10-s1,9,9-s3];u=4+s1+s3
        f=sum(120-(0 if k==0 else bs[4][u-k-1]) for k in range(u))
        lengths=[sum(120-(0 if j==1 else bs[l][h[l]-j-1]) for j in range(1,h[l]-(l==3))) for l in range(4)]
        assert sum(lengths)+f==4125
print('stream flags 4/4 match')
