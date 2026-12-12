"""Integer combinatorial preflight for a one-guard-per-pair FTS.
Counts encodings and honest-work estimates. Does not implement signing.
"""
from math import comb, prod, log2
from functools import lru_cache
from collections import defaultdict
@lru_cache(None)
def upol(n,c):
    a=[1]
    for _ in range(n):
        a2=[]; sm=0
        for j in range(len(a)+c):
            if j<len(a): sm+=a[j]
            if j-c-1>=0: sm-=a[j-c-1]
            a2.append(sm)
        a=a2
    return tuple(a)
def card(n,c,h,g,E):
    a=upol(n-h,c); rem=E-h*c
    if rem<0:return 0
    return comb(n,h)*sum(a[max(0,rem-g):rem+1])
def build(shape,c,g,U):
    total=0
    for i,d in enumerate(shape):
        f=1<<d
        O=U if i==0 else min(512,U<<shape[0]) if i==1 else 512
        total+=O*((f-1)*c + f-2 + (f*(g+1)//1 if i==len(shape)-1 else f))
    return total
def simple_salt(T,carry=138600):
    # Require carry as in old top authentication. Independent idealized draw,
    # assumes full-width unranking via integer rejection, no extra filtering.
    return T//carry
def main():
    fixedbits=120*133+4125+3+4*104+80+88+128
    broad=prod([623523,11,11,11,14,45,2128,194,164,194,164,4,512,155])
    budget0=1732+1+4
    for n in (28,29):
        removed=46-n
        kb=fixedbits-121*removed
        R=broad*140**(168-removed)
        bytes_=(kb+(R-1).bit_length()+7)//8
        cap=bytes_*4121//5024
        maxE=cap-budget0-(n-1)
        shape={28:[4,3,3,3,3,3,3,3,3],29:[4,4,3,3,3,3,3,3,3]}[n]
        print('layout',n,bytes_,cap,maxE,shape)
        rows=[]
        for c in range(4,25):
            for h in range(4,n//2+1):
                for g in (6,8,12,16,20):
                    cost=build(shape,c,g,64)
                    for E in range(max(0,maxE-10),maxE+1):
                        a=card(n,c,h,g,E)
                        if a:
                            rows.append((log2(a),a,c,h,g,E,cost))
        for h_ in (4,5,6,7,8,9,10,11):
            r=max((x for x in rows if x[3]==h_ and x[-1]<1_000_000),default=None)
            if r: print('best at guarded visits',h_,r,'route bits',log2(comb(n,h_)))
        print('12 best', sorted((x for x in rows if x[-1]<1_000_000),reverse=True)[:12])
if __name__=='__main__':
    main()

def coeff(ranges,s):
    if s<0:return 0
    a=[1]+[0]*s
    for lo,hi in ranges:
        sm=0; b=[]
        for j in range(s+1):
            if j>=lo: sm+=a[j-lo]
            if j>hi: sm-=a[j-hi-1]
            b.append(sm)
        a=b
    return a[-1]

@lru_cache(None)
def conv(m,u,n,v,S):
    a=upol(m,u); b=upol(n,v)
    return tuple(sum(a[i]*b[j-i] for i in range(max(0,j-len(b)+1),min(j+1,len(a)))) for j in range(S+1))
def range_sum(a,Z,width):
    return sum(a[max(0,Z-width):Z+1]) if Z>=0 else 0
def structural_case(n,c,h,g,E):
    d=n-h
    S=E-h*c
    total=range_sum(upol(d,c),S,g)
    best=None
    for t in range(1,c):
        target_poly=upol(d,t)
        for depth in range(1,d):
            B=d-depth
            rpoly=conv(depth,c,B,c-t,S)
            right=range_sum(rpoly,S-t*B,g)
            if not right:
                continue
            lpoly=conv(depth,c-t,B,c,S)
            for tguard in range(1,g+1):
                target=range_sum(target_poly,S,tguard)
                left=range_sum(lpoly,S-t*depth-tguard,g-tguard)
                if target and left:
                    x=(target*left*right,t,depth,tguard,target,left,right,total)
                    best=max(best,x) if best else x
    return (log2(best[0])-3*log2(total),)+best[1:] if best else None
if __name__=='__main__':
    from sys import argv
    if '--subset' in argv:
        for k in [(29,22,4,20,277),(29,20,5,20,277),(29,19,6,20,277),(29,18,7,20,277),(29,17,8,20,277),(28,21,4,20,265)]:
            s=structural_case(*k)
            print(k,s, 'with two same routes inc two 16-way top starts',(-2*(log2(comb(k[0],k[2]))+4)+s[0]) if s else None,flush=True)
