from collections import defaultdict
from itertools import product
from math import log2
import json
WTS=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7]
WORDS=[w for w in product(range(9),range(9),range(7)) if sum(w)==9]
assert len(WORDS)==len(WTS)==47 and sum(WTS)==255
BOOK=list(zip(WORDS,WTS)); B=(0xf0,0x0c,0x02)
def nxt(c,x,W): return (0,0,1,2)[c] if x==0 else (2 if x%(W//64)==0 else 3)
def meet(t,v,x): return sum(1<<j for j in range(3) if x>>(3-j)==0 and (x>>(2-j)!=0 or t[j]<=v[j]))
def conv(p,l):
    z=defaultdict(int)
    for k,a in p.items():
        for c,b in enumerate(l):
            if b:z[k+(1<<(3*c))]+=a*b
    return z
def decode(k):return tuple((k>>(3*c))&7 for c in range(4))
def kernels(W,states,book=BOOK):
    # for q<=6, no same-owner disclosure implies all 8 children must open,
    # which is impossible. Hence these states have identically zero kernel.
    assert all(c[0]>0 and sum(c)<=6 for c in states)
    total={c:defaultdict(int) for c in states};R=sum(w for _,w in book)
    for t,wt in book:
        masks=[[(meet(t,v,x),w) for v,w in book] for x in range(8)]
        allowed=[[sum(w for m,w in masks[x] if not m&lev) for x in range(8)] for lev in range(8)]
        for T in range(0,256,2):
            levels=sum(1<<j for j,b in enumerate(B) if b&T);a=(-1)**T.bit_count()*wt
            lin=[[0]*4 for _ in range(4)]
            for c,x in product(range(4),range(8)):
                if c<=1 and T>>x&1:continue
                lin[c][nxt(c,x,W)]+=R if c else allowed[levels][x]
            # reuse polynomial products among starting states
            cache={(0,0,0,0):{0:1}}
            def get(c):
                if c not in cache:
                    j=next(j for j,n in enumerate(c) if n);p=list(c);p[j]-=1
                    cache[c]=conv(get(tuple(p)),lin[j])
                return cache[c]
            for c in states:
                for k,v in get(c).items():total[c][k]+=a*v
    assert all(v>=0 for p in total.values() for v in p.values())
    return {c:{decode(k):v for k,v in p.items() if v} for c,p in total.items()}
def brute(W,counts,book):
    out=defaultdict(int);cs=[c for c,n in enumerate(counts) for _ in range(n)]
    pool=[(x,v,w) for x in range(8) for v,w in book]
    for t,wt in book:
        for vals in product(pool,repeat=len(cs)):
            E=L=0;ns=[0]*4;m=wt
            for c,(x,v,w) in zip(cs,vals):
                if c==0:E|=meet(t,v,x)
                if c<=1:L|=1<<x
                ns[nxt(c,x,W)]+=1;m*=w
            if (counts[0] or L&1) and all(E>>j&1 or L&b==b for j,b in enumerate(B)):out[tuple(ns)]+=m
    return dict(out)
def comp(q):return [(a,b,c,q-a-b-c) for a in range(q+1) for b in range(q-a+1) for c in range(q-a-b+1)]
def main():
    tests=0;bc=0
    tiny=[((0,1,2),1),((2,0,1),2),((1,2,0),3)]
    for W in (256,512):
        cl=lambda x:0 if x==0 else 1 if x%(W//8)==0 else 2 if x%(W//64)==0 else 3
        for o,x in product(range(W),range(8)):
            assert cl((8*o+x)%W)==nxt(cl(o),x,W);tests+=1
        cs=[c for q in (1,2,3) for c in comp(q)]
        k=kernels(W,[c for c in cs if c[0]],tiny)
        for c in cs:
            assert k.get(c,{})==brute(W,c,tiny),(W,c);bc+=1
    out={'class_checks':tests,'brute_checks':bc,'profiles':[],'middle_only':[]}
    states=[c for q in range(2,7) for c in comp(q) if c[0]]
    # all exact start-state kernels q=2..6
    for W in (256,512):
        ks=kernels(W,states)
        for c,k in ks.items():
            q=sum(c);den=255*(8*255)**q;n=sum(k.values());assert 0<=n<=den
            out['profiles'].append({'q':q,'width':W,'start':c,'numerator':str(n),'denominator':str(den),'next':{','.join(map(str,z)):str(v) for z,v in sorted(k.items())},'conditional_next_owner_mean':sum(z[0]*v for z,v in k.items())/n if n else None})
        # stationary uniform independent owners at start, then 12 consecutive covered rounds.
        # no claim this is the law after conditioning on early rounds of real scheme.
        for q in range(2,7):
            # class sizes [1,7,56,448] vs [1,7,56,192]? W/8 and W/64 ratio 8; class2=56; other W-64.
            # classes actually 1,7,56,W-64; uniform.
            p={(0,0,0,0):1}; sizes=[1,7,56,W-64]
            for _ in range(q):
                z=defaultdict(int)
                for c,v in p.items():
                    for i,s in enumerate(sizes):x=list(c);x[i]+=1;z[tuple(x)]+=v*s
                p=z
            den=W**q;hist=[]
            for j in range(12):
                z=defaultdict(int)
                for c,v in p.items():
                    for c2,k in ks.get(c,{}).items():z[c2]+=v*k
                p=z;den*=255*(8*255)**q;n=sum(p.values())
                hist.append({'r':j+1,'numerator':str(n),'denominator':str(den),'log2':log2(n)-log2(den),'conditional_next_owner_mean':sum(c[0]*v for c,v in p.items())/n})
            out['middle_only'].append({'q':q,'width':W,'rounds':hist});print(W,q,hist[-1]['log2'],flush=True)
    open('results.json','w').write(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':main()
