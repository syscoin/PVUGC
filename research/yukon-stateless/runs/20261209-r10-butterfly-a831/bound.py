from butterfly import exactpoly
import math,json
from functools import lru_cache
@lru_cache(None)
def B(T,w,V):
    if w==0:return 1
    if T<0:return 0
    c,r=divmod(T,w);v=min(V,T//2)
    return exactpoly(tuple([c]*(w-r)+[c+1]*r),v)[v]
def bound(T,V,W,target):
    records=[]
    # (2+4y+y^2)^m gives counts by excess width; rank offsets ignored.
    p=[1]
    for m in range(1,W//2+1):
        q=[0]*(len(p)+2)
        for i,x in enumerate(p):
            for j,y in enumerate([2,4,1]):q[i+j]+=x*y
        p=q
        for b in range(0,W-2*m+1):
            terms=[(b+2*m+i,n) for i,n in enumerate(p) if b+2*m+i<=W]
            val=sum(n*B(T-4*m,w,V) for w,n in terms)
            records.append(dict(m=m,b=b,bits=math.log2(val),excluded=val<target,bound=str(val)))
    return dict(T=T,V=V,W=W,target=str(target),target_bits=math.log2(target),total=len(records),excluded=sum(x['excluded'] for x in records),by_m=[(m,sum(x['excluded'] for x in records if x['m']==m),sum(x['m']==m for x in records),max(x['bits'] for x in records if x['m']==m)) for m in range(1,W//2+1)],records=records)
if __name__=='__main__':
    out=[bound(950,399,21,3307506442500997944281898101581310),bound(1134,444,20,3930526883419144316374457391066171)]
    open('bounds.json','w').write(json.dumps(out,indent=2)+'\n')
    for d in out:print({k:v for k,v in d.items() if k!='records'})
