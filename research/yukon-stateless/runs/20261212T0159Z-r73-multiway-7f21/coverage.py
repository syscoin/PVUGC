import numpy as np
import itertools as it
import json
from math import prod

def words(caps,total):
    return np.array([w for w in it.product(*(range(c+1) for c in caps)) if sum(w)==total],dtype=np.int8)

def evaluate(book,w,arity):
    d=sum(a-1 for a in arity); M=1<<d; full=M-1; R=prod(arity); W=int(sum(w)); D=W*R
    cases=[]; off=0
    for l,a in enumerate(arity):
        suffix=prod(arity[l+1:])
        for j in range(1,a):
            pairs=[(k,k) for k in range(off)]+[(off+k-1,off+(k if k<j else k-1)) for k in range(1,a) if k!=j]
            cases.append((pairs,1<<(off+j-1),suffix))
        off+=a-1
    cases.append(([(k,k) for k in range(d)],0,1))
    assert sum(mult for _,_,mult in cases)==R
    ans=[0]*6; sign=[(-1)**s.bit_count() for s in range(M)]
    for i,target in enumerate(book):
        h=np.zeros(M,dtype=np.int64)
        for pairs,force,mult in cases:
            mask=np.full(len(book),force,dtype=np.int32)
            for k,l in pairs: mask|=(book[:,l]>=target[k]).astype(np.int32)<<k
            h+=np.bincount(full^mask,weights=w,minlength=M).astype(np.int64)*mult
        for k in range(d):
            for s in range(M):
                if not s&(1<<k):h[s]+=h[s|(1<<k)]
        assert h[0]==D
        for s in range(M):
            v=int(w[i])*sign[s]; p=1
            for q in range(6):p*=int(h[s]);ans[q]+=v*p
    return dict(arity=arity,words=len(book),routes=R,comparisons=len(book)**2*len(cases),prob=[dict(n=str(n),d=str(W*D**(i+1))) for i,n in enumerate(ans)])

def brute(book,arity,q):
    d=sum(a-1 for a in arity); full=(1<<d)-1; n=0
    routes=list(it.product(*(range(a) for a in arity)))
    for target in book:
        opts=[]
        for source in book:
            for route in routes:
                mask=off=0
                for a,s in zip(arity,route):
                    sl=[k for k in range(a) if k!=s]
                    for k in range(1,a):
                        if k==s or source[off+sl.index(k)]>=target[off+k-1]:mask|=1<<(off+k-1)
                    if s:break
                    off+=a-1
                opts.append(mask)
        for seq in it.product(opts,repeat=q):
            m=0
            for v in seq:m|=v
            n+=m==full
    return n

def main():
    tiny=0
    for a in [[3],[4],[2,3],[3,2],[2,2],[3,3]]:
        for e in [0,1]:
            b=words([1]*sum(x-1 for x in a),e);v=evaluate(b,np.ones(len(b),dtype=np.int64),a)
            for q in [1,2,3]:
                assert brute(b,a,q)==int(v['prob'][q-1]['n']);tiny+=1
    old=words([8,8,6],9);wt=np.array([5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7]);ob=np.array([list(x)+list(y) for x in old for y in old]);ow=np.outer(wt,wt).flatten();base=evaluate(ob,ow,[2]*6)
    profiles=[]
    for a,c,e in [([2]*5,[7]*5,15),([3,2,2,2],[7]*5,16),([2,3,2,2],[7]*5,16),([2,2,3,2],[7]*5,16),([2,2,2,3],[7]*5,16),([4,2,2],[7]*5,16),([2,2,4],[7]*5,16),([2,3,3],[8,7,7,7,7],16),([3,3,2],[7,7,7,7,8],16),([3,4],[7]*5,16)]:
        b=words(c,e);v=evaluate(b,np.ones(len(b),dtype=np.int64),a);v.update(caps=c,total=e,capacity=v['words']*v['routes'],ratios=[int(x['n'])*int(y['d'])/(int(x['d'])*int(y['n'])) for x,y in zip(v['prob'],base['prob'])]);profiles.append(v)
    print(json.dumps(dict(tiny=tiny,base=base,profiles=profiles),indent=2))
if __name__=='__main__':main()
