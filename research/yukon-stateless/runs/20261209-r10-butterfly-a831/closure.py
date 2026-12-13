import itertools, math, json

def test(u,v):
    edges=[];n=4;src=-1;sink=-2
    def chain(a,b,k):
        nonlocal n
        for i in range(k):edges.append((a,n));a=n;n+=1
        edges.append((a,b))
    for i in [0,1]:chain(src,i,u)
    for i in [0,1]:
        for j in [2,3]:chain(i,j,v)
    for j in [2,3]:chain(j,sink,u)
    masks={}
    for mask in range(1<<n):
        def done(x):return x==src or (x>=0 and bool(mask>>x&1))
        if any(not done(a) and done(b) for a,b in edges):continue
        masks[mask]=frozenset(i for i,(a,b) in enumerate(edges) if done(a) and not done(b))
    checks=0;overwidth=0
    for a,b in itertools.product(masks,repeat=2):
        assert (a&b) in masks
        assert masks[a&b]<=masks[a]|masks[b]
        checks+=1
        overwidth+=len(masks[a&b])>max(len(masks[a]),len(masks[b]))
    rows=[]
    for w in (2,3,4):
        byrank={}
        for a,s in masks.items():
            if len(s)<=w:byrank.setdefault(n-a.bit_count(),[]).append(a)
        r,C=max(byrank.items(),key=lambda x:len(x[1]));k=len(C)
        covered=sum((a&b)&z==(a&b) for a,b,z in itertools.product(C,repeat=3))
        # compare pair coverage with trivial repeat of either prior cut
        rows.append(dict(W=w,rank=r,cuts=k,pair_coverage_numerator=covered,denominator=k**3,trivial_repeat=2*k*k-k,nontrivial=covered-(2*k*k-k)))
    return dict(u=u,v=v,ideals=len(masks),pair_checks=checks,overwidth=overwidth,rows=rows)
if __name__=='__main__':
    out=[test(u,v) for u,v in itertools.product(range(3),repeat=2)]
    open('closure.json','w').write(json.dumps(out,indent=2)+'\n')
    print('pair checks',sum(x['pair_checks'] for x in out),'overwidth',sum(x['overwidth'] for x in out),'nontrivial',sum(r['nontrivial'] for x in out for r in x['rows']));print(out[-1])
