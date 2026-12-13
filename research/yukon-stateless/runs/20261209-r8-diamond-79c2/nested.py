from itertools import product
from math import comb,log2
# A graph is a sequence of blocks. None = ordinary hash edge;
# tuple of graphs = split (one hash), independent branches, join (one hash).
def width(block):return 1 if block is None else 2+sum(cost(g) for g in block)
def cost(g):return sum(map(width,g))
def intervals(g):
    b=0
    for block in reversed(g):
        yield b,block
        b+=width(block)
def cuts(g):
    yield (0,),('boundary',0)
    for b,block in intervals(g):
        yield (b+width(block),),('boundary',b+width(block))
        if block is not None:
            for xs in product(*(list(cuts(x)) for x in block)):
                v=tuple(t for a,_ in xs for t in a)
                yield (v[0]+b+1,)+v[1:],('fork',b,tuple(label for _,label in xs))
def decode(g,v):
    r=v[0]
    assert 0<=r<=cost(g)
    for b,block in intervals(g):
        if b<r<b+width(block):
            assert block is not None
            v=(r-b-1,)+v[1:]
            labels=[]
            for branch in block:
                label,v=decode(branch,v);labels.append(label)
            return ('fork',b,tuple(labels)),v
    return ('boundary',r),v[1:]
E=(None,); F=((E,E),); G=(None,(E,F),None); J=(((),G,E),None,(F,()))
shapes=[(),E,E*2,F,F+F,G,J]
checks=0; forest_checks=0
for g in shapes:
    seen=set()
    for v,l in cuts(g):
        assert v not in seen;seen.add(v)
        assert decode(g,v)==(l,())
        checks+=1
for a,b in product(shapes,repeat=2):
    words=list(product(cuts(a),cuts(b)))
    W=max(len(x[0])+len(y[0]) for x,y in words)
    seen=set()
    for (x,l),(y,m) in words:
        v=x+y+(0,)*(W-len(x)-len(y))
        assert v not in seen;seen.add(v)
        L,left=decode(a,v);M,left=decode(b,left)
        assert (L,M)==(l,m) and not any(left)
        forest_checks+=1
print('nested local cuts',checks,'padded forest cuts',forest_checks)
K0=3307506442500997944281898101581310
K1=3930526883419144316374457391066171
for w,v,K in [(21,399,K0),(20,399,K0),(20,444,K1),(19,444,K1)]:
    n=comb(v+w-1,w-1); r=next(r for r in range(1000) if comb(r+w-1,w-1)>=K)
    print('bound W V N log2 necessary rank',w,v,n,log2(n),r)
assert comb(465,21)<2**128
