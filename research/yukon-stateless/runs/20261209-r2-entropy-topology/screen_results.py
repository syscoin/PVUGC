from math import log2
from itertools import product
from subprocess import check_call,check_output
from tempfile import TemporaryDirectory
from pathlib import Path
# Independent brute-force tiny tests for the multi-sum recurrence.
with TemporaryDirectory() as temp:
    for n,c,g,E in [(1,0,2,1),(1,3,2,3),(2,2,3,4),(3,2,2,3),(4,2,1,4),(5,2,1,6)]:
        exe=str(Path(temp)/'counter')
        check_call(['g++','-O2','-std=c++20',f'-DMAXSUM={E}',f'-DPOSCOUNT={n}',f'-DDIGITCAP={c}',f'-DGDCAP={g}','all_sums.cpp','-o',exe])
        counts=dict(tuple(map(int,l.split())) for l in check_output([exe],text=True).splitlines())
        for s in range(E+1):
            code=[w for w in product(*([range(c+1)]*n+[range(g+1)])) if sum(w)==s]
            assert counts[s]==sum(all(t<=max(a,b) for t,a,b in zip(z,x,y)) for z,x,y in product(code,repeat=3))
        print('tiny all-sums check',n,c,g,E,'passed')
N=[1]+[0]*97
for c in [6]*29+[20]:N=[sum(N[max(0,i-c):i+1]) for i in range(98)]
counts=dict(tuple(map(int,l.split())) for l in open('all_sums.txt'))
assert len(counts)==98
assert counts[97]==6512898590278104696019098311759935714885936106183798980434984528097
assert N[97]==2153352741026347952556871
print('reproduced central count',counts[97],N[97])
for b in range(12):
    R=2**(35+b);carry=138600
    good=[s for s,k in counts.items() if N[s]*R*carry>=2**127 and k*2**127<=N[s]**3*R**2*carry]
    if good:
        s=max(good,key=lambda s:N[s]);k=counts[s];n=N[s]
        print('labels',b,'passing sums',min(good),max(good),'number',len(good),'max raw code bits',29+b+log2(n),'repeat exponent',log2(n*R*carry),'pair exponent',log2(n**3*R**2*carry)-log2(k))
    else:print('labels',b,'no passing sum')
    if b<8:assert not good
print('No-label best repeat-pass pair exponent:',max(3*log2(N[s])-log2(k)+70+log2(138600) for s,k in counts.items() if N[s]*2**35*138600>=2**127))
