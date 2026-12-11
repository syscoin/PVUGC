from itertools import product
from pathlib import Path
from subprocess import check_call,check_output
from tempfile import TemporaryDirectory
with TemporaryDirectory() as temp:
    for n,c,g,E in [(1,0,2,1),(1,3,2,3),(2,2,3,4),(3,2,2,3),(4,2,1,4),(5,2,1,6)]:
        enc=[x for x in product(*([range(c+1)]*n+[range(g+1)])) if sum(x)==E]
        exact=sum(all(v<=max(a,b) for v,a,b in zip(t,l,r)) for t,l,r in product(enc,repeat=3))
        bin=str(Path(temp)/'joint')
        check_call(['c++','-O2','-std=c++20',f'-DTARGETSUM={E}',f'-DPOSCOUNT={n}',f'-DDIGITCAP={c}',f'-DGDCAP={g}','joint.cpp','-o',bin])
        assert int(check_output([bin]))==exact
        print((n,c,g,E),'codewords',len(enc),'covered triples',exact,flush=True)
