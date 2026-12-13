from local_cover import words
from itertools import product
from math import log2
D={}
for line in open('split-counts.txt'):
    g,s,k=line.split();D[g,int(s)]=int(k)
for s in range(7):
    a=[x for x in product(range(3),repeat=3) if sum(x)==s]
    assert D['T',s]==sum(all(t<=max(x,y) for t,x,y in zip(c,u,v)) for c,u,v in product(a,repeat=3))
print('tiny max-count crosscheck passed all 7 sums')
A=words([6]*26,97); B=words([6]*3+[20],38)
# Fixed group sums: split cover is exactly 1/N because dominance with
# equal sums forces equality on each group's assigned history.
for b in range(12):
    rows=[]
    for a in range(98):
        for c in range(39):
            s=a+c
            if s>97:continue
            n=A[a]*B[c];k=D['A',a]*D['B',c]
            if not n:continue
            # same-full-route term, local bottom substitution top-only term,
            # exact repeat term; all old fixed-pair planning screens only.
            if (k<<127)>n**3*(138600<<(70+2*b)):continue
            if (1<<127)>n*(138600<<(47+b)):continue
            if (1<<127)>n*(138600<<(35+b)):continue
            rows.append((log2(n)+29+b,a,c,s,3*log2(n)-log2(k)+70+2*b+log2(138600),log2(n)+47+b+log2(138600)))
    print('b',b,'passes',len(rows),'best',max(rows) if rows else None)
