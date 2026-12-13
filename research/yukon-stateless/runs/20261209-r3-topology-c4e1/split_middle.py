from local_cover import count, words
from math import log2
from itertools import product
D={}
for line in open('split-counts.txt'):
    g,s,k=line.split();D[g,int(s)]=int(k)
A=words([6]*26,97); B=words([6]*3+[20],38)
mid=count([6]*23,[6]*3,97)
for b in range(8,20):
    rows=[]
    for a in range(98):
        for c in range(39):
            if a+c>97:continue
            n=A[a]*B[c];k=D['A',a]*D['B',c]
            if not n:continue
            if (k<<127)>n**3*(138600<<(70+2*b)):continue
            if (1<<127)>n*(138600<<(35+b)):continue
            if (mid[a][1]<<127)>A[a]**3*B[c]*(138600<<(47+b)):continue
            rows.append((log2(n)+29+b,a,c,a+c,3*log2(n)-log2(k)+70+2*b+log2(138600),3*log2(A[a])-log2(mid[a][1])+log2(B[c])+47+b+log2(138600)))
    print('b',b,'passes',len(rows),'best',max(rows) if rows else None)
    if rows:break
for a,c in [(68,16),(78,19)]:
    print('split',a,c,'base middle exponent',3*log2(A[a])-log2(mid[a][1])+log2(B[c])+47+log2(138600))
