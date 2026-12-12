# R79: exact weighted old middle kernel on initial XOR forget times;
# compose the seven-level DAG transfer into each three-round window.
import json
from fractions import Fraction
from pathlib import Path
from math import log2
WT=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7]
W=[(a,b,9-a-b) for a in range(9) for b in range(9) if 0<=9-a-b<=6]
assert len(W)==len(WT)==47 and sum(WT)==255
D=255**3*64
cl=lambda t: (t+2)//3
wt=lambda t: 1 if t==0 else 2**(t-1)
def step(t,x): return max(0,t-3) if x==0 else 9-((x&-x).bit_length()-1)
def meet(a,b,x):
    m=0
    for h in range(3):
        if x&(1<<(2-h)):
            m|=1<<h;break
        if b[h]>=a[h]:m|=1<<h
    return m
T=[[[[0]*8 for _ in range(8)] for _ in range(8)] for _ in range(8)]
for a,wa in zip(W,WT):
    P=[[0]*8 for _ in range(8)]
    for x in range(8):
        for b,wb in zip(W,WT):P[x][meet(a,b,x)]+=wb
    for x in range(8):
        for y in range(8):
            for m,u in enumerate(P[x]):
                for n,v in enumerate(P[y]):T[x][y][m][n]+=wa*u*v
assert all(sum(map(sum,T[x][y]))==255**3 for x in range(8) for y in range(8))
M=[[0]*100 for _ in range(100)]
for a in range(10):
    for b in range(10):
        for x in range(8):
            for y in range(8):
                u,v=step(a,x),step(b,y)
                if a and b and u and v:continue
                leaves=((1<<x) if a<=3 else 0)|((1<<y) if b<=3 else 0)
                child=(1 if leaves&240==240 else 0)|(2 if leaves&12==12 else 0)|(4 if leaves&2==2 else 0)
                M[10*a+b][10*u+v]+=sum(T[x][y][i][j] for i in range(8) for j in range(8) if ((i if a==0 else 0)|(j if b==0 else 0)|child)==7)
# Coarse aggregation must agree for every fine row in each class.
C=[None]*16
for a in range(10):
    for b in range(10):
        row=[0]*16
        for u in range(10):
            for v in range(10):row[4*cl(u)+cl(v)]+=M[10*a+b][10*u+v]
        i=4*cl(a)+cl(b)
        if C[i] is None:C[i]=row
        else:assert C[i]==row

def mul(v,m):return [sum(x*r[j] for x,r in zip(v,m) if x and r[j]) for j in range(len(m[0]))]
start=[wt(a)*wt(b) for a in range(10) for b in range(10)]
pre=[start]
for _ in range(12):pre.append(mul(pre[-1],M))
assert sum(pre[3])==312265047295274518518266 # independent V8 calculation
lines=Path('transfer.txt').read_text().splitlines(); E=int(lines[0].split()[1]); G=[[0]*16 for _ in range(100)]
for line in lines[1:]:
    _,a,b,*counts=line.split();G[10*int(a)+int(b)]=list(map(int,counts))
assert sum(mul(start,G))==3508448825611681491 # direct screen cross-check
base=Fraction(sum(pre[12]),512**2*D**12)
results=[]
for p in range(10):
    v=mul(pre[p],G);den=512**2*D**p*E
    for _ in range(9-p):v=mul(v,C);den*=D
    x=Fraction(sum(v),den);ratio=x/base
    results.append({'old_rounds_before':p,'old_rounds_after':9-p,'ratio_num':str(ratio.numerator),'ratio_den':str(ratio.denominator),'ratio':float(ratio),'penalty_bits':log2(float(ratio))})
# Exact rank-space preserving map: old 9 bits and 255^3 ranks -> 7 route bits and 4*255^3 ranks.
N=834031; R=4*255**3; mx=(R+N-1)//N; inflate=Fraction(mx*N,R)
print(json.dumps({'old_3':{'num':str(sum(pre[3])),'den':str(512**2*D**3)},'new_3':{'num':str(sum(mul(start,G))),'den':str(512**2*E)},'old_12_log2':log2(float(base)),'insertion_profiles':results,'rank_map':{'new_rank_slots':R,'N':N,'min_multiplicity':R//N,'max_multiplicity':mx,'max_relative_mass':float(inflate),'q2_inflation_upper':float(inflate**3),'q6_inflation_upper':float(inflate**7)},'lumpability_checks':100},indent=2))
