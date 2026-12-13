"""CDF-grid dual bounds H(max)+lambda E[X]. Adapted from r2 entropy_bound.py.
All DP/log enclosures integer/rational. No Lean or signature implementation.
"""
from fractions import Fraction as F
from math import log2
import numpy as np
from correlated import rows,wire
M=512; K=4096; S=2**32; L=12

def ln_bounds(z):
    t=z; tot=F(0); zz=z*z
    for i in range(L):
        tot+=2*t/(2*i+1);t*=zz
    return tot,tot+2*t/((2*L+1)*(1-zz))
ln2lo,_=ln_bounds(F(1,3))
def ceil(x):return -(-x.numerator//x.denominator)
def entropy_up(j):
    if j==0 or j==K:return 0
    e=0;a=j
    while 2*a<=K:a*=2;e+=1
    _,hi=ln_bounds(F(K-a,K+a))
    return ceil(F(j*S,K)*(e+hi/ln2lo))
def h_upper(lo,hi,table):
    a=lo*K//(M*M);b=(hi*K+M*M-1)//(M*M)
    return np.where(b*10000<=3678*K,table[b],np.where(a*1000>=368*K,table[a],ceil(F(531*S,1000))))
def duals():
    table=np.array([entropy_up(j) for j in range(K+1)],dtype=np.int64)
    j=np.arange(M+1,dtype=np.int64);jl=j*j;ju=np.minimum(j+1,M)**2
    lo=np.maximum(0,jl[:,None]-ju[None,:]);hi=np.maximum(0,ju[:,None]-jl[None,:]);
    trans=h_upper(lo,hi,table); trans=np.where(j[None,:]<=j[:,None],trans,-2**60)
    first=h_upper(jl,ju,table);last=h_upper(M*M-ju,M*M-jl,table)
    ret={}
    for l in range(0,25):
        penalty=l*S*(M-j)//(8*M);assert l*S%(8*M)==0
        dp=first+penalty
        for q in range(2,21):
            ret[l,q]=int((dp+last).max());dp=(trans+dp[None,:]).max(axis=1)+penalty
    return ret

def main():
    D=duals();Flog=(138600**32).bit_length()*S//32
    print('grid',M,K,'lambda', '0..24/8','scale',S,'entries',len(D))
    print('r2 central comparison bound',min(29*D[l,7]+D[l,21-1]-(97-1)*l*S//8 for l in range(25))/S,'(not same guard alphabet as r2)')
    rs=list(rows());out=[]
    for h,c,g,s,N,Mx,v,A,E in rs:
        # g positive guard => shift by one, alphabet size g; total s-1.
        H=min(h*D[l,c+1]+D[l,g]-(s-1)*l*S//8 for l in range(25))
        # H <= log2 Mx, retain min of two upper bounds.
        H=min(H,(Mx**32).bit_length()*S//32)
        # exponent scale 2*S, with int64 capacity
        out.append((h,c,g,s,N,Mx,v,4*h*S+H,E,H))
    p=[next(r for r in out if r[:4]==t) for t in [(8,8,20,21),(10,7,20,23),(13,6,20,25)]]
    print('costed max entropy exponent upper',sum(r[7] for r in p)/(2*S)+Flog/S)
    opts={}
    for row in out:
        h,c,g,s,N,Mx,v,A,E,H=row
        key=h+1,v
        if v<=317 and A>opts.get(key,(-1,None))[0]:opts[key]=(A,row)
    opts=[(n,v,val,row) for (n,v),(val,row) in opts.items()]
    d=np.full((35,318),-2**60,dtype=np.int64);d[0,0]=0;parents=[]
    for k in range(1,7):
        e=np.full_like(d,-2**60);which=np.full(d.shape,-1,dtype=np.int32)
        for i,(n,v,val,row) in enumerate(opts):
            prev=d[:-n,:318-v];cand=prev+val;dest=e[n:,v:];sel=which[n:,v:];better=(cand>dest)&(prev>=0);dest[better]=cand[better];sel[better]=i
        d=e;parents.append(which)
        if k<2:continue
        val,n,v=max((int(d[n,v]),n,v) for n in range(35) if wire(n,k)<=2499 for v in range(318));a,b=n,v;chosen=[]
        for j in range(k-1,-1,-1):
            i=parents[j][a,b];assert i>=0;nn,vv,_,r=opts[i];chosen.append(r);a-=nn;b-=vv
        assert (a,b)==(0,0)
        print('dual max',k,'upper exponent',(val+2*Flog)/(2*S),'n',n,'v',v,'wire',wire(n,k),'params',[r[:4] for r in chosen], 'strictly below 127',val+2*Flog<254*S)
if __name__=='__main__': main()
