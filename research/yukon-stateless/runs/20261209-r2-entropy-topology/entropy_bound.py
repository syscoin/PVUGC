#!/usr/bin/env python3
"""Rigorous integer upper DP for max entropy of two iid depth words.
No cryptographic operations; only an abstract conditional coverage model.
Requires numpy. All bound arithmetic uses integers/Fraction, no float logs.
"""
from fractions import Fraction as F
from math import log2
import numpy as np
import sys
M=int(sys.argv[1]) if len(sys.argv)>1 else 2048
K=16384
S=2**32
LAM=F(3,8)
L=12

def ln_bounds(z):
    # z=(r-1)/(r+1) in [0,1/3]; ln(r)=2*atanh(z)
    t=z; tot=F(0); zz=z*z
    for i in range(L):
        tot+=2*t/(2*i+1); t*=zz
    return tot,tot+2*t/((2*L+1)*(1-zz))
ln2lo,_=ln_bounds(F(1,3))
def ceil(x):return -(-x.numerator//x.denominator)
def entropy_up(j):
    if j==0 or j==K:return 0
    # log2(K/j) = e + log2(r), r in [1,2)
    e=0; a=j
    while 2*a<=K:a*=2;e+=1
    _,hi=ln_bounds(F(K-a,K+a))
    return ceil(F(j*S,K)*(e+hi/ln2lo))

def make_table():
    return np.array([entropy_up(j) for j in range(K+1)],dtype=np.int64)

def h_upper(lo,hi,table):
    # lo,hi are exact numerators over M^2; enlarge to K grid.
    a=lo*K//(M*M); b=(hi*K+M*M-1)//(M*M)
    # 0.3678 < 1/e < 0.368 (certifiable by elementary exp series)
    # global maximum < 0.531 (ln2>0.693, e>2.718)
    return np.where(b*10000<=3678*K,table[b],np.where(a*1000>=368*K,table[a],ceil(F(531*S,1000))))

def dual(q,table):
    # F_i in [j/M,min((j+1)/M,1)] for all non-final CDFs.
    j=np.arange(M+1,dtype=np.int64)
    jl=j*j; ju=np.minimum(j+1,M)**2
    # first transition from exact zero, add lambda(1-F_i)
    penalty=(LAM.numerator*S*(M-j))//(LAM.denominator*M)
    assert LAM.numerator*S%(LAM.denominator*M)==0
    dp=h_upper(jl,ju,table)+penalty
    for _ in range(1,q-1):
        nxt=np.empty_like(dp)
        for start in range(0,M+1,128):
            stop=min(start+128,M+1)
            lo=np.maximum(0,jl[start:stop,None]-ju[None,:]); hi=np.maximum(0,ju[start:stop,None]-jl[None,:])
            vals=h_upper(lo,hi,table)+dp[None,:]
            vals=np.where(j[None,:]<=j[start:stop,None],vals,-2**60)
            nxt[start:stop]=vals.max(axis=1)+penalty[start:stop]
        dp=nxt
    # final transition to exact one, no lambda term
    return int((dp+h_upper(M*M-ju,M*M-jl,table)).max())

def main():
    table=make_table()
    a,b=dual(7,table),dual(21,table)
    bound=29*a+b-int(97*LAM*S)
    print('M K scale lambda',M,K,S,str(LAM))
    print('dual7',a,'dual21',b,'entropy_upper_scaled',bound,'entropy_upper',bound/S)
    # A deliberately loose exact gate: H(max) < 79.8 gives p > 2^-39.9.
    # To beat the old 2^-127 fixed-pair screen, need H/2+70+log2(138600)<127.
    # Use stronger integer certificate H < 79.5 and 138600^4 < 2^69 (log2 <17.25).
    print('H<79.5',2*bound<159*S,'filter<2^17.25',138600**4<2**69)
    print('ideal contribution exponent upper',bound/(2*S)+70+log2(138600))
if __name__=='__main__':main()
