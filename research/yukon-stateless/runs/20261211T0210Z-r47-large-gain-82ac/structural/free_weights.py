#!/usr/bin/env python3
"""Nonconvex diagnostic only; no global or signature-security bound."""
import sys,numpy as np,json,pathlib
from scipy.optimize import minimize
from math import log2
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from local_coverage import words,BASE_WEIGHTS
ws=np.array(words((8,8,6),9)); n=len(ws)
miss=np.zeros((8,n,n))
for i,t in enumerate(ws):
 for j,h in enumerate(ws):
  for leaf in range(8):
   mask=0
   for d in range(3):
    if (leaf>>(3-d))==0 and ((leaf>>(2-d))!=0 or t[d]<=h[d]): mask|=1<<d
   for s in range(8):
    if not(mask&s):miss[s,i,j]+=1/8
sign=np.array([(-1)**s.bit_count() for s in range(8)])
def fun(p,q):
 z=miss@p
 return np.einsum('s,i,si->',sign,p,z**q)
def grad(p,q):
 z=miss@p
 return np.einsum('s,si->i',sign,z**q)+q*np.einsum('s,i,si,sij->j',sign,p,z**(q-1),miss)
p0=np.array(BASE_WEIGHTS)/255
base=[fun(p0,q) for q in (1,2)]; target=[x**(12/11) for x in base]
con=[{'type':'eq','fun':lambda p:sum(p)-1,'jac':lambda p:np.ones(n)}]
rng=np.random.default_rng(0); best=[]
for k in range(12):
 p=p0 if k==0 else rng.dirichlet(np.ones(n))
 r=minimize(lambda p:fun(p,1),p,jac=lambda p:grad(p,1),bounds=[(0,1)]*n,constraints=con,method='SLSQP',options={'ftol':1e-13,'maxiter':500})
 best.append({'q1':r.fun,'q2':fun(r.x,2),'success':bool(r.success),'weights':r.x.tolist()})
r=min(best,key=lambda r:r['q1'])
# Epigraph minimax of both normalized coverage conditions.
x=np.r_[p0,1.5]
cs=[{'type':'eq','fun':lambda x:sum(x[:-1])-1},
{'type':'ineq','fun':lambda x:x[-1]-fun(x[:-1],1)/target[0]},
{'type':'ineq','fun':lambda x:x[-1]-fun(x[:-1],2)/target[1]}]
m=minimize(lambda x:x[-1],x,bounds=[(0,1)]*n+[(0,10)],constraints=cs,method='SLSQP',options={'ftol':1e-12,'maxiter':500})
report={'seed':0,'restarts':12,'baseline':base,'necessary_independent_local_targets':target,'best_q1':r,'minimax':{'success':bool(m.success),'ratio':m.fun,'q1':fun(m.x[:-1],1),'q2':fun(m.x[:-1],2),'weights':m.x[:-1].tolist()},'scope':'Nonconvex numerical local optimization only; no global lower bound; neither full graph nor security certificate.'}
pathlib.Path(__file__).with_name('free_weights_results.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'q1target_log2':log2(target[0]),'q2target_log2':log2(target[1]),'bestq1_log2':log2(r['q1']),'bestq1_q2_log2':log2(r['q2']),'minimax_ratio':m.fun,'minimax_q1_log2':log2(fun(m.x[:-1],1)),'minimax_q2_log2':log2(fun(m.x[:-1],2)),'success':bool(m.success)},indent=2))
