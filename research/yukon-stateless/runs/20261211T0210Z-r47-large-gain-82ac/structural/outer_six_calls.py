#!/usr/bin/env python3
"""Exact outer-code response to removing6 verification compressions.
Reproduces#790 NX/NS/count-cap witnesses; no full signingmoment certificate."""
from functools import lru_cache
from itertools import product
from math import comb, log2
import json,pathlib
A=135; M=A*(1<<120); KH=(1<<24)//A; D=1<<144
L=[21,22,21,22]; W=[54,43,54,43]; V=[444,400,444,399]
B=[19,23,28,34]
BASE_NX=[3932138059078085353945536883126920,3375594372784055822939621682083396,3932138059078085353945536883126920,3314937321959258818499682779276580]
BASE_NS=[3904133796984096631450854097079323,3329878497838854655930207939266466,3904133796984096631450854097079323,3269656894528854493300944412468903]
BASE_CT=[45635,53159,45635,54132]; BASE_CR=[605321,859126,892051,1293403]
BASE_CHI=[194,167,194,164]
def ceildiv(a,b):return (a+b-1)//b
@lru_cache(None)
def poly(w,n):
    row=[1]
    for _ in range(n):
        out=[]; s=0
        for j in range(len(row)+w-1):
            if j<len(row):s+=row[j]
            if j>=w and j-w<len(row):s-=row[j-w]
            out.append(s)
        row=out
    return row
def coef(w,n,v):
    p=poly(w,n)
    return p[v] if 0<=v<len(p) else 0
def bad(m,a,b,c):
    return not((3<=a or m-3<=c or m<=b)
      and(3<=b or 6<=a or m<=c)
      and(m-6<=c or m-3<=b or m<=a))
@lru_cache(None)
def badrow(m):
    row=[0]*(3*m-2)
    for a,b,c in product(range(m),repeat=3):
        if bad(m,a,b,c):row[a+b+c]+=1
    return row
def ns(l,w,v):
    m=(l-2)//2
    all_=sum(comb(l,j)*coef(w-1,l-j,v-j*(w-1)) for j in range(3))
    excluded=sum(comb(l-3,j)*sum(cnt*coef(w-1,l-3-j,v-j*(w-1)-s)
              for s,cnt in enumerate(badrow(m))) for j in range(3))
    return all_-excluded
def layer(i,v):
    nx=coef(W[i],L[i],v); keep=ns(L[i],W[i],v)
    ct=M//nx; chi=ceildiv(M,ct*(1<<104))
    cr=ceildiv(2*B[i]*6931471808*D**2,(2*KH*keep*D+(KH*keep)**2)*10**10)
    return {"V":v,"NX":nx,"NS":keep,"CT":ct,"CHI":chi,"CR":cr,
      "NS_ratio":keep/BASE_NS[i],"CR_ratio":cr/BASE_CR[i],
      "failed_fold_fraction":(nx-keep)/nx}
def main():
    base=[layer(i,V[i]) for i in range(4)]
    for i,x in enumerate(base):
        assert x["NX"]==BASE_NX[i] and x["NS"]==BASE_NS[i]
        assert x["CT"]==BASE_CT[i] and x["CHI"]==BASE_CHI[i]
        assert x["CR"]==BASE_CR[i]
    rows=[]
    for delta in product(range(7),repeat=4):
        if sum(delta)!=6:continue
        ls=[layer(i,V[i]-delta[i]) for i in range(4)]
        rows.append({"decreases":delta,"V":[l["V"] for l in ls],"layers":ls,
           "sum_CR":sum(l["CR"] for l in ls),
           "extra_CR":sum(l["CR"]-BASE_CR[i] for i,l in enumerate(ls)),
           "max_CR_ratio":max(l["CR_ratio"] for l in ls),
           "carry_wire_delta_bits":sum(log2(l["CHI"]/BASE_CHI[i]) for i,l in enumerate(ls))})
    rank=sorted(rows,key=lambda x:(x["extra_CR"],x["max_CR_ratio"]))
    result={"source":"77365c73668d2ae7288bb1b7112b69157738baad",
      "baseline_matches":True,"profiles":len(rows),"min_total_new_counter_cap":rank[0],
      "min_max_relative":min(rows,key=lambda x:x["max_CR_ratio"]),
      "balanced_2_1_2_1":next(x for x in rows if x["decreases"]==(2,1,2,1)),
      "scope":"Exact code counts and existing count/cap inequality only. CR is a trial cap, not expectedwork; counter searches are coupled to actual matchedtree lists. Completeness, all signing exponential moments, security rates, machine cycles and full Lean proof must be recomputed."}
    pathlib.Path(__file__).with_name("outer_six_calls_results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))
if __name__=="__main__":main()

