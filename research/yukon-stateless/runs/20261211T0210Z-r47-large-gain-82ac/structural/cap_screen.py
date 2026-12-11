#!/usr/bin/env python3
"""Reproducible exact finite screen for heterogeneous FTS round caps.
This screens local direct coverage, not whole-game security."""
from local_coverage import local, words, BASE_WEIGHTS
from fractions import Fraction
from itertools import product
from math import log2
import json, pathlib

def brute(caps,total,q):
    ws=words(caps,total); D=len(caps); L=1<<D
    hs=list(product(range(L),ws))
    def meets(t,h,d):
        leaf,w=h
        return (leaf>>(D-d))==0 and ((leaf>>(D-d-1))!=0 or t[d]<=w[d])
    good=0
    for t in ws:
        for seq in product(hs,repeat=q):
            good+=all(any(meets(t,h,d) for h in seq) for d in range(D))
    return Fraction(good,len(ws)*len(hs)**q)

def check():
    n=0
    for caps,total in [((1,1),1),((2,1),1),((1,1,1),1),((1,2,1),2)]:
        r=local(caps,total,qs=(1,2))
        for q in (1,2):
            f=r["coverage"][str(q)]
            assert Fraction(f["n"],f["d"])==brute(caps,total,q)
            n+=1
    return n

def main():
    checks=check()
    baseline=local((8,8,6),9,BASE_WEIGHTS)
    rows=[]
    for caps in product(range(2,15),repeat=3):
        if sum(caps)!=22: continue
        # Near uniform integer multiplicities totaling255; these are admissible
        # literal rank tables but need rebuilding of all graph/codec proofs.
        ws=words(caps,9); n=len(ws)
        b,r=divmod(255,n)
        weights=[b+(i<r) for i in range(n)]
        result=local(caps,9,weights)
        # Chain compressions for materializing one nonterminal depth3 owner:
        # sum 2^(d+1)*cap_d; excludes7nodehashes and8child-linkhashes.
        result["owner_chain_compressions"]=sum((1<<(d+1))*c for d,c in enumerate(caps))
        result["verification_round_compressions"]=sum(caps)+9+3
        rows.append(result)
    q2=sorted(rows,key=lambda r:r["coverage"]["2"]["log2"])
    chosen=q2[0]
    # This product is explicitly an independent local surrogate, not the
    # FTS graph's real coverage distribution or its whole-game security bill.
    comparative={q:{"baseline12_round_local_product_log2":12*baseline["coverage"][q]["log2"],
       "candidate11_round_local_product_log2":11*chosen["coverage"][q]["log2"],
       "difference":11*chosen["coverage"][q]["log2"]-12*baseline["coverage"][q]["log2"]}
       for q in ("1","2","4","8","16","28")}
    report={"baseline_commit":"77365c73668d2ae7288bb1b7112b69157738baad",
      "tiny_exact_checks":checks,"rows":len(rows),"range":{"caps":[2,14],"cap_sum":22,"digit_sum":9,"rank_total":255},
      "baseline":baseline,"best_q2":chosen,"local_independence_surrogate":comparative,
      "all_results":rows,
      "conclusion":"Local direct coverage can improve through heterogeneous cap order, but the tested best q2 candidate does not compensate for deleting one whole middle round in the explicitly independent local surrogate. Do not claim S2710 secure/feasible; next screen must jointly adjust actual owner-path/position loads and all mean/pair/firewall tables.",
      "status":"mathematical screen only; no signature implementation or Lean check"}
    out=pathlib.Path(__file__).with_name("cap_screen_results.json")
    out.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("tiny_exact_checks","rows","best_q2","local_independence_surrogate","conclusion")},indent=2))
if __name__=="__main__": main()

