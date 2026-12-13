#!/usr/bin/env python3
"""Exact local coverage screen. Not a full signature or SUF bound."""
from fractions import Fraction
from itertools import product
from math import log2, floor
import json, pathlib

BASE_WEIGHTS = [5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7]
def words(caps,total):
    return [x for x in product(*(range(c+1) for c in caps)) if sum(x)==total]
def popcnt(x): return x.bit_count()
def local(caps,total,weights=None,qs=(1,2,4,8,16,28)):
    ws=words(caps,total); weights=weights or [1]*len(ws)
    assert len(ws)==len(weights) and sum(weights)>0
    # Fix target leaf 0 by the binary tree's XOR symmetry.
    depth=len(caps); leaves=1<<depth; W=sum(weights); den=leaves*W
    numerators={q:0 for q in qs}
    for t,tw in zip(ws,weights):
        if not tw: continue
        histogram=[0]*(1<<depth)
        for h,hw in zip(ws,weights):
            for leaf in range(leaves):
                mask=0
                for d in range(depth):
                    same_ancestor=(leaf>>(depth-d))==0
                    diverges=(leaf>>(depth-d-1))!=0
                    if same_ancestor and (diverges or t[d]<=h[d]):
                        mask|=1<<d
                histogram[mask]+=hw
        assert sum(histogram)==den
        misses=[sum(v for m,v in enumerate(histogram) if not(m & subset))
                for subset in range(1<<depth)]
        for q in qs:
            count=sum((-1 if popcnt(subset)%2 else 1)*misses[subset]**q
                      for subset in range(1<<depth))
            assert count>=0
            numerators[q]+=tw*count
    exact={q:Fraction(numerators[q], W*den**q) for q in qs}
    return {"caps":caps,"sum":total,"unique_words":len(ws),"ranks":W,
            "coverage":{str(q):{"n":v.numerator,"d":v.denominator,"log2":log2(v)} for q,v in exact.items()}}

def main():
    baseline=local((8,8,6),9,BASE_WEIGHTS)
    uniform=local((8,8,6),9)
    # Each row is a local comparison only. No proposed whole-round hash cost,
    # owner/child transition distribution, field count or full security claimed.
    rows=[]
    for caps,total in [((8,8,6),8),((8,8,6),10),((7,7,7),9),
            ((9,7,6),9),((9,8,5),9),((10,7,5),9),((8,7,6),9),
            ((7,8,7),9),((6,8,8),9),((10,6,6),9),
            ((9,9,4),9),((8,9,5),9)]:
        rows.append(local(caps,total))
    # Deleting one middle round removes 3 serialized chain nodes. Its fixed
    # integer wire saving alone is 3*(121+log2(135))=384.230... bits.
    field_bits=3*(121+log2(135))
    resources=[]
    for saving in (16,32,48,64,128):
        target=2758-saving; allowed=4121*target//5024
        resources.append({"target_S":target,"bytes_removed":saving,
          "allowed_compressions":allowed,"required_saving_from_2262":2262-allowed})
    report={"source":"77365c73668d2ae7288bb1b7112b69157738baad",
       "baseline":baseline,"uniform_same_code":uniform,"variants":rows,
       "three_middle_fields_bits":field_bits,
       "deletion_compressions":34,
       "resource_obligations":resources,
       "scope":"Same-owner local three-level direct coverage only; no cross-owner descendants, adaptive repeated signing, full graph, signer moments, decoder/machine or Lean validation.",
       "novel_hypothesis":"Remove one middle round (about48bytes) and reoptimize heterogeneous remaining round codebooks/weights plus at least6 extra verifier compressions; use exact full coverage/mean/pair/firewall tables as mandatory rejection gates."}
    out=pathlib.Path(__file__).with_name("local_coverage_results.json")
    out.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"baseline_log2":{q:v["log2"] for q,v in baseline["coverage"].items()},
      "uniform_log2":{q:v["log2"] for q,v in uniform["coverage"].items()},
      "best_per_q":{q:min((r["coverage"][q]["log2"],r["caps"],r["sum"]) for r in rows) for q in baseline["coverage"]},
      "resource_obligations":resources,"three_fields_bits":field_bits},indent=2))
if __name__=="__main__":main()

