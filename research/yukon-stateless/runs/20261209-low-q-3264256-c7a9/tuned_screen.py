"""Second stage: fixed higher WOTS+C target sums, with pruning cutoff jointly optimized.
The target sum is fixed per authenticated profile, never chosen by the signature.
Uses central search's exact PMF cache and the published WOTS+C tradeoff.
"""
import bisect,json,math,time,sys
from functools import lru_cache
from pathlib import Path
import screen as A
M=A.M
ROOT=A.ROOT
A.CATS["verify_margin64"]={**A.CATS["baseline_rotation_verify"],"v":A.BASE["sv_worst"]-64}
A.CATS["fast_margin64"]={**A.CATS["fastest_under2500"],"v":A.BASE["sv_worst"]-64}

@lru_cache(None)
def wa(w,s):
 return M.wots_c_attempts(w,s)

def main():
 start=time.time()
 central=json.loads((ROOT/"results.json").read_text())
 cache=json.loads((ROOT/"pmf_cache.json").read_text())
 best={}
 for r in central["results"]:
  if r["scheme"]!="W+C_P+FP":continue
  cat=r["category"]; rr={k:v for k,v in r.items() if k!="category"}
  rank=(r["rotation"],r["size"],r["sv_worst"]) if "size" in A.CATS[cat] else (r["size"],r["rotation"],r["sv_worst"])
  best[r["q"],cat]=(rank,rr)
 counts={"contexts":0,"cutoffs":0,"admitted":0}
 for ka,table in cache.items():
  k,a=map(int,ka.split(","))
  if not table:continue
  neglogs=[-p[1] for p in table];mms=[p[0] for p in table]
  for h in A.H:
   coverage={q:A.bits(q,h,k,a,True) for q in A.QS}
   if max(coverage.values())<128.01:continue
   for d in range(1,min(h,8)+1):
    if h%d:continue
    hp=h//d
    for w in A.RANGES["w"]:
     l=M.wots_len(w,True);th=M.compute_th(l)
     kg=(2**hp)*(l*w+th)+(2**hp-1)
     if kg>1e8:continue
     center=M.SWN[w]
     basehyper=d*kg-(l*(w-1)+1+th)-hp
     baseverify=4+2*k-1+h+d*(l*(w-1)+1+th)
     fixed=basehyper+3*k*2**a-1
     basebytes=16*(1+h+d*l+k)+4*d
     cheap=fixed+center+d*wa(w,center)
     for q,bits in coverage.items():
      for cat,bounds in A.CATS.items():
       if bits<bounds["bits"] or kg>bounds["kg"]:continue
       cap=min(bounds["sg"],bounds["rot"]-kg)
       if cheap+7>cap:continue
       low=bisect.bisect_left(neglogs,-math.log2((cap-cheap)/7))
       if low>=len(table):continue
       high=len(table)-1
       if "size" in bounds:high=min(high,bisect.bisect_right(mms,(bounds["size"]-basebytes)//16)-1)
       else:
        current=best.get((q,cat))
        if current:high=min(high,bisect.bisect_right(mms,(current[1]["size"]-basebytes)//16)-1)
       if high<low:continue
       counts["contexts"]+=1
       for index in range(low,high+1):
        counts["cutoffs"]+=1
        mm,lg=table[index]
        s=max(center,math.ceil((baseverify+mm-bounds["v"])/d))
        if s>l*(w-1):continue
        attempts_w=wa(w,s)
        sg=fixed+s+d*attempts_w+7*math.ceil(2**lg)
        if sg>cap:continue
        failure=A.tail_bits(q,d,2**lg,attempts_w)
        if failure<128:continue
        verify=baseverify+mm-d*s
        if verify>bounds["v"]:raise AssertionError("verifier limit")
        size=basebytes+16*mm;rot=kg+sg
        rec=dict(q=q,scheme="W+C_P+FP",h=h,d=d,k=k,a=a,w=w,S=s,mmax=mm,coverage_bits=bits,
          size=size,kg=kg,sg=sg,rotation=rot,sv=verify,sv_worst=verify,cpb=verify/size,cpb_worst=verify/size,
          attempts=math.ceil(2**lg),log2_expected_pruning_attempts=lg,wots_expected_attempts_rounded=attempts_w,
          failure_bits=failure,target_sum_above_mode=s-center)
        rank=(rot,size,verify) if "size" in bounds else (size,rot,verify)
        key=(q,cat)
        if key not in best or rank<best[key][0]:best[key]=(rank,rec)
        counts["admitted"]+=1
        if "size" not in bounds:break
 out=dict(model_commit=central["model_commit"],source_central_partial=central["partial"],ranges=central["ranges"],
          target_sum_search="smallest S at least midpoint satisfying each verifier bound for each cutoff; optimal S there for mean work",
          baseline=central["baseline"],categories=A.CATS,counts=counts,seconds=time.time()-start,
          results=[dict(category=cat,**rec) for (q,cat),(rank,rec) in sorted(best.items())])
 (ROOT/"tuned_results.json").write_text(json.dumps(out,indent=2)+"\n")
 checks=[]
 seen=set()
 for _,rec in best.values():
  tup=(rec["q"],rec["h"],rec["k"],rec["a"])
  if tup not in seen:
   seen.add(tup);ch=A.exact_pors(*tup)
   assert ch["pass128"] and abs(ch["raw_bits"]-rec["coverage_bits"])<1e-8
   checks.append(dict(q=tup[0],h=tup[1],k=tup[2],a=tup[3],**ch))
 (ROOT/"tuned_exact_checks.json").write_text(json.dumps(checks,indent=2)+"\n")
 print(json.dumps({"complete":True,"seconds":time.time()-start,"counts":counts,"exact_checks":len(checks),
        "key_results":[x for x in out["results"] if x["category"] in ["baseline_all","baseline_rotation_verify","fastest_under2500","fast_500k"]]},indent=2),flush=True)

if __name__=="__main__":main()

