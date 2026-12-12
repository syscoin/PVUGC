"""Reproducible low-query stateless parameter screen.
Pins upstream arithmetic; adds the missing k-1 PORS internal verifications.
No cryptographic signer or deployment-security certificate is claimed.
"""
import argparse, bisect, csv, hashlib, json, math, sys, time
from pathlib import Path
from functools import lru_cache
import numpy as np
from scipy.special import logsumexp

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"vendor/model"))
import model as M
import octopus_pmf as O

LN2=math.log(2)
QS=(32,64,256)
BASE=M.scheme_metrics("SPX",45,5,10,13,16)
CATS={
 "baseline_all":{"kg":BASE["kg"],"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":BASE["sv_worst"],"bits":128.01},
 "baseline_rotation_verify":{"kg":1e100,"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":BASE["sv_worst"],"bits":128.01},
 "baseline_average_verify":{"kg":1e100,"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":BASE["sv"],"bits":128.01},
 "relaxed_verify":{"kg":1e100,"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":6000,"bits":128.01},
 "fast_500k":{"kg":1e100,"sg":500000,"rot":500000,"v":BASE["sv_worst"],"bits":128.01},
 "slow_10M":{"kg":1e100,"sg":10000000,"rot":10000000,"v":6000,"bits":128.01},
 "slow_100M":{"kg":1e100,"sg":100000000,"rot":100000000,"v":6000,"bits":128.01},
 "margin132":{"kg":1e100,"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":BASE["sv_worst"],"bits":132},
 "fastest_under2500":{"kg":1e100,"sg":BASE["sg"],"rot":BASE["kg"]+BASE["sg"],"v":BASE["sv_worst"],"bits":128.01,"size":2499},
}
RANGES={"h":[4,32],"k":[3,32],"a":[4,24],"d":[1,8],"w":[16,32,64,128,256],"q":list(QS)}
H=range(RANGES["h"][0],RANGES["h"][1]+1)
MASS={}
for q in QS:
 r=np.arange(1,q+1,dtype=float)
 lc=np.array([math.log2(math.comb(q,int(x))) for x in r])
 MASS[q]=(r, {h:lc-h*r+(q-r)*(math.log1p(-2.0**(-h))/LN2) for h in H})

def bits(q,h,k,a,pors):
 r,mass=MASS[q]; t=(k if pors else 1)*2**a
 if pors:
  counts=np.minimum(r*k,t)
  lf=sum(np.log2(counts-j)-math.log2(t-j) for j in range(k))
 else:
  lf=k*np.log2(-np.expm1(r*math.log1p(-1/t)))
 return float(-logsumexp((mass[h]+lf)*LN2)/LN2)

def tail_bits(q,d,pors_mean,wots_mean):
 L=2**32
 def logfail(mean,number):
  if mean<=1:return -math.inf
  return math.log2(number)+L*math.log1p(-1/mean)/LN2
 a=logfail(pors_mean,q); b=logfail(wots_mean,q*d)
 if a==-math.inf:return -b
 if b==-math.inf:return -a
 top=max(a,b)
 return -(top+math.log2(2**(a-top)+2**(b-top)))

def exact_pors(q,h,k,a):
 N=2**h;t=k*2**a
 A=sum(math.comb(q,r)*(N-1)**(q-r)*math.comb(min(r*k,t),k) for r in range(1,q+1))
 B=N**q*math.comb(t,k)
 return {"pass128":A*(2**128)<=B,"raw_bits":math.log2(B)-math.log2(A),
         "numerator":str(A),"denominator":str(B)}

def exact_fors(q,h,k,a):
 N=2**h;t=2**a
 A=sum(math.comb(q,r)*(N-1)**(q-r)*(t**r-(t-1)**r)**k*t**(k*(q-r)) for r in range(1,q+1))
 B=N**q*t**(k*q)
 # Save hashes instead of multi-megabyte integers for FORS, exact comparison performed.
 return {"pass128":A*(2**128)<=B,"raw_bits":math.log2(B)-math.log2(A),
         "numerator_bit_length":A.bit_length(),"denominator_bit_length":B.bit_length()}

def json_safe(value):
 if isinstance(value,float) and not math.isfinite(value):return None
 if isinstance(value,dict):return {k:json_safe(v) for k,v in value.items()}
 if isinstance(value,list):return [json_safe(v) for v in value]
 return value

def main():
 start=time.time(); best={}; count={"security_tuples":0,"secure_pors_geometries":0,"considered":0,"admitted":0,"pmfs":0}
 pmf_records={}
 configs=[]
 for h in H:
  for d in range(1,min(h,8)+1):
   if h%d:continue
   for w in RANGES["w"]:
    l=M.wots_len(w,True); s=M.SWN[w]; hp=h//d
    tree=(2**hp)*(l*w+M.compute_th(l))+(2**hp-1)
    v=(w-1)*l-s+1+M.compute_th(l)
    attempts=M.wots_c_attempts(w,s)
    hyper=d*tree+d*attempts-v-hp
    if tree+hyper>1e8:continue
    configs.append(dict(h=h,d=d,w=w,S=s,l=l,hp=hp,kg=tree,hyper=hyper,otsv=d*v,wa=attempts))
 def offer(rec,cat):
  count["considered"]+=1;c=CATS[cat]
  if (rec["coverage_bits"]<c["bits"] or rec["kg"]>c["kg"] or rec["sg"]>c["sg"] or
      rec["rotation"]>c["rot"] or rec["sv_worst"]>c["v"] or rec["failure_bits"]<128):
   return
  if "size" in c and rec["size"]>c["size"]:return
  count["admitted"]+=1
  key=(rec["q"],rec["scheme"],cat)
  rank=(rec["rotation"],rec["size"],rec["sv_worst"]) if "size" in c else (rec["size"],rec["rotation"],rec["sv_worst"])
  if key not in best or rank<best[key][0]:best[key]=(rank,rec)
 def save(partial):
  out={"model_commit":"b84af7a921639217e6f5e3368294bca5facd735a","ranges":RANGES,"categories":CATS,
       "baseline":BASE,"counts":count,"elapsed_seconds":time.time()-start,"partial":partial,
       "results":[dict(category=key[2],**rec) for key,(rank,rec) in sorted(best.items())]}
  (ROOT/"results.json").write_text(json.dumps(json_safe(out),indent=2,allow_nan=False)+"\n")
  (ROOT/"pmf_cache.json").write_text(json.dumps(pmf_records,separators=(",",":"))+"\n")
 for k in range(3,33):
  for a in range(4,25):
   if 3*k*(2**a)>1e8:continue
   cover={}
   for q in QS:
    for h in H:
     bp=bits(q,h,k,a,True);bf=bits(q,h,k,a,False)
     count["security_tuples"]+=2
     if max(bp,bf)>=128.01:cover[q,h]=(bp,bf)
   if not cover:continue
   secure_configs=[c for c in configs if any((q,c["h"]) in cover for q in QS)]
   if not secure_configs:continue
   needs_pors=any(any(cover.get((q,c["h"]),(0,0))[0]>=128.01 for q in QS) and c["hyper"]+3*k*2**a-1+c["kg"]<1e8 for c in secure_configs)
   table=[]
   if needs_pors:
    table=O.interleave_cost_table(k*2**a,k)
    table=[(mm,lg) for mm,lg in table if lg<26] # lifetime failure screen makes larger work unsuitable at these cost caps
    pmf_records[f"{k},{a}"]=table;count["pmfs"]+=1
    O.M.cache_clear()
   mmvalues=[x[0] for x in table];neglogs=[-x[1] for x in table]
   for c in secure_configs:
    h,d,w,s=c["h"],c["d"],c["w"],c["S"]
    for q in QS:
     bp,bf=cover.get((q,h),(0,0))
     if bf>=128.01:
      for scheme in ["SPX","W+C","W+C_F+C"]:
       row=M.scheme_metrics(scheme,h,d,k,a,w,s)
       failure=math.inf if scheme=="SPX" else tail_bits(q,d,2**a if scheme=="W+C_F+C" else 1,c["wa"])
       rec=dict(q=q,scheme=scheme,h=h,d=d,k=k,a=a,w=w,S=s if scheme!="SPX" else 0,
                coverage_bits=bf,rotation=row["kg"]+row["sg"],failure_bits=failure,**row)
       for cat in CATS:offer(rec,cat)
     if bp<128.01 or not table:continue
     count["secure_pors_geometries"]+=1
     fixed=c["hyper"]+3*k*2**a-1
     for cat,bounds in CATS.items():
      if bp<bounds["bits"] or c["kg"]>bounds["kg"]:continue
      allowed=min(bounds["sg"],bounds["rot"]-c["kg"])-fixed
      if allowed<7:continue
      min_index=bisect.bisect_left(neglogs,-math.log2(allowed/7))
      if min_index>=len(table):continue
      if "size" in bounds:
       maxm=(bounds["size"]-16*(1+h+d*c["l"])-4*d)//16-k
       maxidx=bisect.bisect_right(mmvalues,maxm)-1
       if maxidx<min_index:continue
       index=maxidx
      else:index=min_index
      mm,lg=table[index]; attempts=math.ceil(2**lg)
      # k leaves plus k+mm-1 internal hashes: correct the upstream k+mm accounting.
      verify=4+(2*k+mm-1)+c["otsv"]+h
      size=16*(1+h+d*c["l"]+k+mm)+4*d
      sg=fixed+7*attempts
      rec=dict(q=q,scheme="W+C_P+FP",h=h,d=d,k=k,a=a,w=w,S=s,mmax=mm,
               coverage_bits=bp,size=size,kg=c["kg"],sg=sg,rotation=sg+c["kg"],
               sv=verify,sv_worst=verify,cpb=verify/size,cpb_worst=verify/size,
               attempts=attempts,log2_expected_pruning_attempts=lg,
               failure_bits=tail_bits(q,d,2**lg,c["wa"]))
      offer(rec,cat)
  save(True)
  print(json.dumps({"k_complete":k,"elapsed":round(time.time()-start,2),"counts":count,
      "pors_baseline":{str(q):best.get((q,"W+C_P+FP","baseline_all"),(None,None))[1] for q in QS}}),flush=True)
 save(False)
 validations=[];seen=set()
 for key,(_,row) in best.items():
  tup=(row["q"],row["h"],row["k"],row["a"],row["scheme"]=="W+C_P+FP")
  if tup in seen:continue
  seen.add(tup)
  q,h,k,a,pors=tup
  check=exact_pors(q,h,k,a) if pors else exact_fors(q,h,k,a)
  assert check["pass128"] and abs(check["raw_bits"]-row["coverage_bits"])<1e-8
  validations.append(dict(q=q,h=h,k=k,a=a,pors=pors,**check))
 (ROOT/"exact_checks.json").write_text(json.dumps(validations,indent=2)+"\n")
 print(json.dumps({"complete":True,"seconds":time.time()-start,"unique_exact_checks":len(validations),"counts":count}),flush=True)

if __name__=="__main__":main()

