"""Independent exact binary-tree subset counting and finalist validation."""
import json,math,itertools,time
from collections import defaultdict
from functools import lru_cache
from fractions import Fraction
from pathlib import Path
import screen as A
ROOT=A.ROOT; M=A.M
KMAX=16

def split(t):
 if t<2:raise ValueError(t)
 if t==2:return 1,1
 h=(t-1).bit_length()
 half=1<<(h-2)
 left=half+min(t-2*half,half)
 return left,t-left

@lru_cache(None)
def counts(t):
 if t==1:return ({0:1},{0:1})
 l,r=split(t);L=counts(l);R=counts(r)
 out=[defaultdict(int) for _ in range(min(t,KMAX)+1)]
 out[0][0]=1
 for j in range(1,len(out)):
  for jl in range(max(0,j-r),min(l,j)+1):
   jr=j-jl
   if jl==0:
    for m,c in R[jr].items():out[j][m+1]+=c
   elif jr==0:
    for m,c in L[jl].items():out[j][m+1]+=c
   else:
    for ml,cl in L[jl].items():
     for mr,cr in R[jr].items():out[j][ml+mr]+=cl*cr
 return tuple(dict(x) for x in out)

def direct_auth(t,indices,offset=0):
 if not indices or t==1:return 0
 l,r=split(t);left={i for i in indices if i<offset+l};right=indices-left
 if left and right:return direct_auth(l,left,offset)+direct_auth(r,right,offset+l)
 if left:return 1+direct_auth(l,left,offset)
 return 1+direct_auth(r,right,offset+l)

def main():
 start=time.time();small=0
 for t in range(2,14):
  for k in range(1,min(t,5)+1):
   exact=counts(t)[k];brute=defaultdict(int)
   for subset in itertools.combinations(range(t),k):brute[direct_auth(t,set(subset))]+=1
   assert exact==dict(brute),(t,k,exact,brute)
   assert sum(exact.values())==math.comb(t,k)
   small+=1
 data=json.loads((ROOT/"tuned_results.json").read_text())
 checks=[];unique={}
 for row in data["results"]:
  key=tuple(row[x] for x in ["q","h","d","k","a","w","S","mmax"])
  unique[key]=row
 for key,row in unique.items():
  q,h,d,k,a,w,S,mm=key;t=k*2**a
  dist=counts(t)[k];den=math.comb(t,k);num=sum(v for m,v in dist.items() if m<=mm)
  assert sum(dist.values())==den and num>0
  exact_attempts=(den+num-1)//num
  rel=abs(float(Fraction(den,num))/(2**row["log2_expected_pruning_attempts"])-1)
  assert rel<1e-10,(key,rel)
  assert exact_attempts==row["attempts"],(key,exact_attempts,row["attempts"])
  l=math.ceil(128/math.log2(w));hp=h//d;th=math.ceil((176+128*l+65)/512)
  kg=2**hp*(l*w+th)+2**hp-1
  wv=(w-1)*l-S+1+th
  nu=M.wots_messages_with_sum(w,S);wm=(2**128+nu-1)//nu
  sg=d*kg+d*wm-wv-hp+3*t-1+7*exact_attempts
  sv=4+2*k+mm-1+d*wv+h
  size=16*(1+h+d*l+k+mm)+4*d
  assert (kg,sg,sv,size)==tuple(row[x] for x in ["kg","sg","sv_worst","size"])
  # Upper-tail bound via (1-p)^L <= exp(-Lp), using exact ceil reciprocal as a conservative divisor.
  L=2**32
  logp=math.log2(q)-L/exact_attempts/math.log(2)
  logw=math.log2(q*d)-L/wm/math.log(2)
  worst=max(logp,logw);failure_bits=-(worst+math.log2(2**(logp-worst)+2**(logw-worst)))
  assert failure_bits>=128
  cov=A.exact_pors(q,h,k,a)
  assert cov["pass128"]
  # Requested signing-lifetime and twice that lifetime, same model.
  cov2=A.exact_pors(q*2,h,k,a)
  checks.append(dict(q=q,h=h,d=d,k=k,a=a,w=w,S=S,mmax=mm,
   signature_bytes=size,signature_with_one_profile_byte=size+1,
   public_key_bytes=32,sign_compressions=sg,keygen_compressions=kg,
   rotation_compressions=sg+kg,cold_restore_compressions=sg+2*kg,
   verify_compressions=sv,raw_coverage_bits=cov["raw_bits"],double_budget_coverage_bits=cov2["raw_bits"],
   pruning_success_numerator=str(num),pruning_success_denominator=str(den),
   pruning_expected_trials_ceil=exact_attempts,relative_pmf_difference=rel,
   wots_accepted_digest_count=str(nu),wots_expected_trials_ceil=wm,
   conservative_lifetime_failure_bits=failure_bits))
  print(json.dumps({"validated":key,"bytes":size,"sg":sg,"rot":sg+kg,"coverage":cov["raw_bits"],"seconds":time.time()-start}),flush=True)
 out=dict(small_exhaustive_cases=small,distinct_finalists=len(checks),method="exact integer subset counts on independently recursed complete left-filled trees; exact finite-q coverage; hand cost formulas",seconds=time.time()-start,checks=checks)
 (ROOT/"validation.json").write_text(json.dumps(out,indent=2)+"\n")
 print(json.dumps({"complete":True,"small_cases":small,"finalists":len(checks),"seconds":time.time()-start}),flush=True)
if __name__=="__main__":main()

