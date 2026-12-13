import json,math
from functools import lru_cache
from pathlib import Path
R=Path(__file__).resolve().parent
@lru_cache(None)
def digits(w):
 b=int(math.log2(w)); l=(128+b-1)//b; pad=l*b-128
 p=[1]
 for ix in range(l):
  vals=list(range(0,w,1 if ix<l-1 else 2**pad))
  out=[0]*(len(p)+max(vals))
  # Direct integer convolution by allowed digits, independent of inclusion-exclusion formula.
  for i,n in enumerate(p):
   for v in vals: out[i+v]+=n
  p=out
 assert sum(p)==2**128
 return p,l
def th(l):return (176+128*l+65+511)//512
def dsum(v,w):
 ans=0
 while v: ans+=v%w;v//=w
 return ans
def calc(row):
 w,h,d,k,a=row["w"],row["h"],row["d"],row["k"],row["a"]
 p,l=digits(w);hp=h//d;wc=row["scheme"]!="SPX"
 if wc:
  s=row["S"];wa=(2**128+p[s]-1)//p[s];c=4
  onev=l*(w-1)-s+1+th(l)
  avgall=d*onev;worst=avgall
 else:
  l2=int(math.log((l*(w-1)),w))+1
  # guard floating log at powers
  while w**l2<=l*(w-1):l2+=1
  while w**(l2-1)>l*(w-1):l2-=1
  mass=sum(n*((l+l2)*(w-1)-ss-dsum(l*(w-1)-ss,w)) for ss,n in enumerate(p))
  mean=lambda times:(2*times*mass+2**128)//(2*2**128)
  l+=l2;wa=0;c=0
  onev=mean(1)+th(l);avgall=mean(d)+d*th(l)
  worst=d*((l*(w-1)-dsum((l-l2)*(w-1),w))+th(l))
 tree=2**hp*(l*w+th(l))+2**hp-1
 hyper=d*tree+d*wa-onev-hp
 if row["scheme"]=="W+C_P+FP":
  m=row["mmax"];fs=16*(k+m);build=3*k*2**a-1
  fsign=build+7*row["attempts"];fv=2*k+m-1
 elif row["scheme"]=="W+C_F+C":
  kk=k-1;fs=16*kk*(a+1)
  fsign=3*kk*2**a-kk+th(kk)+7*2**a;fv=kk*(a+1)+th(kk)
 else:
  fs=16*k*(a+1);fsign=3*k*2**a-k+th(k)+7;fv=k*(a+1)+th(k)
 size=16*(1+h+d*l)+d*c+fs
 sg=hyper+fsign
 return dict(size=size,kg=tree,sg=sg,rotation=tree+sg,sv=4+fv+h+avgall,sv_worst=4+fv+h+worst)
allchecks=[];errors=[]
for name in ("results.json","tuned_results.json"):
 data=json.loads((R/name).read_text())
 for row in data["results"]:
  check=calc(row)
  for key,v in check.items():
   if v!=row[key]:errors.append(dict(file=name,category=row["category"],q=row["q"],scheme=row["scheme"],field=key,expected=v,observed=row[key]))
  c=data["categories"][row["category"]]
  failure_ok=((row["failure_bits"] is None and row["scheme"]=="SPX") or (row["failure_bits"] is not None and row["failure_bits"]>=128))
  ok=(row["kg"]<=c["kg"] and row["sg"]<=c["sg"] and row["rotation"]<=c["rot"] and row["sv_worst"]<=c["v"] and row["coverage_bits"]>=c["bits"] and failure_ok)
  if "size" in c:ok=ok and row["size"]<=c["size"]
  if not ok:errors.append(dict(file=name,category=row["category"],q=row["q"],error="admission violation"))
  allchecks.append((name,row["q"],row["scheme"],row["category"]))
import hashlib
validation=json.loads((R/'validation.json').read_text())
validation_count=0
for vr in validation['checks']:
 row=dict(vr,scheme='W+C_P+FP',attempts=vr['pruning_expected_trials_ceil'])
 check=calc(row)
 mapping={'size':'signature_bytes','kg':'keygen_compressions','sg':'sign_compressions','rotation':'rotation_compressions','sv_worst':'verify_compressions'}
 for key,source in mapping.items():
  if check[key]!=vr[source]:errors.append(dict(file='validation.json',q=vr['q'],field=source,expected=check[key],observed=vr[source]))
 if vr['signature_with_one_profile_byte']!=check['size']+1:errors.append(dict(file='validation.json',q=vr['q'],error='profile byte accounting'))
 if vr['cold_restore_compressions']!=check['sg']+2*check['kg']:errors.append(dict(file='validation.json',q=vr['q'],error='cold restore accounting'))
 validation_count+=1
strict=[]
for name in ('results.json','tuned_results.json','validation.json'):
 try:
  json.loads((R/name).read_text(),parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
  strict.append(name)
 except ValueError as exc:errors.append(dict(file=name,error='strict JSON rejected',literal=str(exc)))
tuned=json.loads((R/'tuned_results.json').read_text())
recommended=[]
for row in tuned['results']:
 if row['category'] not in ('verify_margin64','fast_margin64'):continue
 recommended.append(dict(q=row['q'],category=row['category'],signature_with_one_profile_byte=row['size']+1,sign_compressions=row['sg'],keygen_compressions=row['kg'],rotation_compressions=row['rotation'],cold_restore_compressions=row['sg']+2*row['kg'],verify_compressions=row['sv_worst'],verifier_headroom=2792-row['sv_worst']))
print(json.dumps({'rows':len(allchecks),'validation_rows':validation_count,'strict_json_files':strict,'errors':errors,'input_sha256':{name:hashlib.sha256((R/name).read_bytes()).hexdigest() for name in ('screen.py','tuned_screen.py','results.json','tuned_results.json','validation.json')},'recommended_profiles':recommended},indent=2,allow_nan=False))

