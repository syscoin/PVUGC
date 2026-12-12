#!/usr/bin/env python3
"""Exact Python reproduction/decomposition of the accepted NumSec bill.
This is arithmetic analysis of published certified tables, not a new Lean pass.
"""
import argparse,ast,hashlib,json,math,os,re,sys,time
from datetime import datetime,timezone
from decimal import Decimal,localcontext
from fractions import Fraction as F
from functools import lru_cache
from pathlib import Path
sys.set_int_max_str_digits(0)
BASE=Path(os.environ.get('YUKON_BILL_SOURCE','/workspace/scratch/bb891aeb2cdd/yukon-r50/final-readiness-20261211T105456Z/submission/ShrincsGolfCandidate'))
OUT=Path(__file__).resolve().parent
FILES=['Match/NumParam.lean','Match/NumSheet.lean','Match/NumSec.lean','Match/CodeWSheet.lean','Match/CodeWSheetSplit.lean','Match/CodeWPathFracAll.lean','S2795/Sheet.lean','S2795/FireF4.lean','S2795/CrossCount.lean']
S={p:(BASE/p).read_text() for p in FILES}

def literal(file,name):
    m=re.search(r'^def '+re.escape(name)+r'\b[^\n]*?:=\s*',S[file],re.M)
    assert m,(file,name)
    i=m.end();assert S[file][i]=='['
    depth=0
    for j in range(i,len(S[file])):
        if S[file][j]=='[':depth+=1
        elif S[file][j]==']':
            depth-=1
            if depth==0:return ast.literal_eval(S[file][i:j+1])
    raise ValueError(name)
def scalar(name):
    m=re.search(r'^def '+name+r' : Nat := (\d+)\s*$',S['Match/NumParam.lean'],re.M);assert m,name
    return int(m[1])
def natfn(name,count):
    line=next(l for l in S['Match/NumParam.lean'].splitlines() if l.startswith('def '+name+' : Nat → Nat'))
    rows=re.findall(r'\|\s*(\d+|_)\s*=>\s*(\d+)',line)
    d={int(k):int(v) for k,v in rows if k!='_'};default=int(next(v for k,v in rows if k=='_'))
    return [d.get(i,default) for i in range(count)]
def dec(x,digits=35):
    with localcontext() as c:
        c.prec=digits
        return str(Decimal(x.numerator)/Decimal(x.denominator))
def cdv(a,b):return (a+b-1)//b
def desc(q,n):return math.factorial(q)//math.factorial(q-n) if q>=n else 0
def fr(q):return min(2**45,q*(q+8*(q//8))**4)
def cT(q):return F(q*(q+8*((q+24)//7))**4,2**45)
def f4b(q):return 12*635376*sum(F(c*56**i*desc(q,32+i),512**(32+i)) for i,c in enumerate([1,32,496,4960]))

class Bill:
 def __init__(self):
    self.Mt=literal('Match/CodeWSheet.lean','Mt');self.Mf=literal('Match/CodeWSheet.lean','Mf')
    self.H=literal('Match/CodeWPathFracAll.lean','HcFrac');self.L=literal('Match/CodeWPathFracAll.lean','LcFrac')
    self.P=literal('Match/CodeWSheetSplit.lean','Pu');self.Gt=literal('Match/NumSec.lean','Gt')
    self.ex=literal('Match/NumParam.lean','ex')
    assert [len(x) for x in self.Mt]==[65]*3 and [len(x) for x in self.Mf]==[3]*3
    assert all(len(x)==29 for t in [self.H,self.L,self.P] for x in t)
    self.N=natfn('N',4);self.deep=natfn('deep',4);self.fs=natfn('fs',4);self.fw=natfn('fw',4)
    self.kap=natfn('kap',3);self.own=[16,32,64];self.slot=[25,30,36]
    self.LD=2**40+2**31+2**20
    self.Z1=5*self.deep[1]+6*(self.N[1]-self.deep[1]);self.Z3=5*self.deep[3]+6*(self.N[3]-self.deep[3])
    self.Z=2**18*self.Z1*self.Z3
    self.npos=[2**18*self.deep[1]*self.deep[3],2**18*(self.deep[1]*(self.N[3]-self.deep[3])+(self.N[1]-self.deep[1])*self.deep[3]),2**18*(self.N[1]-self.deep[1])*(self.N[3]-self.deep[3])]
    self.bw=[36,512*36,512*self.Z1*6,2**18*self.Z1*6]
    self.Y=[self.Z,self.Z-sum(a*(b-1) for a,b in zip(self.bw,self.fs)),self.Z-sum(a*(b-1) for a,b in zip(self.bw,self.fw))]
    base=scalar('O1')*scalar('O3')*255**3;Q2=2**scalar('W2')//255**6
    self.acc=F(2**scalar('RAW')*base*255**12*(Q2*scalar('K_MSG')),2**256)
    A=scalar('A');self.c=F(2**59+A,A*2**179);self.D=F(scalar('DN'),100*2**127)
    self.fire=F(1,10000*2**127);self.xM=F(scalar('XN'),2**176);self.m2C=F(scalar('MN'),100*2**168)
    self.qMin=380688;self.SN=scalar('SN')
 @lru_cache(None)
 def pe(self,y,k,j):return cdv((self.LD*self.slot[k])**j*self.ex[3*k+y][1],math.factorial(j)*self.Y[y]**j*2**40)
 @lru_cache(None)
 def wy(self,y,k,j):return cdv(501*max(self.pe(0,k,j),self.pe(2,k,j)),500) if y==2 else max(self.pe(0,k,j),self.pe(y,k,j))
 def sh(self,y,k):return F(self.npos[k]*self.slot[k],self.Y[y])
 def far(self,y,k,g=lambda q:1):return sum(sum(self.wy(y,k,j) for j in range(a,b+1))*self.Mf[k][i]*g(b) for i,(a,b) in enumerate([(65,80),(81,96),(97,128)]))
 def last(self,y):return F((self.LD*36)**129,math.factorial(129)*self.Y[y]**129)
 def mean_term(self,y,k,q,mu=None):return self.sh(y,k)*F(self.wy(y,k,q),2**120)*(F(self.Mt[k][q],2**200) if mu is None else mu)
 def path_term(self,k,q):return self.sh(1,k)*F(self.wy(1,k,q)*(self.H[k][q]*2**33+self.kap[k]*self.L[k][q]),2**293)
 def off_term(self,k,q):return self.sh(1,k)*F(self.slot[k],self.Y[1])*F(self.wy(1,k,q)*self.P[k][q],2**440*self.own[k]*2**44)
 @lru_cache(None)
 def wE(self,y,k,j):return F((self.LD*self.slot[k])**j*self.ex[3*k+y][1],math.factorial(j)*self.Y[y]**j*2**160)
 def wF(self,k,j):return F(501,500)*max(self.wE(0,k,j),self.wE(2,k,j))
 def gB(self,k,q):return F(self.Gt[k][q],2**300) if q<104 else F(1)
 def fire_term(self,k,q):return self.acc*self.sh(2,k)*self.wF(k,q)*self.gB(k,q)
 def xB(self,k,q):return self.gB(k,q)*(2*cT(q))+f4b(q)*F(q,512)**2
 def mt(self,y):return sum(self.mean_term(y,k,q) for k in range(3) for q in range(1,65))+sum(self.sh(y,k)*F(self.far(y,k),2**320) for k in range(3))
 def dg(self,y):return sum(self.sh(y,k)*F(self.slot[k],self.Y[y])*F(sum(self.wy(y,k,q)*self.Mt[k][q]*fr(q) for q in range(1,65))+self.far(y,k,fr),2**365) for k in range(3))
 def m2X(self,y,x):return (1+F(1,10**6))*(self.mt(y)+self.fire/self.acc)**2+2*self.last(y)+self.dg(y)+x
 def bill(self,rate):return ((1+F(1,2**80))*((1+F(5,2**24))*rate+F(4,2**160*self.qMin))+F(1,2**145*self.qMin))*2**127
 def total(self,muLo=None,muHi=None,path=None,off=None):
    lo=sum(self.mean_term(1,k,q) for k in range(3) for q in range(1,29)) if muLo is None else muLo
    hi=sum(self.mean_term(1,k,q) for k in range(3) for q in range(29,65))+sum(self.sh(1,k)*F(self.far(1,k),2**320) for k in range(3))+self.last(1) if muHi is None else muHi
    pa=sum(self.path_term(k,q) for k in range(3) for q in range(1,29)) if path is None else path
    of=sum(self.off_term(k,q) for k in range(3) for q in range(1,29)) if off is None else off
    shift=self.acc*lo-self.c+self.D
    quadratic=(self.acc**2*(of+lo**2/10**6)+shift**2)/(4*self.D)
    Bs=self.c+quadratic+self.acc*pa+self.acc*hi
    hb=self.npos[2]*128*F(self.LD*36,self.Y[1]*1024)**8+F(1,2**19)
    half=self.c*(hb/2+F(1,2**40))
    total=Bs+self.fire+half
    rateA=total+F(2,2**142)+(2**46*self.m2C+F(1,2**367))/self.qMin
    rateB=total+F(1+2**31,2**197)+(2**101*self.m2C+F(1,2**367))/2**96
    return dict(muLo=lo,muHi=hi,path=pa,off=of,shift=shift,quadratic=quadratic,Bs=Bs,hb=hb,half=half,Btot=total,rateA=rateA,rateB=rateB,billA=self.bill(rateA),billB=self.bill(rateB))

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('--output',type=Path,default=OUT/'BASELINE-BILL.json',help='new receipt path; existing receipts are never overwritten')
 args=ap.parse_args()
 if args.output.exists():raise SystemExit('Receipt exists; provide a fresh --output path to preserve historical evidence.')
 start=time.monotonic();b=Bill();v=b.total()
 assert 0<=v['shift'] and b.acc*v['muLo']<b.c
 assert v['billA']<=F(b.SN,100000)<1 and v['billB']<=F(b.SN,100000)<1
 fire_actual=sum(b.fire_term(k,q) for k in range(3) for q in range(1,129))+b.acc*b.last(2)
 assert fire_actual<=b.fire
 x_actual=sum(b.sh(2,k)*F(b.slot[k],b.Y[2])*sum(b.wF(k,q)*b.xB(k,q) for q in range(1,129)) for k in range(3))
 assert x_actual<=b.xM and b.m2X(1,b.xM)<=b.m2C and b.m2X(2,b.xM)<=5*b.m2C
 scale=2**127
 components={'hash_site_floor_c':b.c,'quadratic_shift_and_pair':v['quadratic'],'path':b.acc*v['path'],'high_load_mean':b.acc*v['muHi'],'firewall_reserved':b.fire,'half_known_roots':v['half'],'second_moment_and_extra_A':v['rateA']-v['Btot'],'second_moment_and_extra_B':v['rateB']-v['Btot']}
 terms=[]
 for q in range(1,129):
  r={'q':q,'firewall_actual_scaled':dec(sum(b.fire_term(k,q) for k in range(3))*scale)}
  if q<=64:
   mean=sum(b.mean_term(1,k,q) for k in range(3));r.update(mean_scaled_before_digest_acceptance=dec(mean*scale),mean_scaled_after_digest_acceptance=dec(b.acc*mean*scale),per_class_mean_scaled_after_acceptance=[dec(b.acc*b.mean_term(1,k,q)*scale) for k in range(3)])
  if q<=28:r.update(path_scaled=dec(b.acc*sum(b.path_term(k,q) for k in range(3))*scale),pair_off_before_quadratic_scaled=dec(sum(b.off_term(k,q) for k in range(3))*scale))
  terms.append(r)
 # Replace only already-computed q1..4 mean entries. All other terms are
 # intentionally held at baseline solely to measure local sensitivity;
 # this is neither a valid candidate upper bound nor a valid lower bound.
 rawmeans=json.loads((OUT/'TWO-FIELD-LOW-LOAD-MEANS.json').read_text())['means']
 newmeans={tuple(map(int,k.split(':'))):F(v) for k,v in rawmeans.items()}
 assert set(newmeans)=={(k,q) for k in range(3) for q in range(1,5)}
 sensitivities=[]
 for subset in [[1],[2],[3],[4],[1,2,3,4]]:
  delta=sum(b.mean_term(1,k,q,newmeans[k,q])-b.mean_term(1,k,q) for k in range(3) for q in subset)
  nv=b.total(muLo=v['muLo']+delta)
  sensitivities.append({'changed_loads':subset,'delta_acc_muLo_scaled':dec(b.acc*delta*scale),'billA_held_other_terms':dec(nv['billA']),'delta_billA':dec(nv['billA']-v['billA']),'still_below_one_in_incomplete_sensitivity':nv['billA']<1})
 result={
  'observed_utc':datetime.now(timezone.utc).isoformat(),'status':'EXACT_ACCEPTED_WHOLE_BILL_ARITHMETIC_REPRODUCED_NOT_NEW_LEAN_CHECK',
  'source_files':[{'path':p,'sha256':hashlib.sha256((BASE/p).read_bytes()).hexdigest()} for p in FILES],
  'baseline':{'Z':b.Z,'Y':b.Y,'counts':b.npos,'LD':b.LD,'acceptance_probability':dec(b.acc),'acceptance_probability_fraction':str(b.acc),'load_means':[dec(F(b.LD*s,b.Z)) for s in b.slot],
    'billA':dec(v['billA']),'billB':dec(v['billB']),'certificate_ceiling_SN_over100000':dec(F(b.SN,100000)),
    'spare_to_actual_contract_A':dec(1-v['billA']),'spare_to_actual_contract_B':dec(1-v['billB']),
    'billA_exact_fraction':str(v['billA']),'billB_exact_fraction':str(v['billB']),
    'acc_muLo_scaled':dec(b.acc*v['muLo']*scale),'shift_scaled':dec(v['shift']*scale),
    'components_scaled_by_2_pow127':{k:dec(z*scale) for k,z in components.items()},
    'firewall_actual_scaled':dec(fire_actual*scale),'firewall_reserved_scaled':dec(b.fire*scale),
    'cross_actual_scaled_by2_pow176':dec(x_actual*2**176),'cross_bound_XN':scalar('XN'),
    'second_moment_strong_over_bound':dec(b.m2X(1,b.xM)/b.m2C),'second_moment_weak_over_5bound':dec(b.m2X(2,b.xM)/(5*b.m2C))},
  'per_load_terms':terms,
  'two_field_q1_q4_mean_sensitivity_only':sensitivities,
  'sensitivity_limit':'Holds all uncomputed q5+ means, path, pair, firewall, second moment, price and shift witnesses at their old values except explicit muLo change. Not a candidate bound or certificate; a changed graph needs all these obligations redone.',
  'no_baseline_domination_admission_gate':True,'selected_candidate_changed':False,'Lean_executed':False,'seconds':time.monotonic()-start,
 }
 args.output.write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({'billA':result['baseline']['billA'],'billB':result['baseline']['billB'],'spareA':result['baseline']['spare_to_actual_contract_A'],'components':result['baseline']['components_scaled_by_2_pow127'],'sensitivities':sensitivities,'seconds':result['seconds']}),flush=True)

if __name__=='__main__':main()
