#!/usr/bin/env python3
"""Exact arithmetic screen of digest acceptance, radix, wire and existing budget.

No candidate source is edited. This is not a new security or executable proof.
The signing recurrence is the accepted Next60.level envelope, with its published
cost rows held fixed. Radix rows check only guard/carry/cap/wire inequalities;
their search-cost tables, prime field and whole security bill remain unproved.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse, ast, hashlib, importlib.util, json, math, re, time

ROOT = Path('/workspace/scratch/bb891aeb2cdd')
SOURCE = Path('/tmp/yukon-r50-final-ae01/submission/ShrincsGolfCandidate')
BILL = ROOT / 'yukon-r50/security/absolute-bill-20261211T1320Z/baseline_bill.py'
OUT = Path(__file__).resolve().parent

def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    assert not a.output.exists(), 'Preserve prior receipts; choose a fresh output'
    started = time.monotonic()
    sp = importlib.util.spec_from_file_location('accepted_bill', BILL)
    mod = importlib.util.module_from_spec(sp); sp.loader.exec_module(mod)
    b = mod.Bill()
    sheet = (SOURCE / 'Match/Next60Num.lean').read_text()
    source = (SOURCE / 'Match/NumParam.lean').read_text()
    old_sheet = (SOURCE / 'S2795/Sheet.lean').read_text()
    assert 'def ZR : ℚ := 1 + 29613885/10^13' in old_sheet
    zr = 1 + F(29613885, 10**13)
    def seq(n, text=sheet):
        return ast.literal_eval(re.search(r'^def '+n+r' .*?:= (\[.*\])$', text, re.M)[1])
    def ceil(x): return (x.numerator + x.denominator - 1) // x.denominator
    ws, ab, old_u = seq('ws'), seq('ab'), seq('U')
    z = [F(x[3], 10**12) * 2**x[1] for x in ws]
    k = [F(x, 10**10) for x in ab]
    acc_unit = b.acc / mod.scalar('K_MSG')
    qprod = (2**mod.scalar('W1') // (mod.scalar('O1')*mod.scalar('O3')*255**3)) * (2**mod.scalar('W3')//255**6)
    assert qprod//mod.scalar('T_MSG') == 3998
    assert all((SOURCE/p).read_bytes() == (mod.BASE/p).read_bytes() for p in ['Match/NumParam.lean','Match/NumSheet.lean','S2795/Sheet.lean'])
    def rhs(j, acc, u, unext):
        r = F(j*6,b.Z3); t = r*F(6,b.Z1)/512
        return zr*((1-acc)*u+acc*(r*u+k[4]*(k[0]+k[1]*unext)+t*z[15]*(k[2]+k[3]*unext)))
    # Reproduce every accepted level inequality, not only its final total.
    assert old_u[26] == 10**6
    assert all(rhs(j,b.acc,F(old_u[j],10**6),F(old_u[j+1],10**6)) <= F(old_u[j],10**6) for j in range(26))
    assert z[0]*zr*F(old_u[0],10**6) <= 2**16
    def moment(K):
        acc=acc_unit*K; u=[F(0)]*26+[F(1)]
        for j in range(25,-1,-1):
            r=F(j*6,b.Z3); t=r*F(6,b.Z1)/512
            den=1-zr*(1-acc+acc*r)
            if den<=0: return None
            need=zr*acc*(k[4]*(k[0]+k[1]*u[j+1])+t*z[15]*(k[2]+k[3]*u[j+1]))/den
            u[j]=F(ceil(need*10**6),10**6)
        assert all(rhs(j,acc,u[j],u[j+1])<=u[j] for j in range(26))
        return z[0]*zr*u[0], [int(x*10**6) for x in u]
    # The solved recurrence increases as K decreases while denominators stay
    # positive; all its coefficients and the terminal potential are nonnegative.
    lo,hi=1,3998
    while lo<hi:
        mid=(lo+hi)//2; v=moment(mid)
        if v is not None and v[0]<=2**16: hi=mid
        else: lo=mid+1
    K_moment=lo; accepted=moment(lo); rejected=moment(lo-1)
    assert accepted[0]<=2**16 and rejected is not None and rejected[0]>2**16
    K_fuel=max(ceil(F(340,1)/(2**26*F(13,16)*acc_unit)),
               ceil(F(340*2**256,2**26*b.Y[2]*(2**52*255**15)*(2**mod.scalar('W2')//255**6))))
    assert K_fuel<=K_moment<=3998
    # Exact raw-plus-small wire bound from Match.NumSheet; one removed chain
    # field means minus121 raw bits and minusone factor A in this count only.
    mb=seq('mb',source); rr=mod.natfn('R',5); clo=mod.natfn('CLO',4)
    raw=97+121*133+(120*8-sum(mb[0]))+(120*9-sum(mb[1]))+(120*8-sum(mb[2]))+(120*7-(sum(mb[3])-mb[3][0]))+(120*4-sum(mb[4]))+mod.scalar('TLO')+sum(clo)
    nx=mod.natfn('NX',4); ns=mod.natfn('NS',4); B=mod.natfn('B',4); old_cr=mod.natfn('CR',4)
    def wire(A,H,THI,CHI,removed):
        count=2**(raw-121*removed)*H*A**(168-removed)*math.prod(rr)*THI*math.prod(CHI)
        bits=count.bit_length()-1
        size=max(1,(bits+7)//8)
        while count*101>2**(8*size)*100:size+=1
        assert count*101<=2**(8*size)*100 and (size==1 or count*101>2**(8*(size-1))*100)
        return size, count
    base_size, base_count=wire(135,143,164,mod.natfn('CHI',4),0)
    assert base_size==2758 and base_count*101<=2**(8*2758)*100 and base_count>2**(8*2757)
    rows=[]
    for A in range(129,172):
        c=F(2**59+A,A*2**179)
        guard=[H for H in range(A+1,256) if F(1,H*2**121)+F(1,2**128)+F(1,2**184)<=c]
        if not guard:continue
        H=min(guard);kh=2**24//A;ct=[A*2**120//x for x in nx]
        chi=[ceil(F(A*2**120,t*2**cl)) for t,cl in zip(ct,clo)]
        cr=[ceil(F(2*bb*6931471808*(2**144)**2,(2*(kh*n)*2**144+(kh*n)**2)*10**10)) for bb,n in zip(B,ns)]
        assert all(0<t*x<=A*2**120<(t+1)*x and kh*t*x<2**144-1 for t,x in zip(ct,nx))
        assert all(A*2**120<=t*h*2**cl for t,h,cl in zip(ct,chi,clo))
        for label,K in [('old_acceptance',3998),('existing_moment_floor',K_moment),('completeness_floor',K_fuel)]:
            # Highest T for this exact K minimizes the carried remainder radix.
            T=qprod//K;assert qprod//T==K
            thi=ceil(F(A*2**(120-mb[3][0]),T*2**mod.scalar('TLO')))
            size,count=wire(A,H,thi,chi,1)
            rows.append(dict(A=A,H1=H,CT=ct,CHI=chi,minimum_CR=cr,max_CR_ratio=max(F(c,o) for c,o in zip(cr,old_cr)),K_MSG=K,T_MSG=T,THI=thi,acceptance_label=label,wire_bytes_if_one_complete_chain_field_removed=size,wire_bits_delta_vs2758=math.log2(F(count,base_count)),hash_charge_scaled=c*2**127,prime_field_and_search_rows_checked=False))
    def convert(value):
        if isinstance(value,F):return {'fraction':str(value),'decimal':mod.dec(value)}
        if isinstance(value,dict):return {k:convert(v) for k,v in value.items()}
        if isinstance(value,list):return [convert(v) for v in value]
        return value
    result=dict(kind='EXACT_DIGEST_RADIX_AND_FIXED_COST_ENVELOPE_SCREEN_NOT_CANDIDATE_PROOF',
      source_files={p:sha(SOURCE/p) for p in ['Match/NumParam.lean','Match/NumSheet.lean','Match/Next60Num.lean','S2795/Sheet.lean','Match/Machine/IfaceSign.lean']},
      original_acceptance=b.acc,expected_message_trials=1/b.acc,original_fuel_lhs=2**26*F(13,16)*b.acc,
      existing_level_inequalities_reproduced=26,original_moment_ratio=z[0]*zr*F(old_u[0],10**6)/2**16,
      regenerated_original_moment_ratio=moment(3998)[0]/2**16,
      min_K_under_existing_cost_rows=K_moment,existing_cost_acceptance_ratio=F(K_moment,3998),
      boundary_passing_moment_ratio=accepted[0]/2**16,boundary_passing_potential_integer_grid=accepted[1],
      adjacent_failing_moment_ratio=rejected[0]/2**16,
      min_K_under_both_existing_fuel_inequalities=K_fuel,completeness_acceptance_ratio=F(K_fuel,3998),
      max_T_under_existing_cost_rows=qprod//K_moment,max_T_under_existing_fuel=qprod//K_fuel,
      radix_rows=rows,radix_rows_count=len(rows),
      limits=['Wire figures condition on deleting exactly one121-bit-plus-A-radix field, with all other layout retained. They are not complete scheme sizes.',
        'The moment envelope is sufficient and conservative. Failure is failure of this existing proof envelope, not an attack or an impossibility theorem.',
        'A changed FTS graph needs new cost rows, coverage/path/pair/firewall and adaptive-load bounds. Radix rows need new prime-field and search proofs.',
        'No new executable images, complete Lean certificate or official verification were produced by this screen.'],
      candidate_source_changed=False,Lean_executed=False,seconds=time.monotonic()-started)
    a.output.write_text(json.dumps(convert(result),indent=2)+'\n')
    print(json.dumps(convert({k:result[k] for k in ['min_K_under_existing_cost_rows','existing_cost_acceptance_ratio','boundary_passing_moment_ratio','adjacent_failing_moment_ratio','min_K_under_both_existing_fuel_inequalities','completeness_acceptance_ratio','max_T_under_existing_cost_rows','max_T_under_existing_fuel','radix_rows_count','seconds']})))

if __name__=='__main__':main()
