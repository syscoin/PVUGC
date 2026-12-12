"""Exact integer relaxation for fixed top-tree matched-child encodings.
No cryptographic implementation or Lean theorem. Python 3 stdlib only.
"""
from math import comb, log2
import json
L=416
BASE=L*(22*42+2)+104*5
BUDGET=395263
# Completeness delta=2^-128. Overlap <= L oracle calls with fixed leaf work.
ALLOW=BUDGET-BASE+L+1  # round upward even after failure allowance
SCALE=1024
D=1<<128
RMAX=10
M=127

def f(r,b):
    """Floor(SCALE * max_q [q(1-delta)-C(q,r+1)*2^-b])."""
    # Increment at q is 1-delta-C(q,r)*2^-b.
    cap=(1<<b)*(D-1)
    hi=1
    while comb(hi,r)*D<=cap: hi*=2
    lo=0
    while hi-lo>1:
        mid=(lo+hi)//2
        if comb(mid,r)*D<=cap: lo=mid
        else: hi=mid
    q=hi
    num=q*(D-1)*(1<<b)-comb(q,r+1)*D
    return SCALE*num//(D*(1<<b))

# If a single group costs > all allowance, omit it. The cost is monotone in b.
opts={}
for r in range(2,RMAX+1):
    a=[]
    for b in range((r-1)*M+1):
        v=f(r,b)
        if v>ALLOW*SCALE: break
        a.append((b,v))
    opts[r]=a

# Lambda expressed as u/16, objective scaled by SCALE*16.
# Minimize sum of (descendant count * node wire bits) + lambda * total cost.
# A valid tree has total lower-bound cost <= ALLOW. Thus DP - lambda*ALLOW
# is a lower bound on total path bits across all leaves.
def solve(u,nmax=L,rmax=RMAX):
    mul=16*SCALE
    inf=10**30
    dp=[inf]*(nmax+1); dp[1]=0
    # part[r][n] = min sum dp for r positive parts totalling n.
    part=[[inf]*(nmax+1) for _ in range(rmax+1)]
    part[1][1]=0
    pick=[None]*(nmax+1)
    split=[[0]*(nmax+1) for _ in range(rmax+1)]
    for n in range(2,nmax+1):
        best=inf
        for r in range(2,min(rmax,n)+1):
            p=min((dp[i]+part[r-1][n-i],i) for i in range(1,n-r+2))
            part[r][n],split[r][n]=p
            local,b=min((n*((r-1)*M-b)*mul+u*v,b) for b,v in opts[r])
            z=p[0]+local
            if z<best: best=z; pick[n]=(r,b)
        dp[n]=best; part[1][n]=best
    def sizes(r,n):
        if r==1:return [n]
        i=split[r][n];return [i]+sizes(r-1,n-i)
    def shape(n):
        if n==1:return (0,0,{},0)
        r,b=pick[n]; ch=[shape(i) for i in sizes(r,n)]
        ar={r:1};
        for _,_,a,_ in ch:
            for k,v in a.items(): ar[k]=ar.get(k,0)+v
        w=(r-1)*M-b
        return (n*w+sum(x[0] for x in ch),f(r,b)+sum(x[1] for x in ch),ar,w+max(x[3] for x in ch))
    wire,cost,ar,wmax=shape(nmax)
    assert dp[nmax]==wire*mul+u*cost
    return {'u':u,'lambda':u/16,'rmax':rmax,'objective_scaled':dp[nmax],
            'dual_numerator':dp[nmax]-u*ALLOW*SCALE,'dual_denominator':mul*nmax,
            'avg_path_lower':(dp[nmax]-u*ALLOW*SCALE)/(mul*nmax),
            'minimizer':{'avg_wire':wire/nmax,'cost_floor':cost/SCALE,'arity_counts':ar,'max_wire':wmax}}

def small_brute(n,rmax,u):
    from functools import lru_cache
    def parts(n,r):
        if r==1:yield (n,);return
        for i in range(1,n-r+2):
            for p in parts(n-i,r-1):yield (i,)+p
    @lru_cache(None)
    def go(n):
        if n==1:return 0
        return min(sum(go(i) for i in p)+min(n*((r-1)*M-b)*16*SCALE+u*v for b,v in opts[r])
                   for r in range(2,min(rmax,n)+1) for p in parts(n,r))
    return go(n)

if __name__=='__main__':
    # Verify maximizer formula against direct sums for small savings.
    tests=0
    for r in range(2,7):
        for b in range(9):
            s=0;q=0
            while (D-1)*(1<<b)-comb(q,r)*D>0:
                s+=(D-1)*(1<<b)-comb(q,r)*D;q+=1
            assert f(r,b)==SCALE*s//(D*(1<<b));tests+=1
    for n in range(2,9):
        for u in [0,1,16,100]:
            assert solve(u,n,4)['objective_scaled']==small_brute(n,4,u);tests+=1
    us=[0,1,2,4,8,12,16,24,32,48,64,96,128,192,256,384,512,768,1024]
    rows=[solve(u) for u in us]
    best=max(rows,key=lambda x:x['avg_path_lower'])
    # refine around best grid point, deterministic.
    k=us.index(best['u']); lo=us[max(0,k-1)];hi=us[min(len(us)-1,k+1)]
    refine=sorted(set(range(lo,hi+1,max(1,(hi-lo)//24)))-set(us))
    rows += [solve(u) for u in refine]
    best=max(rows,key=lambda x:x['avg_path_lower'])
    binary=solve(best['u'],rmax=2)
    ref_deep=9*(120+log2(140))-sum([19,7,6,5,4,3,4]);ref_shallow=8*(120+log2(140))-sum([19,7,6,5,4,3])
    # More conservative integer upper on reference deep wire: ceil(9*log2(140)) + 1080 - 48 = 1097.
    ref_deep_upper=1080-48+(140**9-1).bit_length()
    # Exclude r>=11 from a tree with every path <= ref_deep_upper: q<2^15,
    # relation probability by q <= 2^(15r - ((r-1)*127 - ref_deep_upper)).
    # q=2*(ALLOW+1) covers all groups with mean <=ALLOW+rounding. 
    assert 2*(ALLOW+1)<2**15
    assert 15*11-((11-1)*M-ref_deep_upper)<-2
    out={'leaves':L,'base':BASE,'budget':BUDGET,'allow_group_floor':ALLOW,'scale':SCALE,
         'small_checks':tests,'max_savings_per_arity':{r:a[-1][0] for r,a in opts.items()},
         'ref_deep_bits':ref_deep,'ref_deep_upper_bits':ref_deep_upper,'ref_shallow_bits':ref_shallow,
         'ref_mean_bits':(320*ref_deep+96*ref_shallow)/416,
         'best':best,'binary_at_same_dual':binary,'optimistic_max_uniform_saving_bits':ref_deep_upper-best['avg_path_lower'],
         'excludes_uniform_128_bit_saving': best['dual_numerator']>(ref_deep_upper-128)*best['dual_denominator'],
         'rows':rows,'coarse_us':us,'refine_us':refine}
    print(json.dumps(out,indent=2))
