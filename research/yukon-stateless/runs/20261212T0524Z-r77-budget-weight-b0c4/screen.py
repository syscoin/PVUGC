from math import comb
import json

def counts(caps):
    a=[1]
    for c in caps:
        b=[0]*(len(a)+c)
        for i,v in enumerate(a):
            for j in range(c+1): b[i+j]+=v
        a=b
    return a

def balance(n,s):return [s//n]*(n-s%n)+[s//n+1]*(s%n)
# Same wire element count 3*r-1, but final element is a guard at leaf (no route bit).
# Model includes one extra compression to bind child root and guard, and exact 13-call refund.
# Distinct capacity criterion 4*47**r: one additional lost route bit compared to R74.
profiles=[]; best={}; evaluated=0
for r in [3,4]:
    d=3*r-1; required=4*47**r
    for g in range(0,9):
        for s in range(d-1,34*r-13-d-1-g+1):
            cap=balance(d-1,s)+[g]
            for t,N in enumerate(counts(cap)):
                cost=s+g+t+d+1
                if cost>34*r-13:break
                evaluated+=1
                if N<required:continue
                key=(r,g,cost)
                if key not in best or best[key][0]<N:best[key]=(N,t,cap)
    # Include min-cost feasible and largest-capacity profile per guard.
    for g in range(9):
        candidates=[(cost,N,t,cap) for (rr,gg,cost),(N,t,cap) in best.items() if rr==r and gg==g]
        if not candidates:continue
        for cost,N,t,cap in [min(candidates,key=lambda x:(x[0],-x[1])),max(candidates,key=lambda x:x[1])]:
            if (r,t,cap) not in profiles:profiles.append((r,t,cap))
print(json.dumps({'evaluated':evaluated,'feasible_cost_classes':len(best),'selected':profiles,'required':{r:4*47**r for r in [3,4]}},indent=2),file=__import__('sys').stderr)
for r,t,cap in profiles:print(r,t,*cap)
