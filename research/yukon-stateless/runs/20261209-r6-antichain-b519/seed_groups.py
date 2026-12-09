from math import comb, log2
from functools import lru_cache
from itertools import product
# Conditional WOTS alphabet cardinality. Each group contains k independent
# chains derived from one independent seed. Exactly t groups disclose the seed
# (all k suffixes at cap). Others cannot all be at cap, for canonical encoding.
@lru_cache(None)
def coef(n,c,v):
    if v<0 or v>n*c:return 0
    if n==0:return int(v==0)
    return sum((-1)**j*comb(n,j)*comb(v-j*(c+1)+n-1,n-1) for j in range(min(n,v//(c+1))+1))

def count(k,g,s,t,c,v):
    a=g-t; d=k*a+s; r=v-k*t*c
    if r<0:return 0
    return comb(g,t)*sum((-1)**j*comb(a,j)*coef(d-k*j,c,r-k*j*c) for j in range(a+1))

def exhaust():
    cases=0
    for k in (2,3):
      for g in (1,2):
       for s in (0,1):
        for c in (1,2):
         for t in range(g+1):
          hist={}
          for w in product(range(c+1),repeat=k*g+s):
           if sum(all(x==c for x in w[i*k:(i+1)*k]) for i in range(g))==t:
            hist[sum(w)]=hist.get(sum(w),0)+1
          for v in range((k*g+s)*c+1):
           assert count(k,g,s,t,c,v)==hist.get(v,0),(k,g,s,t,c,v)
           cases+=1
    return cases

# Upper bound for any rank <= V, with the same uniform chain cap, by
# ignoring exclusions of additional full groups and using the best rank.
# Search all arities, counts, singles fitting the transmitted-field ceiling.
# Charge chain build only (ignore seed derivation to make rejection stronger).
# V includes at least one seed expansion per group, but this screen grants it free.
K0=3932138059078085353945536883126920
K1=3314937321959258818499682779276580
KMIN=45431606191426968608694723229580

def screen(W,V,B):
    best=None; by_k={}; trials=0; pass_upper=0; near=[]
    for k in range(2,9):
     for g in range(1,W+1):
      for t in range(1,g+1):
       for s in range(W-(k*g-(k-1)*t)+1):
        L=k*g+s; fields=L-(k-1)*t; d=L-k*t
        if d<1:continue
        # if B is None, V limits c (selected full groups)
        cmax=V//(k*t)
        if B is not None:cmax=min(cmax,B//L)
        for c in range(1,cmax+1):
         r=min(d*c//2,V-k*t*c)
         if r<0:continue
         # Cheap unbounded alphabet count before inclusion-exclusion
         n=comb(g,t)*comb(r+d-1,d-1)
         trials+=1
         if best and n<=best[0] and n<KMIN:continue
         n=comb(g,t)*coef(d,c,r)
         if n>=KMIN:pass_upper+=1
         row=(n,k,g,s,t,c,L,fields,r+k*t*c)
         if best is None or row>best:best=row
         if k not in by_k or row>by_k[k]:by_k[k]=row
    return best,by_k,trials,pass_upper

def main():
 print('exhaustive coefficient comparisons',exhaust(),flush=True)
 for name,W,V,B,K in [('top-save1',21,399,950,K1),('top-save2',20,399,950,K1),('top-save3',19,399,950,K1),('lower-save1',20,444,None,K0),('lower-save2',19,444,None,K0),('lower-save3',18,444,None,K0),('top-no-save',22,399,950,K1)]:
    b,by,trials,p=screen(W,V,B)
    n,k,g,s,t,c,L,fields,v=b
    exact=count(k,g,s,t,c,v)
    print(name,'trials',trials,'relaxed passing min',p,'best',b,'log2 upper',log2(n),'log2 exact',log2(exact) if exact else None,'reference bits',log2(K),'minimum bits',log2(KMIN),'exact best ref pass',exact>=K,flush=True)
if __name__=='__main__':main()
