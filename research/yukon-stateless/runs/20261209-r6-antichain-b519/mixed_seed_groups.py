from seed_groups import *
@lru_cache(maxsize=50000)
def mixed(n,c,s,a,r):
    d=n+s
    if r<0 or r>n*c+s*a:return 0
    if d==0:return int(r==0)
    return sum((-1)**(i+j)*comb(n,i)*comb(s,j)*comb(r-i*(c+1)-j*(a+1)+d-1,d-1)
               for i in range(min(n,r//(c+1))+1)
               for j in range(min(s,(r-i*(c+1))//(a+1))+1))

def mixed_screen(W,V,B):
    best=None; trials=0; pass_upper=0
    for k in range(2,9):
     for g in range(1,W+1):
      for t in range(1,g+1):
       for s in range(W-(k*g-(k-1)*t)+1):
        L=k*g+s; fields=L-(k-1)*t; n=k*(g-t);d=n+s
        if d<1:continue
        cmax=V//(k*t)
        if B is not None:cmax=min(cmax,B//(k*g))
        for c in range(1,cmax+1):
         # Round singleton cap up and give extra capacity free, a relaxation.
         a=V if B is None else (max(0,B-k*g*c)+s-1)//s if s else 0
         r=min((n*c+s*a)//2,V-k*t*c)
         if r<0:continue
         ub=comb(g,t)*comb(r+d-1,d-1)
         trials+=1
         if best and ub<=best[0] and ub<KMIN:continue
         cnt=comb(g,t)*mixed(n,c,s,a,r)
         if cnt>=KMIN:pass_upper+=1
         row=(cnt,k,g,s,t,c,a,L,fields,r+k*t*c)
         if best is None or row>best:best=row
    return best,trials,pass_upper

def test():
 cases=0
 for n in range(4):
  for s in range(4):
   for c in range(1,4):
    for a in range(1,4):
     hist={}
     for w in product(*([range(c+1)]*n+[range(a+1)]*s)):
      hist[sum(w)]=hist.get(sum(w),0)+1
     for r in range(n*c+s*a+1):
      assert mixed(n,c,s,a,r)==hist.get(r,0)
      cases+=1
 return cases
if __name__=='__main__':
 print('mixed coefficient crosschecks',test(),flush=True)
 for name,W,V,B,K in [('top-save1',21,399,950,K1),('top-save2',20,399,950,K1),('top-save3',19,399,950,K1),('lower-save1',20,444,None,K0),('lower-save2',19,444,None,K0),('lower-save3',18,444,None,K0),('top-no-save',22,399,950,K1)]:
    b,trials,p=mixed_screen(W,V,B)
    cnt,k,g,s,t,c,a,L,fields,v=b
    print(name,'trials',trials,'relaxed passing min',p,'best',b,'log2 upper',log2(cnt),'reference bits',log2(K),'minimum bits',log2(KMIN),'upper best ref pass',cnt>=K,flush=True)
