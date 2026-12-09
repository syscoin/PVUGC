from itertools import product
import subprocess
for h,c,g in [(1,1,1),(1,2,3),(2,2,3),(3,2,2),(3,3,2),(4,2,3)]:
 rows=subprocess.check_output(['./forest',str(h),str(c),str(g)],text=True).splitlines()
 for row in rows:
  _,_,_,s,N,K=map(int,row.split());W=[a for a in product(*([range(c+1)]*h+[range(1,g+1)])) if sum(a)==s]
  count=sum(all(t<=max(x,y) for t,x,y in zip(T,A,B)) for T,A,B in product(W,repeat=3))
  assert len(W)==N and count==K,(h,c,g,s,N,K,count)
 print('pass',h,c,g,len(rows))
