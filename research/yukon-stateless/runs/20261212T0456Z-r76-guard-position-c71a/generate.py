import json
R=json.load(open('capacity.json'));seen=set()
def emit(r,a,b,t,u):
 p=(r,len(a),len(b),t,u,*a,*b)
 if p not in seen: print(*p);seen.add(p)
# Compare all cheapest feasible splits with one guard, and the 0-guard competitors.
for row in R:
 if row['r']!=4 or not row['cheap']:continue
 _,a,b=row['cheap'];emit(4,a[1],b[1],a[2],b[2])
# Guard relocation along the R75 three-round and four-round low-cost profiles.
for r,c,t in [(3,[7]+[8]*6,24),(4,[5]*3+[6]*7,25)]:
 for i in range(len(c)+1):emit(r,c[:i]+[0]+c[i:],[],t,0)
