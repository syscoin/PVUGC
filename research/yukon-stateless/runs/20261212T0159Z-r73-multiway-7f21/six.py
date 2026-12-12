from coverage import words,evaluate
import numpy as np,json
base=json.load(open('coverage.json'))['base']
profiles=[]
for caps,total in [([5,5,6,6,6,6],15),([6,6,6,6,5,5],15),([6,6,6,6,6,6],13),([5,5,5,5,5,5],15)]:
    b=words(caps,total);v=evaluate(b,np.ones(len(b),dtype=np.int64),[2]*6)
    v.update(caps=caps,total=total,cost=sum(caps)+total+6,ratios=[int(x['n'])*int(y['d'])/(int(x['d'])*int(y['n'])) for x,y in zip(v['prob'],base['prob'])]);profiles.append(v)
print(json.dumps(profiles,indent=2))
