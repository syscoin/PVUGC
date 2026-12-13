const result=(function fusion(){
 const wt=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
 function words(caps,sum){const a=[];function go(p,s){if(p.length===caps.length){if(s===0)a.push(p);return;}for(let i=0;i<=Math.min(caps[p.length],s);i++)go([...p,i],s-i)}go([],sum);return a}
 const old=words([8,8,6],9);let E=0,P=0;for(let i=0;i<old.length;i++){E+=wt[i]*wt[i];for(let j=0;j<old.length;j++)if(old[j][0]>=old[i][0]&&old[j][1]>=old[i][1])P+=wt[i]*wt[j]}
 const oldQ=(r)=>({n:(BigInt(E)**BigInt(r-1)*BigInt(E+P)).toString(),d:(255n**BigInt(2*r)*2n**BigInt(3*r)).toString()});
 // Count exact prefix-dominance pairs for the entire uniform fixed-sum book.
 // For first n-1 coordinates require source>=target. Last is unrestricted.
 // Float64 integer arithmetic only, guarded by safe integer assertions.
 function count(caps,Tmax){
  let d=Tmax+1,v=new Float64Array(d);v[0]=1;
  let h=new Float64Array(d*d);h[0]=1;
  for(let k=0;k<caps.length;k++){let cap=caps[k],v2=new Float64Array(d),h2=new Float64Array(d*d);
   for(let i=0;i<d;i++)if(v[i])for(let a=0;a<=cap&&a+i<d;a++)v2[a+i]+=v[i];
   for(let i=0;i<d;i++)for(let j=0;j<d;j++){let x=h[i*d+j];if(!x)continue;for(let a=0;a<=cap&&a+i<d;a++)for(let b=k===caps.length-1?0:a;b<=cap&&j+b<d;b++)h2[(i+a)*d+j+b]+=x}
   v=v2;h=h2;
  }
  const out=[];for(let t=0;t<d;t++){let n=v[t],p=h[t*d+t];if(!Number.isSafeInteger(n)||!Number.isSafeInteger(p))throw Error("unsafe");out.push([n,p])}return out;
 }
 let tests=0;for(let d=1;d<=4;d++)for(let t=0;t<=2*d;t++){let caps=Array(d).fill(2),book=words(caps,t),p=0;for(let a of book)for(let b of book)if(a.slice(0,-1).every((x,i)=>x<=b[i]))p++;let z=count(caps,t)[t];if(z[0]!==book.length||z[1]!==p)throw Error("count");tests++}
 const check=count([5,5,5,5,5,5],15)[15];if(check[0]!==4332||check[0]+check[1]!==200385)throw Error("R73");
 const ref=oldQ(3),ref2=oldQ(2);if(ref2.n!=="20683962"||ref2.d!=="270608040000")throw Error("old");
 const vLimit=s=>Math.floor(4121*s/5024),delta=vLimit(2757)-vLimit(2741),budget=102-delta;
 const profiles=[];let capFamilies=0,totalProfiles=0;
 // Near-uniform caps: prefix 7 coords vary within c..c+2, last independently c-1..c+3.
 // Prefix count invariant to permutation. Costs are ordered separately for tree construction.
 for(let c=3;c<=9;c++)for(let a=0;a<=7;a++)for(let b=0;b<=7-a;b++)for(let last=Math.max(0,c-1);last<=c+3;last++){
  const caps=[...Array(a).fill(c),...Array(b).fill(c+1),...Array(7-a-b).fill(c+2),last],sum=caps.reduce((s,x)=>s+x,0);
  const T=Math.min(sum,budget-sum-8);if(T<0)continue;capFamilies++;
  const rows=count(caps,T);
  for(let t=0;t<=T;t++){totalProfiles++;const [n,p]=rows[t];if(n<2*47**3)continue;
   const nq=BigInt(n+p),dq=256n*BigInt(n)**2n,ratio=Number(nq)/Number(dq)/(Number(ref.n)/Number(ref.d));
   // At a fixed 3+3+2 depth split, place larger first-seven caps on cheaper nodes.
   // Last coordinate fixed at depth2, cost includes one initial/merge hash per child.
   let coeff=[2,4,8,2,4,8,2].sort((x,y)=>x-y),prefix=caps.slice(0,-1).sort((x,y)=>y-x);
   const construction=coeff.reduce((s,x,i)=>s+x*(prefix[i]+1),4*(last+1));
   profiles.push({caps,t,n,p,ratio,verify:sum+t+8,construction,rankMean:2*255**3/n,nq:nq.toString(),dq:dq.toString()});
  }
 }
 profiles.sort((a,b)=>a.ratio-b.ratio);const fronts=[];for(const p of profiles){if(!fronts.some(x=>x.verify<=p.verify&&x.construction<=p.construction&&x.ratio<=p.ratio))fronts.push(p)}
 return {tests,old:{E,P,q2:ref2,q3:ref},vLimit:[vLimit(2757),vLimit(2741)],delta,budget,capFamilies,totalProfiles,capacityFeasible:profiles.length,best:profiles.slice(0,12),pareto:fronts.slice(0,30),scope:"near-uniform prefix cap families, uniform words/routes, q1 conditional direct availability only; distinct capacity 2*47^3 is a model screen, not an actual 256-bit mapping; 3+3+2 construction ledger conditional on independent unchanged binary subtrees; no adaptive proof or images"}
})();
console.log(JSON.stringify(result,null,2));
