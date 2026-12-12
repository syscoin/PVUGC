const result=(function terminal(){
 const E=1443n,P=12891n;
 const results=[];let tests=0;
 function coeff(caps){let v=[1];for(const c of caps){let n=Array(v.length+c).fill(0);for(let i=0;i<v.length;i++)for(let a=0;a<=c;a++)n[i+a]+=v[i];if(!n.every(Number.isSafeInteger))throw Error("count unsafe");v=n;}return v}
 for(let d=1;d<=5;d++){const z=coeff(Array(d).fill(2));if(z.reduce((a,b)=>a+b,0)!==3**d||!z.every((x,i)=>x===z[z.length-1-i]))throw Error("check");tests++}
 for(let r=2;r<=4;r++){
  const d=3*r-1,k=d-1,budget=34*r-13,capacity=2*47**r;
  const oldN=E**BigInt(r-1)*(E+P),oldD=255n**BigInt(2*r)*2n**BigInt(3*r);
  const p=[];let profiles=0;
  for(let c=1;c<=13;c++)for(let a=0;a<=k;a++)for(let b=0;b<=k-a;b++){
   const caps=[...Array(a).fill(c),...Array(b).fill(c+1),...Array(k-a-b).fill(c+2)],sum=caps.reduce((s,x)=>s+x,0),v=coeff(caps);
   for(let t=0;t<v.length&&sum+t+d<=budget;t++){
    profiles++;let n=v[t];if(n<capacity)continue;
    const qN=2n,qD=(1n<<BigInt(d))*BigInt(n),ratio=Number(qN*oldD)/Number(qD*oldN);
    // r-1 depth3, final depth2; fixed last at depth2.
    const co=[];for(let j=0;j<r-1;j++)co.push(2,4,8);co.push(2);co.sort((a,b)=>a-b);
    const s=caps.slice().sort((a,b)=>b-a),cost=co.reduce((a,x,i)=>a+x*(s[i]+1),4);
    p.push({caps:[...caps,0],t,n,verify:sum+t+d,construction:cost,ratio,qN:String(qN),qD:String(qD),meanRank:2*255**r/n});
   }
  }
  p.sort((a,b)=>a.ratio-b.ratio);results.push({r,d,budget,capacity,profiles,feasible:p.length,old:{n:String(oldN),d:String(oldD)},best:p.slice(0,5),minCost:p.filter(x=>x.ratio<=1).sort((a,b)=>a.verify-b.verify||a.ratio-b.ratio).slice(0,3)});
 }
 return {tests,results,scope:"terminal cap zero, distinct-count screen for independent uniform word and route; fixed terminal is a plain authenticated sibling, not a proven secure shortening; q1 only, no full rank mapping, q2+ or executable costs"}
})();
console.log(JSON.stringify(result,null,2));
