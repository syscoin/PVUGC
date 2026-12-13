const weights={"wt0":[12,5,3,2,2,2,3,5,8,5,3,2,2,2,2,3,4,3,2,2,1,1,2,3,2,2,1,1,1,2,2,2,1,2,2,2,2,1,3,3,3,3,5,2,2,1,1,2,2,5,3,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,3,3,1,1,1,1,2,2,2,1,1,1,1,1,1,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,1,1,1,1,1,2],"wt1":[1,2,3,1,1,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,2,2,2,2,1,2,2,2,2,2,2,3,3,3,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,2,2,1,1,2,2,2,2,2,2,2,2,2,2,3,2,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,1,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,2,1,1,1,2,1,1,1,1,1,2,2,2,2,2,1,1,2,1,1],"wtM":[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],"wt14":[5,4,4,3,3,2,2,2,2,1,1,1,0,4,4,4,3,3,3,2,2,2,2,1,1,1,4,3,3,3,3,3,2,2,2,2,2,2,1,3,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,2,2,2,2,2,2,2,2,3,3,0,0,1,1,1,2,2,2,2,3,3,3,2,0,0,0,1,1,1,2,2,2,3,3,3,0,0,0,0,1,1,2,2,3,3,3]};
function experiment(weights){
 const assert=(v,m)=>{if(!v)throw Error(m)}, sum=a=>a.reduce((s,x)=>s+x,0n), ratio=(a,b)=>b?Number(a*10n**12n/b)/1e12:null;
 const cfg=[[[5,6,8,8],8,weights.wt0,4],[[6,7,7,4],9,weights.wt1,4],[[8,8,6],9,weights.wtM,3],[[9,12,19],19,weights.wt14,2]];
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(const x of words(c.slice(1),e-i))a.push([i,...x]);return a}
 let cells=0, literal=0, tiny=0;
 function book([caps,E,wt,L],last){
  const ws=words(caps,E),D=caps.length,F=(1<<D)-1,a=1<<L,M=wt.reduce((s,x)=>s+x,0);
  assert(ws.length===wt.length,"weight length");
  function pref(x,y){return x===y?L:L-1-Math.floor(Math.log2(x^y))}
  function mask(t,h,c){if(c<0)return 0;let m=0;for(let d=0;d<D;d++)if((d<c&&t[d]<=h[d])||(d===c&&c<L)||(last&&d===2&&c===L&&t[d]<=h[d])||(last&&d===2&&c>=1&&t[2]===0&&h[1]===caps[1]))m|=1<<d;return m}
  function known(x,y,z){let m=0;for(let d=0;d<L;d++){let size=1<<(L-d-1),lo=((x>>(L-d-1))^1)*size;let ok=true;for(let v=lo;v<lo+size;v++)if(v!==y&&v!==z){ok=false;break}if(ok)m|=1<<d}return m}
  const hist=ws.map(t=>Array.from({length:L+2},(_,i)=>{let h=Array(F+1).fill(0);for(let j=0;j<ws.length;j++)h[mask(t,ws[j],i-1)]+=wt[j];return h}));
  let cache=new Map();
  function count(i,c1,c2,k){let key=[i,c1,c2,k].join(",");if(cache.has(key))return cache.get(key);let n=0;const h1=hist[i][c1+1],h2=hist[i][c2+1];for(let m=0;m<=F;m++)if(h1[m])for(let l=0;l<=F;l++)if(h2[l]&&(m|l|k)===F)n+=h1[m]*h2[l];cache.set(key,BigInt(n));return BigInt(n)}
  for(let i of [0,Math.floor(ws.length/2),ws.length-1])for(let c1 of [0,L])for(let c2 of [-1,0,L])for(let k of [0,1]){let n=0;for(let j=0;j<ws.length;j++)for(let l=0;l<ws.length;l++)if((mask(ws[i],ws[j],c1)|mask(ws[i],ws[l],c2)|k)===F)n+=wt[j]*wt[l];assert(BigInt(n)===count(i,c1,c2,k),"literal");literal++}
  const same=ws.map((t,i)=>Array.from({length:a},(_,x)=>{let v=Array(a).fill(0n);for(let y=0;y<a;y++)for(let z=0;z<a;z++)if(y===x||z===x)v[y===x?z:y]+=count(i,pref(x,y),pref(x,z),known(x,y,z));return v}));
  const other=ws.map((t,i)=>Array.from({length:a},(_,x)=>{let v=Array(a).fill(0n);for(let y=0;y<a;y++)for(let z=0;z<a;z++)if(y===x||z===x)v[y===x?z:y]+=count(i,pref(x,y),-1,known(x,y,z));return v}));
  const outside=ws.map((_,i)=>count(i,L,-1,0));
  const term=ws.map((_,i)=>Array.from({length:a},(_,x)=>{let s=0n,o=0n;for(let y=0;y<a;y++)for(let z=0;z<a;z++){s+=count(i,pref(x,y),pref(x,z),0);o+=count(i,pref(x,y),-1,0)}return [s,o]}));
  // Retain primitive for independent literal small-path check.
  return {a,ws,wt,M,F,L,same,other,outside,term,mask,pref,known};
 }
 const B=cfg.map((c,i)=>book(c,i===3));
 const max=a=>a.reduce((m,v)=>v>m?v:m,0n);
 function fixed(bs,W,t0,ls,is){
  const path=[t0];for(let r=0;r<bs.length-1;r++)path.push((bs[r].a*path[r]+ls[r])%W[r+1]);
  let r=bs.length-1, b=bs[r],t=path[r], [s,o]=b.term[is[r]][ls[r]], dp=Array.from({length:W[r]},(_,i)=>i===t?s:o);
  for(r--;r>=0;r--){
   b=bs[r];t=path[r];const G=W[r+1]/b.a,g=t%G,x=ls[r],tn=path[r+1],i=is[r];
   let same=0n,inside=0n;for(let v=0;v<b.a;v++){let n=dp[g*b.a+v];same+=b.same[i][x][v]*n;inside+=b.other[i][x][v]*n}
   let vals=Array(G).fill(0n);for(let h=0;h<G;h++)if(h!==g){let n=0n;for(let v=0;v<b.a;v++)n+=dp[h*b.a+v];vals[h]=b.outside[i]*n}
   dp=Array.from({length:W[r]},(_,j)=>j===t?same:j%G===g?inside:vals[j%G]);cells+=G*b.a;
  }
  return dp[t0]+2n*sum(dp.filter((_,j)=>j!==t0));
 }
 function upper(bs,W){
  let r=bs.length-1,b=bs[r];
  const s=max(b.term.flatMap(row=>row.map(x=>x[0]))),o=max(b.term.flatMap(row=>row.map(x=>x[1])));
  let next=(a,c)=>a===c?s:o;
  for(r--;r>=0;r--){
   b=bs[r];const G=W[r+1]/b.a, a=b.a, mx=max(b.outside), diag=Array(G).fill(0n), other=Array.from({length:G},()=>Array(G).fill(0n));
   for(let g=0;g<G;g++){
    for(let x=0;x<a;x++){
     const t=g*a+x, v=Array.from({length:a},(_,y)=>next(t,g*a+y));
     for(let i=0;i<b.ws.length;i++){
      let S=0n,O=0n;for(let y=0;y<a;y++){S+=b.same[i][x][y]*v[y];O+=b.other[i][x][y]*v[y]}
      if(S>diag[g])diag[g]=S;if(O>other[g][g])other[g][g]=O;cells+=2*a;
     }
     for(let h=0;h<G;h++)if(h!==g){let V=0n;for(let y=0;y<a;y++)V+=next(t,h*a+y);V*=mx;if(V>other[g][h])other[g][h]=V;cells+=a}
    }
   }
   next=(x,y)=>x===y?diag[x%G]:other[x%G][y%G];
  }
  return max(Array.from({length:W[0]},(_,t)=>next(t,t)+2n*sum(Array.from({length:W[0]},(_,j)=>j===t?0n:next(t,j)))));
 }
 // Exhaustive tiny model: enumerate entire disclosed trajectories, independent of DP.
 const tb=book([[1,1,1],1,[1,2,3],2],false), tl=book([[1,1,1],1,[1,2,3],2],true);
 function enumerate(bs,W){let out=[];function go(r,o,os,ls,is,m){const b=bs[r];for(let l=0;l<b.a;l++)for(let j=0;j<b.ws.length;j++){let M=m*BigInt(b.wt[j]),O=[...os,o],L=[...ls,l],I=[...is,j];if(r===bs.length-1)out.push({os:O,ls:L,is:I,m:M});else go(r+1,(b.a*o+l)%W[r+1],O,L,I,M)}}for(let t=0;t<W[0];t++)go(0,t,[],[],[],1n);return out}
 for(let W of [[2,4],[2,8],[3,4],[3,8]]){
  const bs=[tb,tl], all=enumerate(bs,W),u=upper(bs,W);
  for(let z=0;z<all.length;z+=Math.max(1,Math.floor(all.length/9))){
   let t=all[z],n=0n;
   for(let p of all)for(let q of all){let ok=true;for(let r=0;r<bs.length;r++){let b=bs[r],x=t.ls[r],y=p.ls[r],v=q.ls[r],A=p.os[r]===t.os[r],B=q.os[r]===t.os[r];if(!A&&!B){ok=false;break}
      let k=0;if(r<bs.length-1){let tn=t.os[r+1],g=Math.floor(tn/b.a);let yy=Math.floor(p.os[r+1]/b.a)===g?y:-1,zz=Math.floor(q.os[r+1]/b.a)===g?v:-1;k=b.known(x,yy,zz)}
      if((b.mask(b.ws[t.is[r]],b.ws[p.is[r]],A?b.pref(x,y):-1)|b.mask(b.ws[t.is[r]],b.ws[q.is[r]],B?b.pref(x,v):-1)|k)!==b.F){ok=false;break}
   }if(ok)n+=p.m*q.m}
   let d=fixed(bs,W,t.os[0],t.ls,t.is);assert(d===n&&d<=u,"tiny full enumeration");tiny++;
  }
 }
 const bs=[B[0],B[1],...Array(12).fill(B[2]),B[3]];
 // Uniform independent target choices, deterministic xorshift seed; include extreme target words and leaves.
 let seed=0x721907ab;function rand(n){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return (seed>>>0)%n}
 const samples=[];for(let j=0;j<64;j++){let ls=bs.map(b=>j<4?[0,b.a-1,0,b.a-1][j]:rand(b.a)),is=bs.map(b=>j<4?[0,0,b.ws.length-1,b.ws.length-1][j]:rand(b.ws.length));samples.push({t0:rand(64),ls,is})}
 let rows=[];
 for(let U of [16,32,64])for(let width of [512,368]){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512];
  let upperN=upper(bs,W), vals=samples.map(s=>fixed(bs,W,s.t0%U,s.ls,s.is));assert(vals.every(v=>v<=upperN),"upper check");
  let denom=BigInt(U)**2n*bs.reduce((n,b)=>n*BigInt(b.a*b.M)**2n,1n),maxN=max(vals),idx=vals.indexOf(maxN);
  rows.push({U,width,upperNumerator:String(upperN),denominator:String(denom),maxSampleNumerator:String(maxN),maxSampleIndex:idx,sampleNumerators:vals.map(String),upperLog2:Math.log2(Number(upperN)/Number(denom)),sampleMaxLog2:Math.log2(Number(maxN)/Number(denom)),upperOverSample:ratio(upperN,maxN)});
 }
 for(let i=0;i<rows.length;i+=2){let a=rows[i],b=rows[i+1];b.upperRatio=ratio(BigInt(b.upperNumerator),BigInt(a.upperNumerator));b.maxSampleRatio=ratio(BigInt(b.maxSampleNumerator),BigInt(a.maxSampleNumerator));b.maxPairedSampleRatio=Math.max(...b.sampleNumerators.map((x,j)=>ratio(BigInt(x),BigInt(a.sampleNumerators[j]))))}
 return {rows,samples,seed:"0x721907ab",cells,literal,tiny,scope:"Exact fixed target, two iid disclosed paths, symbolic direct coverage only. Upper Bellman relaxes target to state-adaptive choice, so not a tight bound or whole adaptive SUF. Zero weight target words included, conservatively."};
}
console.log(JSON.stringify(experiment(weights),null,2));
