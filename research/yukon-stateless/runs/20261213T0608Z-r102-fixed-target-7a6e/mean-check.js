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
 function mean(bs,W){
  let r=bs.length-1,b=bs[r];
  const s=sum(b.term.map((row,i)=>BigInt(b.wt[i])*sum(row.map(x=>x[0])))),o=sum(b.term.map((row,i)=>BigInt(b.wt[i])*sum(row.map(x=>x[1]))));
  let next=(a,c)=>a===c?s:o;
  for(r--;r>=0;r--){
   b=bs[r];const G=W[r+1]/b.a, a=b.a, mx=sum(b.outside.map((v,i)=>v*BigInt(b.wt[i]))), diag=Array(G).fill(0n), other=Array.from({length:G},()=>Array(G).fill(0n));
   for(let g=0;g<G;g++){
    for(let x=0;x<a;x++){
     const t=g*a+x, v=Array.from({length:a},(_,y)=>next(t,g*a+y));
     for(let i=0;i<b.ws.length;i++){
      let S=0n,O=0n;for(let y=0;y<a;y++){S+=b.same[i][x][y]*v[y];O+=b.other[i][x][y]*v[y]}
      diag[g]+=BigInt(b.wt[i])*S;other[g][g]+=BigInt(b.wt[i])*O;cells+=2*a;
     }
     for(let h=0;h<G;h++)if(h!==g){let V=0n;for(let y=0;y<a;y++)V+=next(t,h*a+y);V*=mx;other[g][h]+=V;cells+=a}
    }
   }
   next=(x,y)=>x===y?diag[x%G]:other[x%G][y%G];
  }
  return sum(Array.from({length:W[0]},(_,t)=>next(t,t)+2n*sum(Array.from({length:W[0]},(_,j)=>j===t?0n:next(t,j)))));
 }

 const bs=[B[0],B[1],...Array(12).fill(B[2]),B[3]],expected=[["9809201671947523650791996818307996997384674663949663558611614269428372218482315086690882231344120101341120409108480","22631883019698811925594065277372629476197530619215656533841811093093168743637018199441612828742557266742053133352960","62655467849291815661049388775947801903552782178599917670195078095696770549625662257214136291656711586656295395000320"],["12287517083610213826757238562842356815933460896159284535118400483980412887864028995986960525235208235420498719252480","29165147714595333975125789740858417077561215882244110293507364745816616352021210943665660942288235509486800504872960","83069087950807824805293600329700434958461119323030954731655249257528987022310016184685604953929979905823371135160320"]];
 let rows=[];
 for(let U of [16,32,64])for(let width of [512,368]){
   const W=[U,Math.min(U*16,512),...Array(12).fill(width),512],v=mean(bs,W),e=expected[width===512?0:1][[16,32,64].indexOf(U)];
   assert(String(v)===e,"R95 exact full mean mismatch");rows.push({U,width,numerator:String(v),exactMatch:true});
 }
 return {rows,cells,literal,scope:"Independent weighted target average of fixed-target recurrence, exact baseline crosscheck against R95; not a formal certificate."};
}
console.log(JSON.stringify(experiment(weights),null,2));
