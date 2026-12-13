function experiment(){
 const assert=(b,m)=>{if(!b)throw Error(m)},step=(o,y,a,g)=>a*(o%g)+y;
 function geometry(w){let W=[64,512,...Array(12).fill(w),512],A=[16,16,...Array(12).fill(8)],t=[1];for(let r=0;r<A.length;r++)t.push(step(t[r],(2*r+1+r*r)%A[r],A[r],W[r+1]/A[r]));return {W,A,t};}
 function coeff(windows){let m=new Map([[0,1]]);for(let [lo,hi] of windows){let a=((1<<(hi-lo+1))-1)<<lo,b=new Map(m);for(let [s,c] of m)b.set(s|a,(b.get(s|a)||0)-c);m=new Map([...b].filter(([s,c])=>c));}return m;}
 function masses(W,A,t,r,v,mask,wordGate=false,forbid=false){
  let a=A[r],c=A[r+1],H=W[r+2]/c,b=Math.floor(v/a)*a, D=a+c-1, counts=Array(D+1).fill(0n),ops=0;
  const allowed=(k,o)=>!((mask>>k)&1)||o!==t[k];
  let f=Array.from({length:W[0]},(_,o)=>+allowed(0,o));
  for(let k=0;k<=r;k++){
   let n=Array(W[k+1]).fill(0),ar=A[k],G=W[k+1]/ar;
   for(let o=0;o<W[k];o++)if(f[o])for(let y=0;y<ar;y++){let z=step(o,y,ar,G);if(allowed(k+1,z))n[z]+=f[o];ops++;}
   f=n;
  }
  let h=Array.from({length:W.at(-1)},(_,o)=>+allowed(A.length,o));
  for(let k=A.length-1;k>=r+2;k--){let n=Array(W[k]).fill(0),ar=A[k],G=W[k+1]/ar;
   for(let o=0;o<W[k];o++)if(allowed(k,o))for(let y=0;y<ar;y++){n[o]+=h[step(o,y,ar,G)];ops++;}h=n;}
  for(let o=0;o<W[r+1];o++)if(o!==v&&f[o])for(let y=0;y<c;y++){
   let z=step(o,y,c,H),i=o>=b&&o<b+a?1+o-b-(o>v?1:0):0,j=Math.floor(z/c)===v%H?a+y:0;
   assert(!i||!j,"coupon overlap");let weight=wordGate?255:1; if(forbid){let x=t[r+2]%c, sibling=t[r+2]^1; if(z===sibling)weight=0; else if(o===t[r+1]){if(y===(x^1))weight=0;else if(y===x)weight=badMass;} } counts[i||j]+=BigInt(f[o])*BigInt(h[z])*BigInt(weight);ops++;
  }
  assert(f.every(Number.isSafeInteger)&&h.every(Number.isSafeInteger),"precision");
  return {counts,ops};
 }
 function bin(n,k){let z=1;for(let j=1;j<=k;j++)z=z*(n-j+1)/j;return z;}
 function cover(counts,qs){
  let out=qs.map(()=>0n),terms=0;if(counts.slice(1).some(x=>!x))return {out,terms};
  let m=new Map();for(let x of counts.slice(1))m.set(x,(m.get(x)||0)+1);let groups=[...m];
  function walk(j,s,coef){if(j===groups.length){let n=BigInt(s);for(let i=0;i<qs.length;i++)out[i]+=BigInt(coef)*n**BigInt(qs[i]);terms++;return;}
   let [x,n]=groups[j];for(let k=0;k<=n;k++)walk(j+1,s+BigInt(k)*x,coef*bin(n,k)*((n-k)%2?-1:1));}
  walk(0,counts[0],1);assert(out.every(x=>x>=0n),"negative coupon mass");return {out,terms};
 }
 function run(W,A,t,r,v,windows,qs,brute,wordGate=false){
  let m=coeff(windows),out=qs.map(()=>0n),ops=0,terms=0;
  for(let [mask,c] of m){let z=masses(W,A,t,r,v,mask,wordGate),x=cover(z.counts,qs);ops+=z.ops;terms+=x.terms; if(wordGate){let zz=masses(W,A,t,r,v,mask,true,true),xx=cover(zz.counts,qs);ops+=zz.ops;terms+=xx.terms; x.out=x.out.map((n,i)=>n-xx.out[i]);}
   for(let i=0;i<qs.length;i++)out[i]+=BigInt(c)*x.out[i];}
  assert(out.every(x=>x>=0n),"negative total");
  if(brute){
   let a=A[r],c=A[r+1],b=Math.floor(v/a)*a,H=W[r+2]/c,D=a+c-1,N=1<<(D+windows.length),hist=Array(N).fill(0n),path=[];
   function walk(k,o){path.push(o);if(k===A.length){if(path[r+1]!==v){let u=path[r+1],z=path[r+2],i=u>=b&&u<b+a?1+u-b-(u>v?1:0):0,j=Math.floor(z/c)===v%H?a+(z%c):0;assert(!i||!j,"literal overlap");
     let s=(i||j)?1<<((i||j)-1):0;for(let k=0;k<windows.length;k++){let [lo,hi]=windows[k];if(path.slice(lo,hi+1).some((o,x)=>o===t[x+lo]))s|=1<<(D+k);}hist[s]++;}}
    else for(let y=0;y<A[k];y++)walk(k+1,step(o,y,A[k],W[k+1]/A[k]));path.pop();}
   for(let o=0;o<W[0];o++)walk(0,o);
   let p=Array(N).fill(0n);p[0]=1n;for(let q=1;q<=Math.max(...qs);q++){let n=Array(N).fill(0n);for(let i=0;i<N;i++)if(p[i])for(let j=0;j<N;j++)if(hist[j])n[i|j]+=p[i]*hist[j];p=n;if(qs.includes(q))assert(p.at(-1)===out[qs.indexOf(q)],"literal OR mismatch");}
  }
  return {values:out.map(String),masks:m.size,ops,terms};
 }
 const weights=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7]; let words=[];for(let i=0;i<=8;i++)for(let j=0;j<=8;j++){let k=9-i-j;if(k>=0&&k<=6)words.push([i,j,k]);} assert(words.length===47&&weights.reduce((a,b)=>a+b,0)===255,'book'); const targetWord=words.findIndex(w=>w[2]===6),badMass=weights.reduce((s,w,i)=>s+(words[i][2]<6?w:0),0); function log(n){if(!n)return null;let s=n.toString(2),k=Math.min(s.length,53);return s.length-k+Math.log2(parseInt(s.slice(0,k),2));}
 let tiny=[],actual=[],qs=[15,17,19];
 for(let w of [4,6,8])for(let p=0;p<3;p++){let W=Array(5).fill(w),A=Array(4).fill(2),t=[p%w];for(let k=0;k<4;k++)t.push(step(t[k],(p+k)%2,2,w/2));tiny.push(run(W,A,t,1,t[2],[[0,2],[1,3],[2,4]],[2,3,4],true));}
 let supportChecks=0;for(let q of [15,16,17,18,19,20])for(let f of [1,2])for(let g of [1,2]){let feasible=f*(8-g)+8*g<=q;if(feasible)assert(f===1&&g===1,"unique full groups");supportChecks++;}
 for(let w of [368,512])for(let r of [3,8])for(let delta of [0,1]){let {W,A,t}=geometry(w),v=(t[r+1]+8*delta)%W[r+1],windows=Array.from({length:12},(_,i)=>[i,i+2]);
 let required=[r-1,r+2];if(t[r]%(W[r+1]/A[r])!==Math.floor(v/A[r]))required.push(r);if(t[r+1]%(W[r+2]/A[r+1])!==v%(W[r+2]/A[r+1]))required.push(r+1);
 let all=run(W,A,t,r,v,windows,qs,false),gated=run(W,A,t,r,v,[...windows,...required.map(k=>[k,k])],qs,false),word=run(W,A,t,r,v,[...windows,...required.map(k=>[k,k])],qs,false,true);
 let ratios=all.values.map((n,i)=>{let x=BigInt(n),y=BigInt(gated.values[i]),z=BigInt(word.values[i]),den=255n**BigInt(qs[i]);assert(y<=x&&z<=y*den,"monotone");return {ownerLogRatio:y?log(y)-log(x):null,wordLogRatio:z?log(z)-log(y)-log(den):null};});actual.push({w,r,delta,v,required,all,gated,word,ratios});}
 return {supportChecks,targetWord,word:words[targetWord],badMass,scope:"R113 forced singleton owner gates and one necessary deepest word-coordinate gate at r+1, specified two-hop witness, iid uniform-start/fresh digits/weighted word draws only. Based on R112 sliding-windows.js. No terminal or complete security.",tiny,actual};
}
console.log(JSON.stringify(experiment(),null,2));
