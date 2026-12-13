// R114: exact three-coordinate gate for a specified R109 witness.
// Run: node joint-coordinates.js [width r delta]; default 368 3 1.
function experiment(w=368,r=3,delta=1){
 const assert=(x,m)=>{if(!x)throw Error(m)},step=(o,y,a,g)=>a*(o%g)+y;
 const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
 const ws=[];for(let i=0;i<=8;i++)for(let j=0;j<=8;j++){let k=9-i-j;if(k>=0&&k<=6)ws.push([i,j,k]);}
 assert(ws.length===47&&wt.reduce((a,b)=>a+b,0)===255,"book");
 const tw=ws.find(v=>v[2]===6),W=[64,512,...Array(12).fill(w),512],A=[16,16,...Array(12).fill(8)],t=[1];
 for(let k=0;k<A.length;k++)t.push(step(t[k],(2*k+1+k*k)%A[k],A[k],W[k+1]/A[k]));
 const v=(t[r+1]+8*delta)%W[r+1],a=A[r],c=A[r+1],H=W[r+2]/c,b=Math.floor(v/a)*a,D=a+c-1,x=t[r+2]%c;
 assert(a===8&&c===8,"interior");
 const windows=Array.from({length:12},(_,i)=>[i,i+2]),required=[r-1,r+2];
 if(t[r]%(W[r+1]/a)!==Math.floor(v/a))required.push(r);
 if(t[r+1]%H!==v%H)required.push(r+1);
 function coeff(windows){let m=new Map([[0,1]]);for(let [lo,hi] of windows){let a=((1<<(hi-lo+1))-1)<<lo,b=new Map(m);for(let [s,c] of m)b.set(s|a,(b.get(s|a)||0)-c);m=new Map([...b].filter(([s,c])=>c));}return m;}
 const leaves=[0,0,0];
 for(let j=1;j<8;j++)leaves[2-Math.floor(Math.log2(j))]|=1<<(j-1);
 function hitMask(target,word,y){let p=x===y?3:2-Math.floor(Math.log2(x^y)),m=0;for(let d=0;d<3;d++)if((d<p&&target[d]<=word[d])||(d===p&&p<3))m|=leaves[d];return m;}
 const hits=Array.from({length:8},(_,y)=>{let h=new Map();for(let i=0;i<ws.length;i++){let m=hitMask(tw,ws[i],y);h.set(m,(h.get(m)||0)+wt[i]);}return [...h];});
 const parity=m=>{let s=0;while(m){s^=1;m&=m-1;}return s?-1n:1n;};
 // For a fixed mask of forbidden owner-window hits, aggregate every path
 // by witness coupon and the subset of leaf-absence events it invalidates.
 function hist(mask){
  let ops=0;const allowed=(k,o)=>!((mask>>k)&1)||o!==t[k];
  let f=Array.from({length:W[0]},(_,o)=>+allowed(0,o));
  for(let k=0;k<=r;k++){let n=Array(W[k+1]).fill(0),ar=A[k],G=W[k+1]/ar;for(let o=0;o<W[k];o++)if(f[o])for(let y=0;y<ar;y++){let z=step(o,y,ar,G);if(allowed(k+1,z))n[z]+=f[o];ops++;}f=n;}
  let h=Array.from({length:W.at(-1)},(_,o)=>+allowed(A.length,o));
  for(let k=A.length-1;k>=r+2;k--){let n=Array(W[k]).fill(0),ar=A[k],G=W[k+1]/ar;for(let o=0;o<W[k];o++)if(allowed(k,o))for(let y=0;y<ar;y++){n[o]+=h[step(o,y,ar,G)];ops++;}h=n;}
  assert(f.every(Number.isSafeInteger)&&h.every(Number.isSafeInteger),"prefix/suffix precision");
  let counts=Array.from({length:D+1},()=>Array(128).fill(0n));
  for(let o=0;o<W[r+1];o++)if(o!==v&&f[o])for(let y=0;y<c;y++){
   let z=step(o,y,c,H),i=o>=b&&o<b+a?1+o-b-(o>v?1:0):0,j=Math.floor(z/c)===v%H?a+y:0;
   assert(!i||!j,"coupon overlap");
   let sib=Math.floor(z/c)===Math.floor(t[r+2]/c)?(z^t[r+2]):0,bit=sib?1<<(sib-1):0;
   let m=BigInt(f[o])*BigInt(h[z]);if(o===t[r+1])for(let [hit,n] of hits[y])counts[i||j][bit|hit]+=m*BigInt(n);else counts[i||j][bit]+=m*255n;ops++;
  }
  for(let row of counts)for(let bit=1;bit<128;bit<<=1)for(let j=0;j<128;j++)if(j&bit)row[j]+=row[j^bit];
  return {counts,ops};
 }
 const bin=Array.from({length:20},(_,n)=>Array.from({length:n+1},(_,k)=>{let a=1n;for(let j=1;j<=k;j++)a=a*BigInt(n-j+1)/BigInt(j);return a;}));
 // Positive multinomial DP with at most four surplus paths over 15 coupons.
 function cover(c,qs){
  let d=c.length-1,L=Math.max(...qs)-d;if(c.slice(1).some(x=>!x)||L<0)return qs.map(()=>0n);
  let p=Array.from({length:L+1},(_,k)=>c[0]**BigInt(k));
  for(let i=0;i<d;i++){let n=Array(L+1).fill(0n),pow=Array.from({length:L+1},(_,k)=>c[i+1]**BigInt(k+1));for(let s=0;s<=L;s++)if(p[s])for(let k=0;s+k<=L;k++)n[s+k]+=p[s]*pow[k]*bin[i+s+k+1][k+1];p=n;}
  return qs.map(q=>q<d?0n:p[q-d]);
 }
 // Independent brute force on tiny random coupon histograms.
 let checks=0;
 for(let k=0;k<12;k++){let cc=[BigInt(k%3),1n+BigInt(k%4),2n+BigInt(k%5),1n],qs=[3,4,5,6],got=cover(cc,qs);
 for(let [idx,q] of qs.entries()){let ans=0n;function rec(i,m,weight){if(i===q){if(m===7)ans+=weight;return;}for(let j=0;j<4;j++)rec(i+1,m|(j?1<<(j-1):0),weight*cc[j]);}rec(0,0,1n);assert(ans===got[idx],"coupon DP");checks++;}}
 // Exhaustively compare all 128 signed absence masks with direct sibling+word
 // OR predicate over pairs of actual weighted words, for a bounded geometry grid.
 let maskChecks=0;
 for(let x0=0;x0<8;x0++)for(let y=0;y<8;y++)for(let z=0;z<8;z++)for(let i=0;i<47;i+=5)for(let j=0;j<47;j+=7){
  let masks=[0,0,0];for(let l=1;l<8;l++)masks[2-Math.floor(Math.log2(l))]|=1<<(l-1);
  function hm(k,word){let p=k===x0?3:2-Math.floor(Math.log2(k^x0)),m=0;for(let d=0;d<3;d++)if((d<p&&tw[d]<=word[d])||(d===p&&p<3))m|=masks[d];return m;}
  let direct=(y^x0?1<<((y^x0)-1):0)|(z^x0?1<<((z^x0)-1):0),word=hm(y,ws[i])|hm(z,ws[j]),blocked=direct|word,ok=masks.every(m=>(word&m)===m||(direct&m)===m);
  let sum=0n;for(let m=0;m<128;m++)if(!(m&blocked))sum+=parity(m);
  // Each coordinate succeeds when its whole block is hit by word OR all
  // its leaves are direct. Missing any nonblocked leaf makes IE sum zero.
  assert(sum===(ok?1n:0n),"joint coordinate IE");maskChecks++;
 }
 let qs=[15,17,19],out=qs.map(()=>0n),deep=qs.map(()=>0n),base=qs.map(()=>0n),ops=0,calls=0,nonzero=0;
 let cm=coeff([...windows,...required.map(k=>[k,k])]);
 for(let [mask,k] of cm){let {counts,ops:n}=hist(mask);ops+=n;
  for(let m=0;m<128;m++){
   let c=counts.map(row=>row[127^m]);if(c.slice(1).some(x=>!x))continue;
   let z=cover(c,qs);calls++;let sign=BigInt(k)*parity(m);if(z.some(x=>x))nonzero++;
   for(let i=0;i<qs.length;i++){out[i]+=sign*z[i];if(m===0||m===leaves[2])deep[i]+=sign*z[i];if(m===0)base[i]+=sign*z[i];}
  }
 }
 assert(out.every((x,i)=>x>=0n&&x<=deep[i]&&deep[i]<=base[i]),"monotonic");
 return {scope:"specified R109 witness, R113 owner gates, exact joint three middle word coordinates at r+1; independent paths only",w,r,delta,v,tw,required,masks:cm.size,ops,calls,nonzero,checks,maskChecks,qs,base:base.map(String),deep:deep.map(String),joint:out.map(String)};
}
if(typeof process!=="undefined"&&process.argv)console.log(JSON.stringify(experiment(...process.argv.slice(2).map(Number)),null,2));
