function experiment(){
 const assert=(x,m)=>{if(!x)throw Error(m)}, step=(o,y,a,g)=>a*(o%g)+y;
 // Sparse specified-witness quotient, positive and negative direct queries.
 function quotient(W,A,t,queries){
  let maps=[],classes=[],checks=0;
  for(let r=A.length;r>=0;r--){let gr=new Map();for(let o=0;o<W[r];o++){
   let e=r<A.length?Array.from({length:A[r]},(_,y)=>maps[r+1][step(o,y,A[r],W[r+1]/A[r])]):[];
   if(o!==t[r])e.sort((a,b)=>a-b);
   let k=(queries[r].has(o)?o:"*")+"|"+e.join(",");if(!gr.has(k))gr.set(k,[]);gr.get(k).push(o);
  }classes[r]=[...gr.values()];maps[r]=[];classes[r].forEach((g,i)=>g.forEach(o=>maps[r][o]=i));}
  for(let r=0;r<A.length;r++)for(let g of classes[r]){
   let v=o=>Array.from({length:A[r]},(_,y)=>maps[r+1][step(o,y,A[r],W[r+1]/A[r])]).sort((a,b)=>a-b).join(",");
   let e=v(g[0]);for(let o of g){assert(v(o)===e,"quotient edge mismatch");assert(g.length===1||!queries[r].has(o),"lost direct query");checks++;}
  }
  return {counts:classes.map(x=>x.length),checks};
 }
 function geometry(U,width,p){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],t=[p%U];
  for(let r=0;r<A.length;r++)t.push(step(t[r],(p*(2*r+1)+r*r)%A[r],A[r],W[r+1]/A[r]));
  return {W,A,t};
 }
 function profileQueries(W,A,t,r,v){
  let Q=W.map(()=>new Set()), a=A[r], c=A[r+1], H=W[r+2]/c, b=Math.floor(v/a)*a;
  for(let k=0;k<A.length;k++){Q[k].add(t[k]);for(let y=0;y<A[k];y++)Q[k+1].add(step(t[k],y,A[k],W[k+1]/A[k]));}
  let base=quotient(W,A,t,Q);
  for(let y=0;y<a;y++)Q[r+1].add(b+y); // includes negative v query
  for(let d=0;d<c;d++)Q[r+2].add(c*(v%H)+d);
  return {base,extra:quotient(W,A,t,Q)};
 }
 let quotientProfiles=[],checks=0;
 for(let U of [16,32,64])for(let w of [368,512])for(let p=0;p<8;p++){
  let {W,A,t}=geometry(U,w,p);
  for(let r of [2,5,8,11])for(let delta of [0,1,5]){
   let v=(t[r+1]+delta*8)%W[r+1], z=profileQueries(W,A,t,r,v);
   checks+=z.base.checks+z.extra.checks;
   quotientProfiles.push({U,w,p,r,v,baseMax:Math.max(...z.base.counts),witnessMax:Math.max(...z.extra.counts),base:z.base.counts,witness:z.extra.counts});
  }
 }
 // One independent path can hit at most one witness coupon.
 // It can also hit any of the disjoint 3-layer direct-target windows.
 function histogram(W,A,t,r,v,windows){
  let a=A[r],c=A[r+1],H=W[r+2]/c,b=Math.floor(v/a)*a, D=a+c-1, M=1<<windows.length, K=(D+1)*M;
  assert(H>=a,"spacing required");assert(Number.isSafeInteger(W[0]*A.reduce((x,y)=>x*y,1)),"integer exactness");
  const win=(k,o)=>o===t[k]?windows.reduce((m,[lo,hi],j)=>m|((k>=lo&&k<=hi)?1<<j:0),0):0;
  const label=(k,o)=>{
   if(k===r+1){if(o===v)return -1;if(o>=b&&o<b+a)return 1+o-b-(o>v?1:0);}
   if(k===r+2&&Math.floor(o/c)===v%H)return a+(o%c);
   return 0;
  };
  let curr=new Float64Array(W[0]*K),trans=0;
  for(let o=0;o<W[0];o++)curr[o*K+win(0,o)]=1;
  for(let k=0;k<A.length;k++){
   let next=new Float64Array(W[k+1]*K), ar=A[k],G=W[k+1]/ar;
   let labels=Array.from({length:W[k+1]},(_,o)=>label(k+1,o)),ws=Array.from({length:W[k+1]},(_,o)=>win(k+1,o));
   for(let o=0;o<W[k];o++)for(let idx=0;idx<K;idx++){
    let n=curr[o*K+idx];if(!n)continue;let old=Math.floor(idx/M),mask=idx%M;
    for(let y=0;y<ar;y++){let z=step(o,y,ar,G),l=labels[z];if(l===-1)continue;assert(!old||!l,"witness coupons overlap");
     next[z*K+(old||l)*M+(mask|ws[z])]+=n;trans++;}
   }curr=next;
  }
  let hist=Array(1<<(D+windows.length)).fill(0);
  for(let o=0;o<W.at(-1);o++)for(let j=0;j<K;j++){let l=Math.floor(j/M),m=j%M;hist[(l?1<<(l-1):0)|(m<<D)]+=curr[o*K+j];}
  return {hist,D,den:W[0]*A.reduce((x,y)=>x*y,1),trans,label,win};
 }
 function ie(hist,q){
  let z=hist.slice(),N=z.length,L=Math.log2(N);
  for(let b=1;b<N;b*=2)for(let i=0;i<N;i++)if(i&b)z[i]+=z[i^b];
  // Merge equal exact bases before exponentiating.
  let signs=new Map();for(let i=0;i<N;i++){
   let v=i,p=L&1;while(v){p^=1;v&=v-1;}let n=z[i];signs.set(n,(signs.get(n)||0)+(p?-1:1));
  }
  let val=0n,terms=0;for(let [n,s] of signs)if(s&&n){val+=BigInt(s)*BigInt(n)**BigInt(q);terms++;}
  assert(val>=0n,"negative IE");return {val,terms,subsets:N};
 }
 function log(n){if(!n)return null;let s=n.toString(2),k=Math.min(s.length,53);return s.length-k+Math.log2(parseInt(s.slice(0,k),2))}
 function test(W,A,t,r,v,windows,qs,literal){
  let z=histogram(W,A,t,r,v,windows),M=1<<z.D,local=Array(M).fill(0);
  for(let i=0;i<z.hist.length;i++)local[i&(M-1)]+=z.hist[i];
  if(literal){let h=Array(z.hist.length).fill(0);
   function walk(k,o,l,m){if(k===A.length){h[(l?1<<(l-1):0)|(m<<z.D)]++;return}
    for(let y=0;y<A[k];y++){let a=step(o,y,A[k],W[k+1]/A[k]),b=z.label(k+1,a);if(b<0)continue;assert(!b||!l,"literal overlap");walk(k+1,a,l||b,m|z.win(k+1,a));}}
   for(let o=0;o<W[0];o++)walk(0,o,0,z.win(0,o));
   assert(h.every((n,i)=>n===z.hist[i]),"literal histogram");
  }
  let rows=[];
  for(let q of qs){let l=ie(local,q),f=ie(z.hist,q);assert(f.val<=l.val,"joint > marginal");
   if(literal){let p=Array(z.hist.length).fill(0n);p[0]=1n;
    for(let j=0;j<q;j++){let n=Array(p.length).fill(0n);for(let i=0;i<p.length;i++)for(let k=0;k<p.length;k++)if(p[i]&&z.hist[k])n[i|k]+=p[i]*BigInt(z.hist[k]);p=n;}assert(p.at(-1)===f.val,"OR convolution mismatch");}
   let den=BigInt(z.den)**BigInt(q);
   rows.push({q,local:String(l.val),joint:String(f.val),den:String(den),logLocal:l.val?log(l.val)-log(den):null,logJoint:f.val?log(f.val)-log(den):null,logRatio:f.val?log(f.val)-log(l.val):null,localTerms:l.terms,jointTerms:f.terms,subsets:f.subsets});
  }
  return {r,v,windows,trans:z.trans,nonzero:z.hist.filter(n=>n).length,rows};
 }
 let tiny=[];
 for(let w of [4,6,8])for(let p=0;p<3;p++){
  let W=Array(5).fill(w),A=Array(4).fill(2),t=[p%w];for(let k=0;k<4;k++)t.push(step(t[k],(p+k)%2,2,w/2));
  tiny.push(test(W,A,t,1,t[2],[[0,2]], [2,3,4],true));
 }
 let actual=[];
 for(let w of [368,512])for(let r of [3,8])for(let delta of [0,1]){
  let {W,A,t}=geometry(64,w,1),v=(t[r+1]+8*delta)%W[r+1];
  actual.push({w,delta,...test(W,A,t,r,v,[[0,2],[3,5],[6,8],[9,11]],[15,17,19],false)});
 }
 return {scope:"Exact specified missing-owner witness AND four disjoint necessary 3-layer target-direct gates under independent uniform-start/fresh-digit geometry; not full path, word, terminal, adaptive or security bound. Sparse quotient includes direct-only local word queries plus one specified correction.",checks,quotientProfiles,tiny,actual};
}
console.log(JSON.stringify(experiment(),null,2));
