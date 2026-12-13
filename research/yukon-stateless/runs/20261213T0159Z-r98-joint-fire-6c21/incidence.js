// R98: incidence-exact F4 last-full-layer union bound, marginal-max masses.
// Independent uniform initial owner and leaf digits. Not a full-game proof.
// Counts exact A,G incidence; all required owner slots are disjoint events per draw.
const C=(n,k)=>{if(k<0||k>n)return 0;let z=1;for(let i=1;i<=k;i++)z=z*(n-i+1)/i;return z};
const fall=(q,k)=>{let z=1n;if(k>q)return 0n;for(let i=0;i<k;i++)z*=BigInt(q-i);return z};
const pop=x=>{let n=0;while(x){x&=x-1;n++}return n};
const cache=new Map(), pcache=new Map();
function poly(h,a){
 const key=a+":"+h.join(",");if(pcache.has(key))return pcache.get(key);
 let d=Array.from({length:a+1},()=>Array(4*a+1).fill(0));d[0][0]=1;
 for(let t=0;t<h.length;t++)for(let j=a;j>=0;j--)for(let k=1;k<=Math.min(j,h[t]);k++)for(let s=0;s<=4*(j-k);s++)if(s+t*k<d[j].length)d[j][s+t*k]+=d[j-k][s]*C(h[t],k);
 pcache.set(key,d[a]);return d[a];
}
function comb(N,k,fn,arr=[],s=0){if(!k){fn(arr);return}for(let i=s;i<=N-k;i++)comb(N,k-1,fn,[...arr,i],i+1)}
function inc(P,G,a=4,nmax=3,b=8){
 const key=[P,G,a,nmax,b].join(",");if(cache.has(key))return cache.get(key);
 if(G<b)throw Error("not distinct children");
 let rows=[];let tuples=0;
 const parents=Array.from({length:G},(_,g)=>{let l=[];for(let o=g;o<P*b;o+=G)l.push(Math.floor(o/b));return l});
 for(let n=0;n<=nmax;n++){
  let ans=Array(a*n+1).fill(0);
  comb(G,n,gs=>{
   tuples++;const masks=Array(P).fill(0);gs.forEach((g,i)=>parents[g].forEach(p=>masks[p]|=1<<i));
   const hmask=Array(1<<n).fill(0);masks.forEach(m=>hmask[m]++);
   // Inclusion-exclusion requires every selected next group to touch A.
   for(let f=0;f<(1<<n);f++){
    const h=Array(n+1).fill(0);for(let m=0;m<hmask.length;m++)if(!(m&f))h[pop(m)]+=hmask[m];
    const d=poly(h,a), sign=pop(f)%2?-1:1;
    for(let t=0;t<ans.length;t++)ans[t]+=sign*(d[t]||0);
   }
  });
  if(ans.some(v=>!Number.isSafeInteger(v)||v<0))throw Error("count");
  rows.push(ans);
 }
 const out={rows,tuples};cache.set(key,out);return out;
}
function brute(P,G,a,nmax,b){
 let rs=[];for(let n=0;n<=nmax;n++){
  let z=Array(a*n+1).fill(0);
  comb(P,a,ps=>comb(G,n,gs=>{
   let t=0,seen=new Set();for(let p of ps)for(let i=0;i<b;i++){let g=(p*b+i)%G;if(gs.includes(g)){t++;seen.add(g)}}
   if(seen.size===n)z[t]++;
  }));rs.push(z);
 }return rs;
}
function laws(U,ws){
 let widths=[U,Math.min(U*16,512),...ws,512],mass=Array(U).fill(1n),D=BigInt(U),rows=[{mass,D}];
 for(let r=0;r<14;r++){let a=r<2?16:8,w=widths[r+1],m=Array(w).fill(0n);for(let o=0;o<mass.length;o++)for(let x=0;x<a;x++)m[(a*o+x)%w]+=mass[o];D*=BigInt(a);mass=m;rows.push({mass,D})}
 return rows;
}
const max=a=>a.reduce((x,y)=>x>y?x:y,0n);
function coeff(U,ws){
 const rows=laws(U,ws),D=rows.at(-1).D,terms=Array(48).fill(0n);
 for(let r=3;r<=14;r++){
  let m=rows[r],p=max(m.mass)*(D/m.D),P=m.mass.length/8;
  terms[32]+=BigInt(C(P,4))*p**32n*D**15n;
  if(r===14)continue;
  let v=rows[r+1],p2=max(v.mass)*(D/v.D),G=v.mass.length/8;
  const cs=inc(P,G).rows;
  for(let n=1;n<=3;n++)for(let t=n;t<=4*n;t++){
   let k=32-t+5*n;
   terms[k]+=BigInt(cs[n][t])*56n**BigInt(n)*p**BigInt(32-t)*p2**BigInt(5*n)*D**BigInt(47-k);
  }
 }
 return {terms,den:D**47n};
}
function run(){
 let checks=0;
 for(let b=2;b<=4;b++)for(let P=2;P<=6;P++)for(let G=b;G<=b+3;G++)for(let a=1;a<=Math.min(P,4);a++){
  let x=inc(P,G,a,Math.min(3,G),b).rows,y=brute(P,G,a,Math.min(3,G),b);
  if(JSON.stringify(x)!==JSON.stringify(y))throw Error("brute "+[P,G,a,b]);checks++;
 }
 const LD=2n**40n+71761947897n,Z1=4992n,Z3=2160n,Z=2n**18n*Z1*Z3;
 const Zw=Z-(36n*(614408n-1n)+512n*36n*(146n-1n)+512n*Z1*6n*(13n-1n)+2n**18n*Z1*6n*(6n-1n));
 const npos=[2n**18n*960n*312n,2n**18n*(960n*100n+32n*312n),2n**18n*32n*100n],slot=[25n,30n,36n];
 const accN=2n**81n*39n*135n*255n**15n*((2n**62n/255n**6n)*4002n),accD=2n**256n;
 const ex=[[46325023419072802999205911139075676745853177n,40004409586897260891728772748088053260445820n],[5834705169246018806696964698631567441124002n,4892936470567728936188243242763944895017835n],[485582288669430452760474579130076570975208n,393118634941165917254651911468445892176331n]];
 const scale=2n**300n,ceil=(a,b)=>(a+b-1n)/b;let profiles=[];
 for(const [name,ws] of [["old",Array(12).fill(512)],["R95",Array(12).fill(368)],["R97-256",[256,384,384,384,...Array(8).fill(376)]],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]]]){
  let sum=0n,perClass=[],peak={q:0,k:0,v:0n};
  for(let k=0;k<3;k++){
   let {terms,den}=coeff(16*2**k,ws),subtotal=0n;
   for(let q=32;q<104;q++){
    let F=terms.reduce((s,v,j)=>s+v*fall(q,j),0n);
    let w0=ex[k][0]*Zw**BigInt(q),w2=ex[k][1]*Z**BigInt(q),wn=w0>w2?w0:w2;
    let wd=Z**BigInt(q)*Zw**BigInt(q)*fall(q,q)*2n**160n*500n;wn*=501n*(LD*slot[k])**BigInt(q);
    let v=ceil(F*106n*wn*npos[k]*slot[k]*accN*2n**127n*scale,den*wd*Zw*accD);
    sum+=v;subtotal+=v;if(v>peak.v)peak={q,k,v};
   }
   perClass.push(String(subtotal));
  }
  profiles.push({name,scaledUpper:String(sum),fractionOfFireBudget:Number(sum)/Number(scale)*1e6/346,normalized:Number(sum)/Number(scale),perClass,peak:{q:peak.q,k:peak.k,normalized:Number(peak.v)/Number(scale)}});
 }
 return {checks,geometryPairs:[...cache.keys()].filter(k=>k.endsWith(",4,3,8")).map(k=>({key:k,tuples:cache.get(k).tuples,rows:cache.get(k).rows})),scale:String(scale),profiles};
}
console.log(JSON.stringify(run(),null,2));
