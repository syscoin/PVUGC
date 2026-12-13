// Exact weighted adjacent incidence on the R99 suffix quotient. Arithmetic source only.
const assert=(x,m)=>{if(!x)throw Error(m)};
function maps(U,width,mode){
 let mass=Array(U).fill(1n),den=BigInt(U),rows=[], reps=Array.from({length:U},(_,i)=>i);
 let W=[U,Math.min(U*16,512),...width,512];
 for(let r=0;r<14;r++){
  let a=r<2?16:8,G=W[r+1]/a,m=Array(G).fill(0n),map=[],gmap=[],greps=[];
  if(mode==="mod"){for(let i=0;i<reps.length;i++)map[i]=i%G;greps=Array.from({length:G},(_,i)=>i)}
  else {
   let rawG=512/a, L=64/a;
   if(r===0||W[r+1]===512){for(let i=0;i<rawG;i++)gmap[i]=i;greps=Array.from({length:G},(_,i)=>i);}
   else {
    let off=0;
    for(let b=0;b<L;b++){
     let k=Math.floor(G/L)+(b<G%L?1:0);
     assert(k>=4&&k<=8,"partition");
     let order=Array.from({length:8},(_,i)=>i);
     if(mode==="far")order=[0,4,1,5,2,6,3,7];
     if(mode==="xor")order=order.map(i=>i^((b+r)%8));
     for(let i=0;i<8;i++){let ix=i<2*(8-k)?Math.floor(i/2):i-(8-k);let g=off+ix, raw=order[i]*L+b;gmap[raw]=g;if(greps[g]===undefined)greps[g]=raw;}
     off+=k;
    }assert(off===G,"group count");
   }
   for(let i=0;i<reps.length;i++){let raw=reps[i]%rawG;map[i]=gmap[raw];assert(map[i]<G,"group");}
   for(let g=0;g<rawG;g++)if(gmap[g]!==undefined&&gmap[g]<G)
      assert(g%L===greps[gmap[g]]%L,"congruence");
  }
  for(let i=0;i<map.length;i++)m[map[i]]+=mass[i];
  den*=BigInt(a);mass=Array.from({length:W[r+1]},(_,x)=>m[Math.floor(x/a)]);
  reps=Array.from({length:W[r+1]},(_,x)=>greps[Math.floor(x/a)]*a+x%a);
  if(mass.reduce((s,v)=>s+v,0n)!==den)throw Error("mass");
  rows.push({a,G,map,m,den,reps});
 }return rows
}

const C=(n,k)=>{if(k<0||k>n)return 0n;let z=1n;for(let i=1;i<=k;i++)z=z*BigInt(n-i+1)/BigInt(i);return z};
const pop=x=>{let n=0;while(x){x&=x-1;n++}return n};
function comb(N,k,fn,a=[],s=0){if(!k){fn(a);return}for(let i=s;i<=N-k;i++)comb(N,k-1,fn,[...a,i],i+1)}
const cache=new Map();
function poly(hist,a,n){
 let key=[a,n,...hist].join(",");if(cache.has(key))return cache.get(key);
 let d=Array.from({length:a+1},()=>Array(a*n+1).fill(0n));d[0][0]=1n;
 for(let idx=0;idx<hist.length;idx++){
  let d0=idx%(n+1),w=idx>=n+1?2n:1n,N=hist[idx];
  for(let j=a;j>=1;j--)for(let k=1;k<=Math.min(j,N);k++){
    let factor=C(N,k)*w**BigInt(k*(8-d0));
    for(let t=0;t<=n*(j-k);t++)d[j][t+d0*k]+=d[j-k][t]*factor;
  }
 }
 cache.set(key,d[a]);return d[a]
}
function weighted(P,G,edges,pm,gm,a=4,nmax=3){
 let out=Array.from({length:nmax+1},(_,n)=>Array(a*n+1).fill(0n)),tuples=0;
 let inv=Array.from({length:G},()=>[]);edges.forEach((xs,p)=>{assert(new Set(xs).size===xs.length,"distinct");xs.forEach(g=>inv[g].push(p))});
 for(let n=0;n<=nmax;n++)comb(G,n,gs=>{
  tuples++;let masks=Array(P).fill(0),mult=1n;gs.forEach((g,i)=>{mult*=BigInt(gm[g])**5n;inv[g].forEach(p=>masks[p]|=1<<i)});
  for(let f=0;f<1<<n;f++){let hist=Array(2*(n+1)).fill(0);for(let p=0;p<P;p++)if(!(masks[p]&f))hist[(pm[p]-1)*(n+1)+pop(masks[p])]++;
   let z=poly(hist,a,n),sgn=pop(f)%2?-1n:1n;for(let t=0;t<z.length;t++)out[n][t]+=sgn*z[t]*mult;
  }
 });
 assert(out.every(x=>x.every(y=>y>=0n)),"nonnegative");return {out,tuples};
}
function brute(P,G,edges,pm,gm,a,nmax){
 let out=Array.from({length:nmax+1},(_,n)=>Array(a*n+1).fill(0n));
 for(let n=0;n<=nmax;n++)comb(G,n,gs=>comb(P,a,ps=>{
 let touched=new Set(),t=0,z=1n;for(let p of ps){let d=0;for(let g of edges[p])if(gs.includes(g)){touched.add(g);d++}t+=d;z*=BigInt(pm[p])**BigInt(8-d)}
 if(touched.size!==n)return;for(let g of gs)z*=BigInt(gm[g])**5n;out[n][t]+=z;
 }));return out
}
const ser=x=>JSON.stringify(x,(_,v)=>typeof v==="bigint"?String(v):v);
let checks=0;
for(let P=2;P<=6;P++)for(let G=3;G<=6;G++)for(let a=1;a<=Math.min(4,P);a++){let e=Array.from({length:P},(_,i)=>[i%G,(i+1)%G,(i+2)%G]);let pm=Array.from({length:P},(_,i)=>1+i%2),gm=Array.from({length:G},(_,i)=>2-i%2);assert(ser(weighted(P,G,e,pm,gm,a,2).out)===ser(brute(P,G,e,pm,gm,a,2)),"brute");checks++}
let a=maps(64,Array(12).fill(368),"far"),terms=Array(48).fill(0n),geometry=[],saved=new Map();
for(let r=3;r<=14;r++){
 let m=a[r-1],pm=m.m.map(x=>Number(x*512n/m.den));assert(pm.every(x=>x===1||x===2),"mass");
 // n=0 for terminal
 if(r===14){let d=weighted(pm.length,0,pm.map(()=>[]),pm,[],4,0);terms[32]+=d.out[0][0]*512n**15n;geometry.push({r,tuples:d.tuples});continue}
 let v=a[r],gm=v.m.map(x=>Number(x*512n/v.den)),edges=pm.map((_,i)=>v.map.slice(8*i,8*i+8));assert(gm.every(x=>x===1||x===2),"child mass");
 let key=JSON.stringify([pm,gm,edges]);let d=saved.get(key);if(!d){d=weighted(pm.length,gm.length,edges,pm,gm);saved.set(key,d)}
 for(let n=0;n<=3;n++)for(let t=0;t<d.out[n].length;t++){let k=32-t+5*n;terms[k]+=d.out[n][t]*56n**BigInt(n)*512n**BigInt(47-k)}
 geometry.push({r,tuples:d.tuples});
}
 const LD=2n**40n+71761947897n,Z1=4992n,Z3=2160n,Z=2n**18n*Z1*Z3;
 const Zw=Z-(36n*(614408n-1n)+512n*36n*(146n-1n)+512n*Z1*6n*(13n-1n)+2n**18n*Z1*6n*(6n-1n));
 const npos=[2n**18n*960n*312n,2n**18n*(960n*100n+32n*312n),2n**18n*32n*100n],slot=[25n,30n,36n];
 const accN=2n**81n*39n*135n*255n**15n*((2n**62n/255n**6n)*4002n),accD=2n**256n;
 const ex=[[46325023419072802999205911139075676745853177n,40004409586897260891728772748088053260445820n],[5834705169246018806696964698631567441124002n,4892936470567728936188243242763944895017835n],[485582288669430452760474579130076570975208n,393118634941165917254651911468445892176331n]];

const scale=2n**300n,ceil=(a,b)=>(a+b-1n)/b,fall=(q,k)=>{let z=1n;if(k>q)return 0n;for(let i=0;i<k;i++)z*=BigInt(q-i);return z};let sum=0n,perClass=[];
for(let k=0;k<3;k++){let subtotal=0n;for(let q=32;q<104;q++){
let F=terms.reduce((s,v,j)=>s+v*fall(q,j),0n),w0=ex[k][0]*Zw**BigInt(q),w2=ex[k][1]*Z**BigInt(q),wn=w0>w2?w0:w2;
let wd=Z**BigInt(q)*Zw**BigInt(q)*fall(q,q)*2n**160n*500n;wn*=501n*(LD*slot[k])**BigInt(q);
let z=ceil(F*106n*wn*npos[k]*slot[k]*accN*2n**127n*scale,512n**47n*wd*Zw*accD);sum+=z;subtotal+=z;
}perClass.push(String(subtotal))}
console.log(ser({checks,geometry,uniqueGeometries:saved.size,cache:cache.size,terms,scale,perClass,fractionOfFireBudget:Number(sum)/Number(scale)*1e6/346,scope:"Conditional direct F4 source only; exact weighted distinct slot incidence and inherited coefficients, no recursive proof."}));
