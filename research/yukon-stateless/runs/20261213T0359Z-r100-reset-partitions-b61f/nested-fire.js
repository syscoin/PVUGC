// Exact weighted adjacent incidence on the R99 suffix quotient. Arithmetic source only.
const assert=(x,m)=>{if(!x)throw Error(m)};
// R100 executable stationary four-digit reset quotient.
function nestedGeometry(){
const assert=(b,m)=>{if(!b)throw Error(m)},sum=x=>x.reduce((a,b)=>a+b,0);let states=0,choices=0;
function pack(P,s){
 const types=[...new Set(P)], init=types.map(t=>P.filter(x=>x===t).length*s), memo=new Map();
 function solve(c,k){
   let n=sum(c);if(k===0)return n===0?{cost:0,bins:[]}:null;if(n<k)return null;
   if(k===1){let w=sum(c.map((v,i)=>v*types[i]));return {cost:w**8,bins:[c]}}
   let key=k+":"+c.join(",");if(memo.has(key))return memo.get(key);states++;
   let j=c.findIndex(x=>x>0),best=null;
   function subsets(i,a,num,w){if(i===c.length){if(num>n-k+1)return;choices++;
     let r=solve(c.map((x,i)=>x-a[i]),k-1);if(!r)return;let z=w**8+r.cost;
     if(!best||z<best.cost)best={cost:z,bins:[a.slice(),...r.bins]};return}
     for(let v=i===j?1:0;v<=c[i]&&num+v<=n-k+1;v++)subsets(i+1,[...a,v],num+v,w+v*types[i]);
   }subsets(0,[],0,0);memo.set(key,best);return best
 }
 return {types,profiles:Array.from({length:Math.min(sum(init),12)},(_,i)=>solve(init,i+1))};
}

let P=[3,5], counts=[2,3,2,3,2,4,2,4,2,4,2,4,2,4,2,4], cells=Array.from({length:16},()=>Array(8).fill(-1)), suffix=[], masses=[];
for(let c=0;c<8;c++)for(let j=0;j<2;j++){
 let v=pack(P,P[j]),bins=v.profiles[counts[2*c+j]-1].bins,bs=Array.from({length:P[j]},(_,i)=>i+(j?3:0));
 let avail=v.types.map(w=>bs.map(b=>2*b+P.indexOf(w)));
 for(let bin of bins){let g=suffix.length,w=0;suffix.push(2*c+j);
 for(let t=0;t<bin.length;t++)for(let k=0;k<bin[t];k++){let cell=avail[t].shift();assert(cell!==undefined&&cells[cell][c]===-1,"cell");cells[cell][c]=g;w+=v.types[t]}
 masses.push(w);}
 assert(avail.every(x=>!x.length),"consumption")
}
assert(masses.length===46&&sum(masses)===512,"geometry");
let table=suffix.map(s=>cells[s].slice()),massCheck=Array(46).fill(0),congruence=0;
for(let a=0;a<8;a++)for(let b=0;b<8;b++)for(let c=0;c<8;c++){
 let g=cells[2*b+Number(a>=3)][c];massCheck[g]++;assert(suffix[g]===2*c+Number(b>=3),"suffix");
 for(let d=0;d<8;d++){assert(table[g][d]===cells[2*c+Number(b>=3)][d],"transition");congruence++}
}
assert(massCheck.join()===masses.join(),"raw masses");
let resetChecks=0;
for(let o=0;o<368;o++)for(let z=0;z<4096;z++){
 let x=o,y=0;
 for(let j=0;j<4;j++){let d=(z>>(9-3*j))&7;x=8*table[x>>3][x&7]+d;y=8*table[y>>3][y&7]+d}
 assert(x===y,"four reset");resetChecks++;
}
return {table,suffix,masses,congruence,resetChecks,counts,P,occupancy:masses.reduce((s,x)=>s+x**8,0)};
}
const NEST=nestedGeometry();
function nestedMaps(U,width){
const assert=(b,m)=>{if(!b)throw Error(m)};
let W=[U,Math.min(U*16,512),...width,512],mass=Array(U).fill(1n),den=BigInt(U),rows=[];
for(let r=0;r<14;r++){
 let a=r<2?16:8,G=W[r+1]/a,map=[];
 if(r<2){map=mass.map((_,i)=>i%G)}
 else if(r===2){
   // Apportion 368 entering owners to the 46 stationary group masses.
   let rem=NEST.masses.map(w=>Math.floor(w*mass.length/512));
   let order=NEST.masses.map((w,i)=>i).sort((i,j)=>(NEST.masses[j]*mass.length%512)-(NEST.masses[i]*mass.length%512)||i-j);
   let left=mass.length-rem.reduce((a,b)=>a+b,0);for(let i=0;i<left;i++)rem[order[i]]++;
   let wanted=rem.slice();
   for(let p=0;p<mass.length/16;p++){let used=new Set();for(let j=0;j<16;j++){
      let k=rem.map((_,i)=>i).filter(i=>!used.has(i)&&rem[i]>0).sort((i,j)=>rem[j]-rem[i]||i-j)[0];
      assert(k!==undefined,"distinct apportionment");map.push(k);used.add(k);rem[k]--;
   }}
   assert(rem.every(x=>x===0),"apportionment");
 } else if(r===13){map=mass.map((_,i)=>8*(NEST.suffix[i>>3]>>1)+(i&7))}
 else {map=mass.map((_,i)=>NEST.table[i>>3][i&7])}
 assert(map.length===mass.length&&map.every(x=>x>=0&&x<G),"map");
 let m=Array(G).fill(0n);map.forEach((g,i)=>m[g]+=mass[i]);den*=BigInt(a);
 mass=Array.from({length:W[r+1]},(_,x)=>m[Math.floor(x/a)]);
 assert(mass.reduce((s,v)=>s+v,0n)===den,"mass");
 rows.push({a,G,map,m,den});
}return rows
}

const C=(n,k)=>{if(k<0||k>n)return 0n;let z=1n;for(let i=1;i<=k;i++)z=z*BigInt(n-i+1)/BigInt(i);return z};
const pop=x=>{let n=0;while(x){x&=x-1;n++}return n};
function comb(N,k,fn,a=[],s=0){if(!k){fn(a);return}for(let i=s;i<=N-k;i++)comb(N,k-1,fn,[...a,i],i+1)}
const cache=new Map();
function conv(a,b){let c=Array(a.length+b.length-1).fill(0n);for(let i=0;i<a.length;i++)if(a[i])for(let j=0;j<b.length;j++)if(b[j])c[i+j]+=a[i]*b[j];return c}
function poly(hist,a,n,weights){
 const key=[a,n,...weights.map(String),...hist].join(",");if(cache.has(key))return cache.get(key);
 // Newton identities compute e_a of the polynomial monomials w^(8-d)*y^d.
 let p=Array.from({length:a+1},(_,j)=>Array(j*n+1).fill(0n));
 for(let i=0;i<hist.length;i++)if(hist[i]){let d=i%(n+1),w=weights[Math.floor(i/(n+1))]**BigInt(8-d),z=w;for(let j=1;j<=a;j++,z*=w)p[j][j*d]+=BigInt(hist[i])*z}
 let e=[[1n]];for(let j=1;j<=a;j++){let t=Array(j*n+1).fill(0n);for(let k=1;k<=j;k++){let c=conv(e[j-k],p[k]),sign=k%2?1n:-1n;for(let l=0;l<c.length;l++)t[l]+=sign*c[l]}
 assert(t.every(x=>x%BigInt(j)===0n),"newton integral");e.push(t.map(x=>x/BigInt(j)))}
 if(cache.size<150000)cache.set(key,e[a]);return e[a]
}
function weighted(P,G,edges,pm,gm,a=4,nmax=3){
 let out=Array.from({length:nmax+1},(_,n)=>Array(a*n+1).fill(0n)),tuples=0;let weights=[...new Set(pm.map(BigInt))].sort((a,b)=>a<b?-1:a>b?1:0),windex=pm.map(x=>weights.indexOf(BigInt(x)));
 let inv=Array.from({length:G},()=>[]);edges.forEach((xs,p)=>{assert(new Set(xs).size===xs.length,"distinct");xs.forEach(g=>inv[g].push(p))});
 for(let n=0;n<=nmax;n++)comb(G,n,gs=>{
  tuples++;let masks=Array(P).fill(0),mult=1n;gs.forEach((g,i)=>{mult*=BigInt(gm[g])**5n;inv[g].forEach(p=>masks[p]|=1<<i)});
  for(let f=0;f<1<<n;f++){let hist=Array(weights.length*(n+1)).fill(0);for(let p=0;p<P;p++)if(!(masks[p]&f))hist[windex[p]*(n+1)+pop(masks[p])]++;
   let z=poly(hist,a,n,weights),sgn=pop(f)%2?-1n:1n;for(let t=0;t<z.length;t++)out[n][t]+=sgn*z[t]*mult;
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
for(let P=2;P<=6;P++)for(let G=3;G<=6;G++)for(let a=1;a<=Math.min(4,P);a++){let e=Array.from({length:P},(_,i)=>[i%G,(i+1)%G,(i+2)%G]);let pm=Array.from({length:P},(_,i)=>1+i%5),gm=Array.from({length:G},(_,i)=>5-i%5);assert(ser(weighted(P,G,e,pm,gm,a,2).out)===ser(brute(P,G,e,pm,gm,a,2)),"brute");checks++}
const D=2n**50n;let a=nestedMaps(64,Array(12).fill(368)),terms=Array(48).fill(0n),geometry=[],saved=new Map();
function reduced(m){let d=m.den,w=m.m.slice();while(d%2n===0n&&w.every(x=>x%2n===0n)){d/=2n;w=w.map(x=>x/2n)}return {d,w}}
for(let r=3;r<=14;r++){
 let p=reduced(a[r-1]),pm=p.w;
 let v=r===14?{d:1n,w:[]}:reduced(a[r]),gm=v.w,edges=r===14?pm.map(()=>[]):pm.map((_,i)=>a[r].map.slice(8*i,8*i+8));
 let key=ser([pm,gm,edges]),d=saved.get(key);if(!d){d=weighted(pm.length,gm.length,edges,pm,gm,4,r===14?0:3);saved.set(key,d)}
 for(let n=0;n<d.out.length;n++)for(let t=0;t<d.out[n].length;t++){let k=32-t+5*n,den=p.d**BigInt(32-t)*v.d**BigInt(5*n);assert(D**47n%den===0n,"scale");terms[k]+=d.out[n][t]*56n**BigInt(n)*(D**47n/den)}
 geometry.push({r,tuples:d.tuples,parentDen:p.d,childDen:v.d});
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
let z=ceil(F*106n*wn*npos[k]*slot[k]*accN*2n**127n*scale,D**47n*wd*Zw*accD);sum+=z;subtotal+=z;
}perClass.push(String(subtotal))}
console.log(ser({checks,geometry,uniqueGeometries:saved.size,cache:cache.size,terms,scale,perClass,fractionOfFireBudget:Number(sum)/Number(scale)*1e6/346,scope:"Nested four-digit reset direct F4 source only; exact weighted distinct slot incidence and inherited coefficients, no recursive proof."}));
