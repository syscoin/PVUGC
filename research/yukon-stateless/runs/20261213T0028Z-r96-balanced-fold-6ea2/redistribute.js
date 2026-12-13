// R95 partial (nonpower) owner widths, absolute-owner exact q2 transfer. Pinned #849 weighted books.
const weights={"wt0":[12,5,3,2,2,2,3,5,8,5,3,2,2,2,2,3,4,3,2,2,1,1,2,3,2,2,1,1,1,2,2,2,1,2,2,2,2,1,3,3,3,3,5,2,2,1,1,2,2,5,3,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,3,3,1,1,1,1,2,2,2,1,1,1,1,1,1,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,1,1,1,1,1,2],"wt1":[1,2,3,1,1,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,2,2,2,2,1,2,2,2,2,2,2,3,3,3,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,2,2,1,1,2,2,2,2,2,2,2,2,2,2,3,2,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,1,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,2,1,1,1,2,1,1,1,1,1,2,2,2,2,2,1,1,2,1,1],"wtM":[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],"wt14":[5,4,4,3,3,2,2,2,2,1,1,1,0,4,4,4,3,3,3,2,2,2,2,1,1,1,4,3,3,3,3,3,2,2,2,2,2,2,1,3,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,2,2,2,2,2,2,2,2,3,3,0,0,1,1,1,2,2,2,2,3,3,3,2,0,0,0,1,1,1,2,2,2,3,3,3,0,0,0,0,1,1,2,2,3,3,3]};
function screen(weights){
const assert=(x,m)=>{if(!x)throw Error(m)},ratio=(a,b)=>Number(a*10n**12n/b)/1e12;
const cfg=[[[5,6,8,8],8,weights.wt0,4],[[6,7,7,4],9,weights.wt1,4],[[8,8,6],9,weights.wtM,3],[[9,12,19],19,weights.wt14,2]];
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(const x of words(c.slice(1),e-i))a.push([i,...x]);return a}
let countChecks=0,dpPairs=0,dpTerms=0;
function book([caps,E,wt,L],last){
 let ws=words(caps,E),D=caps.length,F=(1<<D)-1,a=1<<L;
 assert(ws.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"weights");
 function mask(t,h,c){if(c<0)return 0;let m=0;for(let d=0;d<D;d++)if((d<c&&t[d]<=h[d])||(d===c&&c<L)||(last&&d===2&&c===L&&t[d]<=h[d])||(last&&d===2&&c>=1&&t[2]===0&&h[1]===caps[1]))m|=1<<d;return m}
 const pref=(x,y)=>x===y?L:L-1-Math.floor(Math.log2(x^y));
 let hist=ws.map(t=>Array.from({length:L+2},(_,i)=>{let h=Array(F+1).fill(0);for(let j=0;j<ws.length;j++)h[mask(t,ws[j],i-1)]+=wt[j];return h}));
 let cache=new Map();
 function count(c1,c2,known){let key=[c1,c2,known].join(",");if(cache.has(key))return cache.get(key);let n=0;for(let j=0;j<ws.length;j++){let h1=hist[j][c1+1],h2=hist[j][c2+1];for(let m=0;m<=F;m++)if(h1[m])for(let k=0;k<=F;k++)if(h2[k]&&(m|k|known)===F)n+=wt[j]*h1[m]*h2[k]}cache.set(key,BigInt(n));return BigInt(n)}
 function known(x,y,z){let m=0;for(let d=0;d<L;d++){let size=1<<(L-d-1),lo=((x>>(L-d-1))^1)*size;let ok=true;for(let v=lo;v<lo+size;v++)if(v!==y&&v!==z){ok=false;break}if(ok)m|=1<<d}return m}
 const T=Array.from({length:2},()=>Array.from({length:a},()=>Array(a).fill(0n)));
 let terminal=[0n,0n];
 if(last){for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){terminal[0]+=count(pref(x,y),pref(x,z),0);terminal[1]+=count(pref(x,y),-1,0)}}
 else {for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){if(y!==x&&z!==x)continue;let v=y===x?z:y,k=known(x,y,z);T[0][x][v]+=count(pref(x,y),pref(x,z),k);T[1][x][v]+=count(pref(x,y),-1,k)}}
 for(let c1 of [0,L])for(let c2 of [-1,0,L])for(let k of [0,1]){
   let v=0;for(let i=0;i<ws.length;i++)for(let j=0;j<ws.length;j++)for(let z=0;z<ws.length;z++)if((mask(ws[i],ws[j],c1)|mask(ws[i],ws[z],c2)|k)===F)v+=wt[i]*wt[j]*wt[z];
   assert(BigInt(v)===count(c1,c2,k),"literal");countChecks++;
 }
 return {a,T,terminal,diff:count(L,-1,0)}
}
let B=cfg.map((c,i)=>book(c,i===3));
function step(b,W,N,next,assignment){
 assert(N%b.a===0,"group width");let G=N/b.a,a=b.a;
 let same=Array(G).fill(0n),pair=Array.from({length:G},()=>Array(G).fill(0n));
 for(let g=0;g<G;g++)for(let k=0;k<G;k++){
  let v=0n,u=0n;
  for(let x=0;x<a;x++)for(let y=0;y<a;y++){
   let n=next(g*a+x,k*a+y);
   if(g===k){v+=b.T[1][x][y]*n;u+=b.T[0][x][y]*n}else v+=n;
   dpTerms++;
  }
  pair[g][k]=g===k?v:v*b.diff;if(g===k)same[g]=u;dpPairs++;
 }
 return (x,y)=>x===y?same[assignment[x]]:pair[assignment[x]][assignment[y]];
}
function maps(U,width,mode){
 let mass=Array(U).fill(1n),den=BigInt(U),rows=[];
 let W=[U,Math.min(U*16,512),...width,512];
 for(let r=0;r<14;r++){
  let a=r<2?16:8,G=W[r+1]/a,m=Array(G).fill(0n),map=[];
  if(mode==="greedy"&&r>=1){
   let order=mass.map((w,i)=>i).sort((i,j)=>mass[i]>mass[j]?-1:mass[i]<mass[j]?1:i-j);
   for(let i of order){let g=0;for(let j=1;j<G;j++)if(m[j]<m[g])g=j;map[i]=g;m[g]+=mass[i]}
  }else if(mode==="spread"&&r>=1){
   for(let i=0;i<mass.length;i++){let g=(i+Math.floor(i/8)*3)%G;map[i]=g;m[g]+=mass[i]}
  }else for(let i=0;i<mass.length;i++){map[i]=i%G;m[map[i]]+=mass[i]}
  den*=BigInt(a);mass=Array.from({length:W[r+1]},(_,x)=>m[Math.floor(x/a)]);
  if(mass.reduce((s,v)=>s+v,0n)!==den)throw Error("mass");
  rows.push({a,G,map,m,den});
 }return rows
}

function one(U,width,mode){
 let W=[U,Math.min(U*16,512),...width,512];
 let assignment=maps(U,width,mode);
 let dp=(x,y)=>B[3].terminal[x===y?0:1];
 for(let r=13;r>=0;r--)dp=step(B[r<2?r:2],W[r],W[r+1],dp,assignment[r].map);
 let v=0n;for(let x=0;x<U;x++)for(let y=0;y<U;y++)v+=(x===y?1n:2n)*dp(x,y);
 return v;
}
function choose(n,k){let v=1n;for(let j=1;j<=k;j++)v=v*BigInt(n-j+1)/BigInt(j);return v}
function full(D,w,a,q){let n=0n;for(let j=0;j<=a;j++){let v=choose(a,j)*(D-BigInt(j)*w)**BigInt(q);n+=j%2?-v:v}return n}
function union(rows,q){let D=rows.at(-1).den**BigInt(q),n=0n;
 for(let {a,m,den} of rows)if(a<=q){let t=m.reduce((s,w)=>s+full(den,w,a,q),0n);n+=t*(D/den**BigInt(q))}
 return {n,D}
}
function rat(a,b){return Number(a.n*b.D*10n**12n/(a.D*b.n))/1e12}

const U=64,base=one(U,Array(12).fill(512),"mod"),old=union(maps(U,Array(12).fill(512),"mod"),8);
assert(base===64n*BigInt("978991685145184619703896699624184404743012221540623713596798095245262039837900972768970879557136118541504615546880"),"baseline");
let rows=[];
let budget=6144-Math.ceil((165453+16326)/110);
for(let first of [128,192,256,288,320,352,368,400,448,512]){
 let w=Math.floor((budget-first)/88)*8,extra=Math.floor((budget-first-11*w)/8);
 let width=[first,...Array.from({length:11},(_,i)=>w+(i<extra?8:0))];
 let refund=(6144-width.reduce((s,v)=>s+v,0))*110-16326;
 assert(refund>=165453,"refund");
 let v=one(U,width,"mod"),cl=union(maps(U,width,"mod"),8);
 rows.push({first,width,refund,numerator:String(v),q2:ratio(v,base),q8:rat(cl,old)});
}
return {rows,countChecks,dpPairs,dpTerms,scope:"Exact q2 and q8 union at U=64 only. Width redistribution at fixed modeled signing refund. No full security."};
}
console.log(JSON.stringify(screen(weights),null,2));