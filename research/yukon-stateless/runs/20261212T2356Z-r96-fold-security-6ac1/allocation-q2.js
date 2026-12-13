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
function step(b,W,N,next){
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
 return (x,y)=>x===y?same[x%G]:pair[x%G][y%G];
}
function one(U,width){
 let W=[U,Math.min(U*16,512),...width,512];
 let dp=(x,y)=>B[3].terminal[x===y?0:1];
 for(let r=13;r>=0;r--)dp=step(B[r<2?r:2],W[r],W[r+1],dp);
 let v=0n;for(let x=0;x<U;x++)for(let y=0;y<U;y++)v+=(x===y?1n:2n)*dp(x,y);
 // Exact q=8 probability of a complete 8-child block in each round; union over rounds.
 let mass=Array(U).fill(1n),bits=Math.log2(U),common=BigInt((bits+44)*8),fire=0n,per=[];
 for(let r=0;r<14;r++){
  let a=B[r<2?r:2].a,G=W[r+1]/a;assert(Number.isInteger(G),"G");
  let m=Array(G).fill(0n);for(let x=0;x<mass.length;x++)m[x%G]+=mass[x];
  mass=Array.from({length:W[r+1]},(_,x)=>m[Math.floor(x/a)]);bits+=Math.log2(a);
  if(a===8){let v=40320n*m.reduce((s,x)=>s+x**8n,0n),d=BigInt(bits*8);fire+=v<<(common-d);per.push(String(v<<(common-d)))}
  assert(mass.reduce((a,b)=>a+b,0n)===1n<<BigInt(bits),"mass");
 }
 return {numerator:v,fire,per};
}
let U=[16,32,64],base=U.map(u=>one(u,Array(12).fill(512)));
const expected=["613075104496720228174499801144249812336542166496853972413225891839273263655144692918180139459007506333820025569280","707246344365587872674814539917894671131172831850489266682556596659161523238656818732550400898204914585689160417280","978991685145184619703896699624184404743012221540623713596798095245262039837900972768970879557136118541504615546880"];
assert(base.every((x,i)=>x.numerator===BigInt(U[i])*BigInt(expected[i])),"absolute baseline mismatch");

// R96: first 16-child transition bears extra width reduction; balance later deficits.
// R95 source reused verbatim above; original weighted books from #849.
let rows=[];
function add(name,width){let vals=U.map(u=>one(u,width));let refund=width.reduce((a,b)=>a+512-b,0)*110-16326;
 rows.push({name,width,refund,numerators:vals.map(x=>String(x.numerator)),q2:vals.map((x,i)=>ratio(x.numerator,base[i].numerator)),fireQ8:vals.map((x,i)=>ratio(x.fire,base[i].fire))});
}
add("R95",Array(12).fill(368));
for(let first of [64,128,192,256,320,368,416,480,512]){
 let d=Math.ceil((1653-(512-first))/8),lo=Math.floor(d/11),extra=d%11;
 let width=[first,...Array.from({length:11},(_,i)=>512-8*(lo+(i<extra?1:0)))];
 add("early-"+first,width);
 if([64,192,368].includes(first))add("late-"+first,[first,...width.slice(1).reverse()]);
}
return {rows,countChecks,dpPairs,dpTerms,scope:"Exact iid q2 direct/true coverage for q<8 and q8 full group event union upper bound. Geometry does not itself reduce signature bytes. No complete game or machine proof."};
}
console.log(JSON.stringify(screen(weights),null,2));
