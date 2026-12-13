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
function one(U,width,mode){
 let W=[U,Math.min(U*16,512),...width,512];
 let assignment=maps(U,width,mode);
 let dp=(x,y)=>B[3].terminal[x===y?0:1];
 for(let r=13;r>=0;r--)dp=step(B[r<2?r:2],W[r],W[r+1],dp,assignment[r].map);
 let v=0n;for(let x=0;x<U;x++)for(let y=0;y<U;y++)v+=(x===y?1n:2n)*dp(x,y);
 return v;
}
let U=[16,32,64],base=U.map(u=>one(u,Array(12).fill(512),"mod"));
const expected=["613075104496720228174499801144249812336542166496853972413225891839273263655144692918180139459007506333820025569280","707246344365587872674814539917894671131172831850489266682556596659161523238656818732550400898204914585689160417280","978991685145184619703896699624184404743012221540623713596798095245262039837900972768970879557136118541504615546880"];
assert(base.every((x,i)=>x===BigInt(U[i])*BigInt(expected[i])),"baseline");
let rows=[];for(let mode of ["mod","near","far","xor"]){let v=U.map(u=>one(u,Array(12).fill(368),mode));rows.push({mode,numerators:v.map(String),q2:v.map((x,i)=>ratio(x,base[i]))})}
let forget=[];
for(let mode of ["near","far","xor"]){
 let a=maps(64,Array(12).fill(368),mode),checks=0;
 for(let r=2;r+2<14;r++){
  let W=a[r].map.length;
  for(let o=0;o<W;o++)for(let d=0;d<512;d++){
   let v=o,w=0;for(let j=0;j<3;j++){let x=(d>>(6-3*j))&7;v=a[r+j].map[v]*8+x;w=a[r+j].map[w]*8+x;}
   assert(v===w,"reset");checks++;
  }
 }
 let z=0n,D=2n**50n;for(let r=2;r<14;r++)for(let m of a[r].m)z+=(m*(D/a[r].den))**8n;
 let mod=maps(64,Array(12).fill(368),"mod"),zz=0n;for(let r=2;r<14;r++)for(let m of mod[r].m)zz+=(m*(D/mod[r].den))**8n;
 forget.push({mode,checks,q8VersusModulo:ratio(z,zz),q8Numerator:String(z),modNumerator:String(zz)});
}
return {rows,forget,countChecks,dpPairs,dpTerms,scope:"Exact iid q2 direct coverage and middle-layer q8 union, quotient topology; no full-game security."};
}
console.log(JSON.stringify(screen(weights),null,2));