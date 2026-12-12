// R62 exact necessary-resource screens. Node 18+; no dependencies.
// Inputs copied from #813 Match/SkelParams.lean and SkelScheme.lean.
function screen(){
const SCALE=1n<<64n, FULL=1n<<128n;
const caps=[7183,1492,543,274,134,115,112], base=[19,8,7,6,4,4,4], R=12;
const levels=Array.from({length:9},()=>[]);
function shape(m,d,i){
 if(m===0 || (m===1 && 156<=2*i)) return {tip:true,cap:R};
 const free=m===1 || (m===2 && 156<=4*i);
 const l=shape(m-1,d+1,2*i),r=shape(m-1,d+1,2*i+1);
 return {tip:false,free,cap:d===0?1:caps[d-1],l,r};
}
const root=shape(8,0,0), keys=levels.map(()=>new Map());
function intern(t,d){
 const l=t.tip?-1:intern(t.l,d+1),r=t.tip?-1:intern(t.r,d+1);
 const key=t.tip?'tip':JSON.stringify([t.cap,t.free,l,r]);
 if(!keys[d].has(key)){keys[d].set(key,levels[d].length);levels[d].push({...t,l,r});}
 return keys[d].get(key);
}
intern(root,0);
const ceil=(x,y)=>(x+y-1n)/y;

const FP=1n<<256n;
function powDown(x,n){let y=FP;while(n){if(n&1n)y=y*x/FP;x=x*x/FP;n>>=1n;}return y;}
function occBound(a,c,b){
 const M=1n<<BigInt(b);
 const exponent=ceil(a*c,SCALE*SCALE);
 return powDown(FP-FP/M,exponent);
}

function join(a,c,b,cap){
 const M=1n<<BigInt(b), max=BigInt(2*cap)*SCALE;
 // Every join of keygen must have a pair. These are necessary, not sufficient.
 if(b>0){
  if(occBound(a,c,b)>FP/FULL)return null; // occupancy + double Jensen
  if(a+c<128n*SCALE)return null; // disjoint half buckets + Jensen
  for(const [x,y] of [[a,c],[c,a]]){
   const X=ceil(x,SCALE),Y=ceil(y,SCALE);
   if(X===0n)return null;
   if(2n*X<=M){
    const g=M/(2n*X);
    if(ceil(Y,g)<128n)return null; // Bernoulli per block, Jensen
   }
  }
 }
 const u=ceil(a*c,M*SCALE);
 if(u*FULL < SCALE*(FULL-1n))return null;
 return u<max?u:max;
}
function evalLevel(v,d,b){
 let out=[];
 for(const t of levels[d]){
  if(t.tip){out.push(BigInt(R)*SCALE);continue;}
  const u=join(v[t.l],v[t.r],t.free?0:b,t.cap);
  if(u===null)return null;
  out.push(u);
 }
 return out;
}
function dominates(a,b){return a.sum>=b.sum&&a.v.every((x,i)=>x>=b.v[i]);}
function prune(xs){
 xs.sort((a,b)=>b.sum-a.sum);
 let f=[];
 for(const x of xs){if(f.some(y=>dominates(y,x)))continue;
  f=f.filter(y=>!dominates(x,y));f.push(x);}
 return f;
}
let front=[{sum:0,v:levels[8].map(()=>BigInt(R)*SCALE),bits:[]}], stats=[];
for(let d=7;d>=0;d--){
 let next=[],tested=0,passing=0;
 for(const f of front)for(let b=0;b<=(d===7?0:120);b++){
  tested++;const v=evalLevel(f.v,d,b);if(v===null)continue;
  passing++;next.push({sum:f.sum+b,v,bits:[b,...f.bits]});
 }
 front=prune(next);
 stats.push({depth:d,shapes:levels[d].length,tested,passing,front:front.length,max:Math.max(...front.map(x=>x.sum))});
}
let control=levels[8].map(()=>BigInt(R)*SCALE), ctl=[];
for(let d=7;d>=0;d--){control=evalLevel(control,d,base[d]||0);if(!control)throw Error('baseline excluded');ctl.push({d,means:control.map(x=>Number(x)/Number(SCALE))});}
const best=front.reduce((a,b)=>a.sum>=b.sum?a:b);
function choose(n,k){let v=1n;for(let i=1n;i<=BigInt(k);i++)v=v*(n-i+1n)/i;return v;}
function log2(x){return Math.log2(Number(x));}
let multi=[];
for(const [phase,B] of [['keygen',395263],['sign',3744996]])for(let k=2;k<=12;k++){
 let winner=null;
 // T=(1+j/16)B, tail <=2^-j exactly; T rounded down (N>T implies N>=fractional threshold).
 for(let j=1;j<=64;j++){
  const T=BigInt(Math.floor((16+j)*B/16)), combos=choose(T,k);
  // upper success numerator over 2^(128+j).
  const num=(1n<<128n)+(combos<<BigInt(j)), den=1n<<BigInt(128+j);
  if(winner===null||num*winner.den<winner.num*den)winner={j,T,num,den,combos};
 }
 multi.push({phase,k,j:winner.j,T:String(winner.T),combos:String(winner.combos),
  upper:Number(winner.num)/Number(winner.den),excludes:winner.num*FULL<winner.den*(FULL-1n),
  log2Combos:log2(winner.combos)});
}
return {scale:String(SCALE),base,baseSum:base.reduce((x,y)=>x+y,0),best:{sum:best.sum,bits:best.bits,means:best.v.map(String),extra:best.sum-base.reduce((x,y)=>x+y,0)},stats,control:ctl,multi};
}
const result=screen(); if(typeof console!=='undefined')console.log(JSON.stringify(result,null,2));
