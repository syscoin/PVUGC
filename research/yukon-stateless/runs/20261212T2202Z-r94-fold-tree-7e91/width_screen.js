// R94 independent exact two-disclosure direct-coverage geometry screen.
// Pinned weighted books: upstream altantosun et al., #849 c461c7842b2a3df4f4e4c645a04b6a9bab7fa7dc,
// submission/ShrincsGolfCandidate/Match/CodeWBase.lean. Not a security certificate.
const weights={"wt0":[12,5,3,2,2,2,3,5,8,5,3,2,2,2,2,3,4,3,2,2,1,1,2,3,2,2,1,1,1,2,2,2,1,2,2,2,2,1,3,3,3,3,5,2,2,1,1,2,2,5,3,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,3,3,1,1,1,1,2,2,2,1,1,1,1,1,1,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,1,1,1,1,1,2],"wt1":[1,2,3,1,1,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,2,2,2,2,1,2,2,2,2,2,2,3,3,3,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,2,2,1,1,2,2,2,2,2,2,2,2,2,2,3,2,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,1,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,2,1,1,1,2,1,1,1,1,1,2,2,2,2,2,1,1,2,1,1],"wtM":[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],"wt14":[5,4,4,3,3,2,2,2,2,1,1,1,0,4,4,4,3,3,3,2,2,2,2,1,1,1,4,3,3,3,3,3,2,2,2,2,2,2,1,3,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,2,2,2,2,2,2,2,2,3,3,0,0,1,1,1,2,2,2,2,3,3,3,2,0,0,0,1,1,1,2,2,2,3,3,3,0,0,0,0,1,1,2,2,3,3,3]};
function run(){
const assert=(p,m)=>{if(!p)throw Error(m)};
const cfg=[[[5,6,8,8],8,weights.wt0,4],[[6,7,7,4],9,weights.wt1,4],[[8,8,6],9,weights.wtM,3],[[9,12,19],19,weights.wt14,2]];
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(const x of words(c.slice(1),e-i))a.push([i,...x]);return a}
let checks=0, transitions=0;
function build([caps,E,weights,L],last){
 const ws=words(caps,E);assert(ws.length===weights.length,"weight length");assert(weights.reduce((a,b)=>a+b,0)===255,"weight sum");
 const D=caps.length, full=(1<<D)-1,a=1<<L;
 function mask(t,h,c){if(c<0)return 0;let m=0;for(let d=0;d<D;d++){if((d<c&&t[d]<=h[d])||(d===c&&c<L)||(last&&d===2&&c===L&&t[d]<=h[d])||(last&&d===2&&c>=1&&t[d]===0&&h[1]===caps[1]))m|=1<<d;}return m}
 // Independently implement Lean agr/meets/leafSent on actual leaves.
 function literalMask(t,h,x,y,same){if(!same)return 0;let m=0;const agr=d=>(x>>Math.max(0,L-d))===(y>>Math.max(0,L-d));for(let d=0;d<D;d++){if((agr(d)&&(!agr(d+1)||t[d]<=h[d]))||(last&&d===2&&t[2]===0&&agr(1)&&h[1]===caps[1]))m|=1<<d;}return m}
 function pref(x,y){let q=x^y;return q===0?L:L-1-Math.floor(Math.log2(q))}
 for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let j=0;j<ws.length;j+=7)for(let k=0;k<ws.length;k+=11){assert(mask(ws[j],ws[k],pref(x,y))===literalMask(ws[j],ws[k],x,y,true),"mask");checks++}
 const hist=ws.map(t=>Array.from({length:L+2},(_,i)=>{let h=Array(1<<D).fill(0);for(let j=0;j<ws.length;j++)h[mask(t,ws[j],i-1)]+=weights[j];return h}));
 const cache=new Map();
 function count(c1,c2,known){let key=[c1,c2,known].join(",");if(cache.has(key))return cache.get(key);let n=0;for(let j=0;j<ws.length;j++){let h1=hist[j][c1+1],h2=hist[j][c2+1];for(let m=0;m<=full;m++)if(h1[m])for(let k=0;k<=full;k++)if(h2[k]&&(m|k|known)===full)n+=weights[j]*h1[m]*h2[k]}cache.set(key,n);return n}
 function known(x,y,z){let m=0;for(let d=0;d<L;d++){let size=1<<(L-d-1),lo=((x>> (L-d-1))^1)*size;let ok=true;for(let v=lo;v<lo+size;v++)if(v!==y&&v!==z){ok=false;break}if(ok)m|=1<<d}return m}
 function table(kind){let t=Array(2*a-1).fill(0);
 // kind 0: both same; 1: second different but same child group; 2: second outside child group.
 for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){
 if(y!==x&&(kind===2||z!==x))continue;
 let p=count(pref(x,y),kind===0?pref(x,z):-1,known(x,y,kind===2?-1:z));
 let delta=y===x?z-x:y-x;
 t[delta+a-1]+=p;transitions++;
 }return t.map(BigInt)}
 let terminal=[0n,0n];
 if(last)for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){terminal[0]+=BigInt(count(pref(x,y),pref(x,z),0));terminal[1]+=BigInt(count(pref(x,y),-1,0));}
 // independent direct triple check: selected local cases with exact weighted enumeration.
 for(const [x,y,z,kind] of [[0,0,1,0],[0,1,0,1],[a-1,a-1,0,2]]){let k=last?0:known(x,y,kind===2?-1:z);let want=count(pref(x,y),kind===0?pref(x,z):-1,k),actual=0;
 for(let i=0;i<ws.length;i++)for(let j=0;j<ws.length;j++)for(let l=0;l<ws.length;l++){if((literalMask(ws[i],ws[j],x,y,true)|literalMask(ws[i],ws[l],x,z,kind===0)|k)===full)actual+=weights[i]*weights[j]*weights[l]}
 assert(want===actual,"literal triple");checks++}
 return {a,table:last?null:[table(0),table(1),table(2)],terminal};
}
const B=cfg.map((c,i)=>build(c,i===3));
function one(U,mask){
 let width=[U,Math.min(16*U,512),...Array.from({length:12},(_,i)=>mask>>i&1?256:512),512];
 let dp=Array.from({length:512},(_,d)=>B[3].terminal[d===0?0:1]);
 for(let r=13;r>=0;r--){let b=B[r<2?r:2],a=b.a,n=width[r+1];assert((width[r]*a)%n===0,"relative delta invalid");
 let np=[];for(let d=0;d<width[r];d++){let off=d*a%n,k=d===0?0:off===0?1:2,T=b.table[k],s=0n;for(let i=0;i<T.length;i++)if(T[i])s+=T[i]*dp[(off+i-(a-1)+n)%n];np.push(s)}dp=np;
 }
 return dp[0]+2n*dp.slice(1).reduce((a,b)=>a+b,0n);
}
// Brute literal transition check of aggregation, using artificial continuation values,
// actual 8-leaf middle book but tiny widths. T is checked separately by direct enumeration.
const m=B[2],a=m.a;
for(let W of [4,8,16,32])for(let N of [8,16,32])if(W*a%N===0){
 const dp=Array.from({length:N},(_,d)=>BigInt((d*d+3)%13));
 for(let d=0;d<W;d++){let off=d*a%N,k=d===0?0:off===0?1:2;
 // Check the aggregation preserves modular relative destination for each continuing triple.
 for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){
 let dy=(y-x+N)%N,dz=(off+z-x+N)%N;if(dy&&dz)continue;
 assert((off===0||y===x),"group rule");let dest=dy===0?dz:dy;
 assert(dest===(off+(y===x?z-x:y-x)+N)%N,"destination");checks++;
 }
 }
}
const ratio=(a,b)=>Number(a*1000000000000n/b)/1e12;
let baseline=[16,32,64].map(u=>one(u,0));
let masks=new Set([0,4095,0x555,0xaaa]);for(let i=0;i<12;i++)for(let j=i;j<12;j++)masks.add(((1<<(j-i+1))-1)<<i);
let seed=0x94f071;for(let i=0;i<128;i++){seed=(Math.imul(seed,1664525)+1013904223)>>>0;masks.add(seed&4095)}
let rows=[];for(let mask of masks){let n=mask.toString(2).replace(/0/g,"").length;let nums=[16,32,64].map(u=>one(u,mask));let ratios=nums.map((x,i)=>ratio(x,baseline[i]));rows.push({mask,n,refundConservative:n*256*110-16326,ratio:ratios,max:Math.max(...ratios)});}
let best={};for(let row of rows){if(!best[row.n]||row.max<best[row.n].max)best[row.n]=row}
return {profiles:rows.length,checks,transitionTriples:transitions,baselineNumerators:baseline.map(String),denominator:"U^2 * 255^45 * 16^6 * 8^36 * 4^3",best,rows};
}

console.log(JSON.stringify(run(),null,2));
