// R95 exact direct coverage, weighted books from #849 c461c7842b2a3df4f4e4c645a04b6a9bab7fa7dc CodeWBase.lean
const weights={"wt0":[12,5,3,2,2,2,3,5,8,5,3,2,2,2,2,3,4,3,2,2,1,1,2,3,2,2,1,1,1,2,2,2,1,2,2,2,2,1,3,3,3,3,5,2,2,1,1,2,2,5,3,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,3,3,1,1,1,1,2,2,2,1,1,1,1,1,1,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,1,1,1,1,1,2],"wt1":[1,2,3,1,1,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,2,2,2,2,1,2,2,2,2,2,2,3,3,3,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,2,2,1,1,2,2,2,2,2,2,2,2,2,2,3,2,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,1,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,2,1,1,1,2,1,1,1,1,1,2,2,2,2,2,1,1,2,1,1],"wtM":[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],"wt14":[5,4,4,3,3,2,2,2,2,1,1,1,0,4,4,4,3,3,3,2,2,2,2,1,1,1,4,3,3,3,3,3,2,2,2,2,2,2,1,3,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,2,2,2,2,2,2,2,2,3,3,0,0,1,1,1,2,2,2,2,3,3,3,2,0,0,0,1,1,1,2,2,2,3,3,3,0,0,0,0,1,1,2,2,3,3,3]};
function screen(weights,qs){
const configs=[[[5,6,8,8],8,weights.wt0,4],[[6,7,7,4],9,weights.wt1,4],[[8,8,6],9,weights.wtM,3],[[9,12,19],19,weights.wt14,2]];
function assert(x,msg){if(!x)throw Error(msg)}
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(const x of words(c.slice(1),e-i))a.push([i,...x]);return a}
let countChecks=0,leafTuples=0,dpStates=0,transitionTerms=0;
function pop(x){let n=0;while(x){x&=x-1;n++}return n}
function tz(x,b){if(x===0)return b;let k=0;while(!(x&1)){x>>=1;k++}return k}
function book(caps,E,wt,L,last){
 let ws=words(caps,E),a=1<<L,D=caps.length,F=(1<<D)-1;
 assert(ws.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"weights");
 let prefix=Array.from({length:a},(_,x)=>x===0?L:L-1-Math.floor(Math.log2(x)));
 const m=(t,h,c)=>{let z=0;for(let d=0;d<D;d++)if((d<c&&t[d]<=h[d])||(d===c&&c<L)||(last&&d===2&&c===L&&t[d]<=h[d])||(last&&d===2&&c>=1&&t[2]===0&&h[1]===caps[1]))z|=1<<d;return z};
 const avoid=ws.map(t=>Array.from({length:L+1},(_,c)=>Array.from({length:F+1},(_,s)=>ws.reduce((n,h,j)=>n+((m(t,h,c)&s)?0:wt[j]),0))));
 const cache=new Map();
 function count(ps,known,q){
  const key=q+":"+known+":"+ps.slice().sort((a,b)=>a-b).join(",");
  if(cache.has(key))return cache.get(key);
  let want=F&~known,n=q>=6?0n:0;
  for(let s=want;;s=(s-1)&want){
   if(q>=6){
    let v=0n;
    for(let i=0;i<ws.length;i++){let x=BigInt(wt[i]);for(let c of ps)x*=BigInt(avoid[i][c][s]);v+=x}
    n+=(pop(s)&1)?-v:v;
   }else{
    let v=0;
    for(let i=0;i<ws.length;i++){let x=wt[i];for(let c of ps)x*=avoid[i][c][s];v+=x}
    n+=(pop(s)&1)?-v:v;
   }
   if(!s)break;
  }
  if(q>=6){n*=255n**BigInt(q-ps.length);assert(n>=0n,"negative count")}
  else {n*=255**(q-ps.length);assert(Number.isSafeInteger(n)&&n>=0,"unsafe count")}
  cache.set(key,n);return n;
 }
 function siblingMask(childMask){let k=0;for(let d=0;d<L;d++){let sz=1<<(L-d-1);let set=((1<<sz)-1)<<sz;if((childMask&set)===set)k|=1<<d}return k}
 // Independent explicit word recursion for selected single/two signatures (no other disclosures).
 for(let c=0;c<=L;c++)for(let known of [0,1,F]){
   let n=0;for(let i=0;i<ws.length;i++)for(let j=0;j<ws.length;j++)if((m(ws[i],ws[j],c)|known)===F)n+=wt[i]*wt[j];
   assert(n===count([c],known,1),"single literal");countChecks++;
 }
 for(const ps of [[0,L],[L,L],[Math.max(0,L-1),Math.max(0,L-1)]])for(let known of [0,1]){
   let n=0;for(let i=0;i<ws.length;i++)for(let j=0;j<ws.length;j++)for(let k=0;k<ws.length;k++)if((m(ws[i],ws[j],ps[0])|m(ws[i],ws[k],ps[1])|known)===F)n+=wt[i]*wt[j]*wt[k];
   assert(n===count(ps,known,2),"pair literal");countChecks++;
 }
 return {a,L,prefix,count,siblingMask,cache};
}
let books=configs.map((c,i)=>book(...c,i===3));
function states(b,q){let out=[];function rec(s,min){if(s.length===q-1){out.push([...s,b]);return}for(let k=min;k<=b;k++)rec([...s,k],k)}rec([],0);return out}
const stateKey=s=>s.join(",");
// Exact orbit compression: exchangeable same-owner / group / outside
// signatures. Outside-group nonzero leaves collapse by trailing zeros.
// The multinomial and leaf-fiber factors restore all labeled choices.
const groupCache=new WeakMap();
const factN=[1,1,2,6,24,120,720,5040];
function options(B,w,n,type,k){
 let C=groupCache.get(B);if(!C){C=new Map();groupCache.set(B,C)}
 let key=[w,n,type,k].join(":");if(C.has(key))return C.get(key);
 let opts=[];
 if(type<0){for(let x=0;x<B.a;x++)opts.push({t:x===0?n:tz(x,B.L),mask:1<<x,p:type===-2?B.prefix[x]:-1,m:1})}
 else{
   opts.push({t:Math.min(n,type+B.L),mask:0,p:-1,m:1});
   for(let z=0;z<B.L;z++)opts.push({t:z,mask:0,p:-1,m:2**(B.L-z-1)});
 }
 let out=[],chosen=[],nt=[],ps=[];
 function rec(i,lo,mask,eq,m){
   if(i===k){let mult=factN[k];for(let j=0;j<chosen.length;){let e=j+1;while(e<chosen.length&&chosen[e]===chosen[j])e++;mult/=factN[e-j];j=e}
     out.push({mask,eq,m:m*mult,nt:nt.slice(),ps:ps.slice()});return}
   for(let j=lo;j<opts.length;j++){let o=opts[j];chosen.push(j);nt.push(o.t);if(o.p>=0)ps.push(o.p);
     rec(i+1,j,mask|o.mask,eq||o.t===n,m*o.m);
     if(o.p>=0)ps.pop();nt.pop();chosen.pop();
   }
 }
 rec(0,0,0,false,1);C.set(key,out);return out;
}
function trans(B,w,n,q,s){
 let G=new Map();for(let t of s){let type=t===w?-2:t>=n-B.L?-1:t;G.set(type,(G.get(type)||0)+1)}
 let groups=[...G].map(([type,k])=>options(B,w,n,type,k));
 let nt=[],ps=[],out=new Map();
 function visit(i,mask,eq,m){
   if(i===groups.length){if(!eq)return;leafTuples++;let v=B.count(ps,B.siblingMask(mask),q);if(!v)return;let k=stateKey(nt.slice().sort((a,b)=>a-b));out.set(k,(out.get(k)||0n)+BigInt(v)*BigInt(m));return}
   for(let o of groups[i]){if(i===groups.length-1&&!eq&&!o.eq)continue;
     nt.push(...o.nt);ps.push(...o.ps);visit(i+1,mask|o.mask,eq||o.eq,m*o.m);nt.length-=o.nt.length;ps.length-=o.ps.length;
   }
 }
 visit(0,0,false,1);
 return out;
}
let T=new Map();
function step(B,w,n,q,dp,kind){
 let k=[kind,w,n,q].join(":");
 if(!T.has(k)){
  let table=states(w,q).map(s=>[stateKey(s),trans(B,w,n,q,s)]);
  T.set(k,table);
 }
 let np=new Map();
 for(let [s,rs] of T.get(k)){let v=0n;for(let [t,c] of rs){v+=c*(dp.get(t)||0n);transitionTerms++}np.set(s,v*BigInt(B.a));dpStates++}
 return np;
}
function terminal(w,q){
 const B=books[3],out=new Map(),byK=new Map();
 for(let s of states(w,q)){
   let k=s.filter(t=>t===w).length;
   if(!byK.has(k)){
    let ps=[],v=0n;function visit(i){if(i===k){v+=BigInt(B.count(ps,0,q));return}for(let x=0;x<B.a;x++){ps.push(B.prefix[x]);visit(i+1);ps.pop()}}visit(0);
    byK.set(k,v*BigInt(B.a)**BigInt(q-k+1));
   }out.set(stateKey(s),byK.get(k));
 }return out;
}
function factorial(n){let x=1n;for(let i=2;i<=n;i++)x*=BigInt(i);return x}
function initial(w,q,dp){let n=0n;for(let s of states(w,q)){let counts=Array(w+1).fill(0);s.forEach(t=>counts[t]++);let mult=factorial(q);for(let k of counts)mult/=factorial(k);for(let t=0;t<w;t++)mult*=2n**BigInt((w-t-1)*counts[t]);n+=mult*(dp.get(stateKey(s))||0n)}return n}
function one(U,mask,q){
 let W=[U,Math.min(16*U,512),...Array.from({length:12},(_,i)=>mask>>i&1?256:512),512].map(Math.log2);
 let dp=terminal(W[14],q);for(let r=13;r>=0;r--)dp=step(books[r<2?r:2],W[r],W[r+1],q,dp,r<2?r:2);
 return initial(W[0],q,dp);
}
const ref=["613075104496720228174499801144249812336542166496853972413225891839273263655144692918180139459007506333820025569280","707246344365587872674814539917894671131172831850489266682556596659161523238656818732550400898204914585689160417280","978991685145184619703896699624184404743012221540623713596798095245262039837900972768970879557136118541504615546880"];
function logBig(x){let s=x.toString(2);return s.length-1+Math.log2(parseInt(s.slice(0,53),2)/2**(Math.min(53,s.length)-1))}
let rows=[];
for(let q of qs){
 let base=[16,32,64].map(U=>one(U,0,q));if(q===2)assert(base.map(String).every((x,i)=>x===ref[i]),"R94 exact q2 mismatch");
 for(let mask of [0,4064,4088,4095]){
  let nums=[16,32,64].map(U=>mask===0?base[[16,32,64].indexOf(U)]:one(U,mask,q));
  rows.push({q,mask,numerators:nums.map(String),ratio:nums.map((x,i)=>Number(x*1000000000000n/base[i])/1e12),log2prob:nums.map((x,i)=>logBig(x)-q*Math.log2([16,32,64][i])-(q+1)*(46+15*Math.log2(255)))});
 }
}
return {rows,countChecks,leafTuples,dpStates,transitionTerms,tableCount:T.size,scope:"uniform independent direct coverage; q<8 combinatorial true=direct lemma in report; no adaptive, pair or high-q firewall proof"};
}
console.log(JSON.stringify(screen(weights,process.argv.slice(2).length?process.argv.slice(2).map(Number):[2,3,4,5,6]),null,2));
