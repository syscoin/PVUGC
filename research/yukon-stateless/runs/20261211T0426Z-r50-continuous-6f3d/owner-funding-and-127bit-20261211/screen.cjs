"use strict";
function rational(){
const abs=x=>x<0n?-x:x;
const gcd=(a,b)=>{a=abs(a);b=abs(b);while(b){const r=a%b;a=b;b=r}return a};
const R=(n,d=1n)=>{n=BigInt(n);d=BigInt(d);if(d<0n){n=-n;d=-d}if(!d)throw Error("zero denominator");const g=gcd(n,d);return[n/g,d/g]};
const add=(a,b)=>R(a[0]*b[1]+b[0]*a[1],a[1]*b[1]),neg=a=>[-a[0],a[1]],sub=(a,b)=>add(a,neg(b)),mul=(a,b)=>R(a[0]*b[0],a[1]*b[1]),div=(a,b)=>R(a[0]*b[1],a[1]*b[0]);
const pow=(a,n)=>R(a[0]**BigInt(n),a[1]**BigInt(n)),lt=(a,b)=>a[0]*b[1]<b[0]*a[1],le=(a,b)=>!lt(b,a);
const round=(a,D)=>R((a[0]*D+a[1]-1n)/a[1],D),sum=a=>a.reduce(add,R(0)),prod=a=>a.reduce(mul,R(1));
const dec=(a,n=40)=>{const sg=a[0]<0n?"-":"",k=abs(a[0])*10n**BigInt(n)/a[1],t=String(k).padStart(n+1,"0");return sg+t.slice(0,-n)+"."+t.slice(-n)};
const I=R(1),zr=R(10000029613885n,10000000000000n),weights=[R(25n*960n*312n,4992n*2160n),R(30n*(960n*100n+32n*312n),4992n*2160n),R(36n*32n*100n,4992n*2160n)];
function affine(z,Sr,qs){const p=qs.map((q,i)=>add(R(1,1n<<BigInt([19,23,28,34][i])),pow(R(q,10000000n),14))),sib=[z[12],z[13],z[14],I],zt=z.slice(4,8),zc=z.slice(8,12),f=p.map((p,i)=>prod([p,sib[i],zc[i]]));
const k=[prod([Sr[0],Sr[1],zt[0],Sr[2],zt[1],Sr[3],zt[2],zt[3]]),
add(mul(Sr[0],add(mul(Sr[1],mul(zt[0],add(prod([Sr[2],zt[1],f[3]]),f[2]))),f[1])),f[0]),
prod([zc[0],zc[1],Sr[2],zt[1],Sr[3],zt[2],zt[3]]),
mul(zc[0],add(mul(zc[1],sum([prod([Sr[2],zt[1],f[3]]),f[2],sib[1]])),sib[0])),
sum(weights.map((w,i)=>mul(w,z[i+1])))];return k.map(x=>round(x,10000000000n))}
function solve(z,k,acc){const u=Array(27);u[26]=I;
for(let j=25;j>=0;j--){const r=R(j*6,2160),t=div(mul(r,R(6,4992)),R(512)),den=sub(I,mul(zr,add(sub(I,acc),mul(acc,r))));if(!lt(R(0),den))return null;
const numerator=prod([zr,acc,add(mul(k[4],add(k[0],mul(k[1],u[j+1]))),prod([t,z[15],add(k[2],mul(k[3],u[j+1]))]))]);
u[j]=round(div(numerator,den),1000000n)}
const result=prod([z[0],zr,u[0]]);
return{result,u,pass:le(result,R(65536))};}
function verify(z,k,acc,u){
 let ok=true;
 for(let j=0;j<26;j++){
  const r=R(j*6,2160),t=div(mul(r,R(6,4992)),R(512));
  const ff=mul(k[4],add(k[0],mul(k[1],u[j+1])));
  const tt=prod([t,z[15],add(k[2],mul(k[3],u[j+1]))]);
  const mix=sum([mul(r,u[j]),ff,tt]);
  const rhs=mul(zr,add(mul(sub(I,acc),u[j]),mul(acc,mix)));
  if(!le(rhs,u[j]))ok=false;
 }return ok;
}
return {R,add,sub,mul,div,pow,round,sum,prod,lt,le,dec,affine,solve,verify,zr,weights};
}
function bookLaw(){
const words=(caps,E)=>{let out=[];const go=(i,e,w)=>{if(i===caps.length){if(e===0)out.push(w);return;}for(let x=0;x<=Math.min(caps[i],e);x++)go(i+1,e-x,[...w,x]);};go(0,E,[]);return out;};
const pop=x=>{let c=0;for(;x;x>>=1)c+=x&1;return c;};
function covers(t,ds){return t.every((x,i)=>ds.some(d=>d[i]>=x));}
function conditionals(caps,E,weights=null,Q=4){
 const W=words(caps,E),N=weights?weights.reduce((s,n)=>s+n,0):W.length,L=caps.length,maskN=1<<L,wt=weights??Array(W.length).fill(1);
 if(wt.length!==W.length)throw Error("weightlength");
 const nums=Array(Q+1).fill(0n),sampleWitness=[];
 for(let ti=0;ti<W.length;ti++){
  const t=W[ti],bad=Array(maskN).fill(0);
  for(let vi=0;vi<W.length;vi++){
   let mask=0;for(let j=0;j<L;j++)if(W[vi][j]<t[j])mask|=1<<j;
   bad[mask]+=wt[vi];
  }
  for(let j=0;j<L;j++)for(let m=0;m<maskN;m++)if(!(m&(1<<j)))bad[m]+=bad[m|(1<<j)];
  for(let m=0;m<maskN;m++){let p=1n;const v=BigInt(bad[m]),sgn=pop(m)%2?-1n:1n;for(let q=0;q<=Q;q++){nums[q]+=BigInt(wt[ti])*sgn*p;p*=v;}}
  if(!sampleWitness.length){
   for(let i=0;i<L;i++)for(let j=i+1;j<L;j++)if(t[i]>0&&t[i]<caps[i]&&t[j]>0&&t[j]<caps[j]){
    const a=t.slice(),b=t.slice();a[i]++;a[j]--;b[i]--;b[j]++;
    if(!covers(t,[a,b])||covers(t,[a])||covers(t,[b]))throw Error("regression");
    sampleWitness.push({target:t,a,b});break;
   }
  }
 }
 const row=nums.map((num,q)=>{const den=BigInt(N)**BigInt(q+1);if(num<0n||num>den)throw Error("range");return{q,numerator:String(num),denominator:String(den),probability:Number(num)/Number(den)}}); 
 if(nums[1]!==wt.reduce((s,w)=>s+BigInt(w*w),0n))throw Error("antichain q1");
 return {caps,E,distinct_words:W.length,rank_slots:N,row,witness:sampleWitness[0]};
}
function brute(caps,E,q){const W=words(caps,E);let count=0n;const go=(t,ds)=>{if(ds.length===q){if(covers(t,ds))count++;return;}for(const a of W)go(t,[...ds,a]);};for(const t of W)go(t,[]);return count;}
function countWords(caps,E){let a=Array(E+1).fill(0n);a[0]=1n;for(const c of caps){let b=Array(E+1).fill(0n);for(let e=0;e<=E;e++)for(let x=0;x<=Math.min(c,e);x++)b[e]+=a[e-x];a=b;}return a[E];}
return{words,covers,conditionals,brute,countWords};
}
function compute(input){
 const r=rational(),check=(p,m)=>{if(!p)throw Error(m)};
 const S=1n<<64n,zn=18446798701602677395n;
 const up=(a,b)=>a*b/S+1n;
 function powUp(n){let y=S;for(let k=23;k>=0;k--){y=up(y,y);if((BigInt(n)>>BigInt(k))&1n)y=up(y,zn);}return y;}
 const old=input.old,acc=r.R(old.acc.numerator,old.acc.denominator);
 const oldz=old.ws.map(x=>r.R(BigInt(x[3])*2n**BigInt(x[1]),1000000000000n)),oldk=old.ab.map(x=>r.R(x,10000000000n)),oldu=old.U.map(x=>r.R(x,1000000n));
 check(r.verify(oldz,oldk,acc,oldu),"old 26 recurrence inequalities");
 const oldMoment=r.prod([oldz[0],r.zr,oldu[0]]);
 check(r.dec(oldMoment)==="65364.6086502369870682127799190517050000000000","old accepted moment");
 const FS=(u,W,c=220)=>u-2+u*255+Math.min(16*u,W)*190+(12*110+154+c-220)*W;
 const defs=[["accepted-owners-long-pair",[16,32,64],512,658],["top-halving-only-long-pair",[8,16,32],512,658],["all-middle-halving-long-pair",[8,16,32],256,658],["all-middle-halving-old-pair",[8,16,32],256,220]];
 const funding=defs.map(([name,U,W,C])=>{
  const fs=U.map(u=>FS(u,W,C)),rows=input.changed_u8.rows.slice();
  for(let i=0;i<3;i++)rows[1+i]+=fs[i]-input.changed_u8.FS[i];
  rows[15]+=fs[2]-input.changed_u8.FS[2];
  const z=rows.map(n=>r.R(powUp(n),S)),k=r.affine(z,input.changed_u8.Sr.map(x=>r.R(x,10000000000n)),input.changed_u8.q.map(BigInt));
  const values=[3998,3459,3150,2698].map(K=>{const aa=r.mul(acc,r.R(K,3998)),s=r.solve(z,k,aa);check(s&&r.verify(z,k,aa,s.u),"new recurrence");return{K,exact:s.result,decimal:r.dec(s.result),pass:s.pass};});
  return{name,U,W,C,FS:fs,rows,values};
 });
 const law=bookLaw(),oldLocal=law.conditionals(input.book.caps,input.book.E,input.book.wt,20);
 const high=oldLocal.row.slice(15).map(x=>({q:x.q,universal_lower:r.R(x.q-4,x.q+1),old_pair_conditional:r.pow(r.R(x.numerator,x.denominator),2)}));
 let cases=0,tuples=0;const grid=[];for(let a=0;a<3;a++)for(let b=0;b<3;b++)grid.push([a,b]);
 for(let bits=1;bits<512;bits++){const B=grid.filter((_,i)=>(bits>>i)&1);if(B.length>3)continue;
  for(let q=1;q<=3;q++){let good=0,total=0;const rec=(target,draws)=>{if(draws.length===q){total++;if(law.covers(target,draws))good++;return;}for(const d of B)rec(target,draws.concat([d]));};for(const t of B)rec(t,[]);check(BigInt(good)*BigInt(q+1)>=BigInt(total)*BigInt(Math.max(0,q+1-2)),"exchangeability bound crosscheck");cases++;tuples+=total;}
 }
 const targetWords=47*47,capacity=K=>(K+1)*(K+4)/2;let K=0;while(capacity(K)<targetWords)K++;
 check(K===64&&capacity(63)===2144&&capacity(64)===2210,"sum-cardinality bound");
 const verifyFloor=2*K,oldPairVerify=68,maxAt2744=Math.floor(4121*2744/5024),extraOuter=verifyFloor-oldPairVerify-1+2262-maxAt2744;
 const prod=a=>a.reduce((s,x)=>s*BigInt(x),1n),bits=n=>n<=1n?0:(n-1n).toString(2).length;
 const common=(1n<<BigInt(input.signature_raw_bits))*prod(input.small_common),oldDomain=common*143n*135n**168n;
 check(Math.ceil(bits(oldDomain)/8)===2758,"current whole cardinality");
 const packing=[["chain132_only",64,135,143],["node36_only",135,128,143],["chain132_node36",64,128,143],["all_with_guard",64,128,64]].map(([name,C,M,G])=>{
  const domain=common*BigInt(G)*BigInt(C)**132n*BigInt(M)**36n,bytes=Math.ceil(bits(domain)/8);return{name,C,M,G,domain,wire_upper_bytes:bytes,whole_bytes_saved:2758-bytes,verification_cuts:2262-Math.floor(4121*bytes/5024),display_log_gain:132*Math.log2(135/C)+36*Math.log2(135/M)+Math.log2(143/G)};
 });
 const unit=r.R(1,1n<<127n),c=r.add(r.R(128,135),r.R(1,1n<<52n));
 const infl=r.mul(r.add(r.R(1),r.R(5,1n<<24n)),r.add(r.R(1),r.R(1,1n<<80n)));
 const newChainPrice=r.R(2),newNodePrice=r.R(1);
 check(r.lt(r.R(1),r.mul(infl,newNodePrice))&&r.lt(r.R(1),newChainPrice),"127-bit inherited bill obstruction");
 return JSON.parse(JSON.stringify({
 kind:"BOUNDED_OWNER_FUNDING_AND_127BIT_ADMISSION_SCREEN",source_commit:input.source_commit,baseline:{moment:r.dec(oldMoment),all26:true,keygen:394537,keygen_budget:395263},
 funding,high_load:{scope:"Conditional same owner and same full joint leaf route; q is local count, not total position load.",rows:high,old_single_book:oldLocal,crosschecks:{cases,tuples}},
 verification:{target_words:targetWords,private_projection_sum_bound:"(K+1)(K+4)/2",K_min:K,at63:capacity(63),at64:capacity(64),chain_calls_floor:verifyFloor,old_two_round_all_calls:oldPairVerify,optimistic_initial_owner_path_refund:1,optimistic_signature_bytes:2744,max_verify_calls:maxAt2744,required_other_call_cuts_at_least:extraOuter,nominal_both_savings_signature:2728,nominal_both_max_verify:Math.floor(4121*2728/5024),nominal_both_required_other_cuts:verifyFloor-oldPairVerify-1+2262-Math.floor(4121*2728/5024)},
 packing:{old_domain:oldDomain,old_bytes:2758,profiles:packing,current_c_normalized:c,current_c_decimal:r.dec(c),new_chain_site_price_normalized:newChainPrice,new_node_site_floor_normalized:newNodePrice,unchanged_closing_multiplier:infl,unchanged_closing_multiplier_decimal:r.dec(infl),chain_bill_floor:r.mul(infl,newChainPrice),node_bill_floor:r.mul(infl,newNodePrice)},
 scope:"Conditional arithmetic and source-level proof audit only. Funding uses inherited U8 search/cap witnesses hypothetically and does not validate altered owner geometry. High-load bound is not a whole-graph bill. 127-bit obstruction is to the existing certificate, not an attack or global impossibility. No selected source, executable, job, or upstream submission changed."
 },(_,v)=>typeof v==="bigint"?String(v):v));
}
if (typeof module !== "undefined") module.exports = { compute };
if (typeof require !== "undefined" && require.main === module) {
  const fs = require("fs");
  const input = JSON.parse(fs.readFileSync(process.argv[2] || __dirname + "/INPUT.json", "utf8"));
  const text = JSON.stringify(compute(input), null, 2) + "\n";
  if (process.argv[3]) fs.writeFileSync(process.argv[3], text); else process.stdout.write(text);
}
