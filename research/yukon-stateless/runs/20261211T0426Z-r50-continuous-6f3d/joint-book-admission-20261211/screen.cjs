#!/usr/bin/env node
"use strict";
/* Numerical admission screens; see REPORT and SOURCE-ATTRIBUTION. */
function createModel(){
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
function createCoverage(){
const agr=(L,d,a,b)=>Math.floor(a/2**(L-d))===Math.floor(b/2**(L-d));
const child=(L,o,x)=>(o*2**L+x)%512;
function owners(p,c){const a=[c.u%p.U];for(let r=0;r<p.depths.length-1;r++)a.push(child(p.depths[r],a[r],c.leaves[r]));return a;}
function coverage(p,t,S){
 const R=p.depths.length,ot=owners(p,t),oh=S.map(h=>owners(p,h));
 const opened=Array.from({length:R},(_,r)=>new Set(oh.map(o=>o[r]))),known=Array(R);known[R-1]=new Set(opened[R-1]);
 for(let r=R-2;r>=0;r--){known[r]=new Set(opened[r]);for(let o=0;o<512;o++)if(Array.from({length:2**p.depths[r]},(_,x)=>child(p.depths[r],o,x)).every(c=>known[r+1].has(c)))known[r].add(o);}
 const meets=(r,d,h)=>agr(p.depths[r],d,t.leaves[r],h.leaves[r])&&(!agr(p.depths[r],d+1,t.leaves[r],h.leaves[r])||t.words[r][d]<=h.words[r][d]);
 const at=(r,K)=>Array.from({length:p.depths[r]},(_,d)=>S.some((h,i)=>oh[i][r]===ot[r]&&meets(r,d,h))||
 Array.from({length:2**p.depths[r]},(_,x)=>x).filter(x=>agr(p.depths[r],d,t.leaves[r],x)&&!agr(p.depths[r],d+1,t.leaves[r],x)).every(x=>K[r+1].has(child(p.depths[r],ot[r],x)))).every(Boolean);
 const last=R-1,leafSent=h=>t.words[last][2]===0&&agr(2,1,t.leaves[last],h.leaves[last])&&h.words[last][1]===p.caps[last][1];
 const lastOK=[0,1,2].every(d=>S.some((h,i)=>oh[i][last]===ot[last]&&(meets(last,d,h)||(d===2&&leafSent(h)))));
 return{direct:Array.from({length:R-1},(_,r)=>at(r,opened)&&(opened[r].has(ot[r])||opened[r+1].has(ot[r+1]))).every(Boolean)&&lastOK,
 actual:Array.from({length:R-1},(_,r)=>at(r,known)).every(Boolean)&&lastOK,opened:opened.map(x=>x.size),known:known.map(x=>x.size)};
}
return{agr,child,owners,coverage};
}
function createProjection(){
const widthProjection=caps=>caps.length===1?1:caps.map((_,omit)=>caps.reduce((p,c,i)=>p*(i===omit?1:c+1),1)).reduce((a,b)=>Math.min(a,b),Infinity);
function optimize(B){
 let best={bound:-1},profiles=0;
 for(let a=0;2*a<=B;a++)for(let b=0;2*a+4*b<=B;b++)for(let c=0;2*a+4*b+8*c<=B;c++){
  const remain=B-2*a-4*b-8*c,d=Math.floor(remain/6),w3=widthProjection([a,b,c]),w2=d+1,bound=w3+w2;
  profiles++;if(bound>best.bound)best={caps3:[a,b,c],caps2:[d,d],used_cost:2*a+4*b+8*c+6*d,bound,w3,w2,unused:remain-6*d};
 }return{B,profiles,best};
}
function hasProperty(C){for(let ti=0;ti<C.length;ti++)for(let a=0;a<C.length;a++)if(a!==ti)for(let b=a;b<C.length;b++)if(b!==ti&&C[ti].every((x,i)=>x<=Math.max(C[a][i],C[b][i])))return false;return true;}
function groups(C,split){const A=[],B=[];for(let i=0;i<C.length;i++){const first=!C.some((v,j)=>j!==i&&C[i].slice(0,split).every((x,k)=>x<=v[k]));const second=!C.some((v,j)=>j!==i&&C[i].slice(split).every((x,k)=>x<=v[split+k]));if(!first&&!second)throw Error("private projection failure");(first?A:B).push(C[i]);}
 const antichain=items=>{for(let i=0;i<items.length;i++)for(let j=0;j<items.length;j++)if(i!==j&&items[i].every((x,k)=>x<=items[j][k]))return false;return true;};
 if(!antichain(A.map(w=>w.slice(0,split)))||!antichain(B.map(w=>w.slice(split))))throw Error("antichain failure");return{A:A.length,B:B.length};
}
return{widthProjection,optimize,hasProperty,groups};
}
function compute(input){
const m=createModel(),c=createCoverage(),p=createProjection();
const tiny=input.tiny_cases.map(([n,k,g,E])=>{const caps=Array(n).fill(k).concat([g]),r=m.conditionals(caps,E,null,3),num=m.brute(caps,E,2);if(r.row[2].numerator!==String(num))throw Error("tiny regression");return{n,c:k,g,E,words:r.distinct_words,q2:String(num),q3_num:r.row[3].numerator};});
const old30=Array(10).fill(4).concat(Array(19).fill(3),[0]),a30=old30.slice(),b30=old30.slice();a30[0]++;a30[1]--;b30[0]--;b30[1]++;
if(!m.covers(old30,[a30,b30])||m.covers(old30,[a30])||m.covers(old30,[b30]))throw Error("2490 witness");
const bk=input.books[2],old=m.conditionals(bk.caps,bk.E,bk.wt,4),joint=m.conditionals(input.joint_caps,input.joint_sum,null,4),comp=joint.row.map((r,q)=>({q,old_numerator:String(BigInt(old.row[q].numerator)**2n),old_denominator:String(BigInt(old.row[q].denominator)**2n),joint_numerator:r.numerator,joint_denominator:r.denominator,ratio:q?r.probability/(old.row[q].probability**2):null,equal_route_ratio:q?2**q*r.probability/(old.row[q].probability**2):null}));
const depths=Array.from({length:15},(_,r)=>r<2?4:r<14?3:2);depths[3]=2;
const books=input.books,W=books.map(b=>m.words(b.caps,b.E)),pick=i=>W[i].find((_,j)=>books[i].wt[j]>0),caps=Array.from({length:15},(_,r)=>books[r===0?0:r===1?1:r===14?3:2].caps);caps[3]=input.joint_caps.slice(3);
const shape={U:16,depths,caps},make=v=>{const words=Array.from({length:15},(_,r)=>pick(r===0?0:r===1?1:r===14?3:2).slice());words[2]=v.slice(0,3);words[3]=v.slice(3);return{u:0,leaves:Array(15).fill(0),words};};
const t=make(joint.witness.target),a=make(joint.witness.a),b=make(joint.witness.b),graph=[[],[a],[b],[a,b]].map(S=>c.coverage(shape,t,S));
if(graph[0].actual||graph[1].actual||graph[2].actual||!graph[3].actual||!graph[3].direct)throw Error("graph regression");
const budget=p.optimize(input.construction.weighted_cap_budget),tests=input.projection_test_caps.map(caps=>{let W=[[]];for(const x of caps)W=W.flatMap(w=>Array.from({length:x+1},(_,n)=>w.concat([n])));const split=Math.floor(caps.length/2),bound=p.widthProjection(caps.slice(0,split))+p.widthProjection(caps.slice(split));let admitted=0,max=0;for(let mask=0;mask<2**W.length;mask++){const C=W.filter((_,i)=>mask&(1<<i));if(p.hasProperty(C)){p.groups(C,split);if(C.length>bound)throw Error("projection bound");admitted++;max=Math.max(max,C.length);}}return{caps,split,families:2**W.length,admitted,max,bound};});
let lo=200,hi=1024;while(lo+1<hi){const mid=Math.floor((lo+hi)/2),r=p.optimize(mid);if(r.best.bound>=input.construction.target_distinct_words)hi=mid;else lo=mid;}
const low=p.optimize(lo),high=p.optimize(hi);
return{tiny,old2490:{caps:Array(29).fill(6).concat([20]),E:97,target:old30,a:a30,b:b30},old,joint,comparisons:comp,actual_graph:{shape,target:t,a,b,graph},universal:{budget,tests,fixed_caps_bound:p.widthProjection(input.joint_caps.slice(0,3))+p.widthProjection(input.joint_caps.slice(3)),excluded_budget:lo,excluded_max:low.best.bound,first_unexcluded_budget:hi,first_upper_bound:high.best.bound,necessary_per_owner:hi+20,necessary_extra_calls512:(hi+20-220)*512}};
}
module.exports={compute};
if(require.main===module){
 const fs=require("node:fs"),crypto=require("node:crypto"),args=process.argv.slice(2);
 const arg=k=>{const i=args.indexOf(k);if(i<0||!args[i+1])throw Error("Required "+k);return args[i+1];};
 const raw=fs.readFileSync(arg("--inputs"));if(crypto.createHash("sha256").update(raw).digest("hex")!=="b3ba08b89f895318905f4047db46a9d7205baf520996cbf27e18c237fe9311ff")throw Error("Pinned input changed");
 const start=process.hrtime.bigint(),result=compute(JSON.parse(raw.toString("utf8")));
 fs.writeFileSync(arg("--output"),JSON.stringify({observed_utc:new Date().toISOString(),seconds:Number(process.hrtime.bigint()-start)/1e9,result},null,2)+"\n",{flag:"wx"});
 process.stdout.write(JSON.stringify({upper_bound:result.universal.budget.best.bound,necessary_calls:result.universal.necessary_per_owner})+"\n");
}
