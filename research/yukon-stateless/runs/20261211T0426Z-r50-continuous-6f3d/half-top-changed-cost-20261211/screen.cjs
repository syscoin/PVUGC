#!/usr/bin/env node
"use strict";
/*
 * Changed U8 owner-topology cost screen, R50.
 * Numerical research only; no Lean or executable security certificate.
 * Algorithm/source attribution and pinned Apache-2.0 notices are adjacent.
 */
function createCounts(){
const choose=(n,k)=>{let v=1n;for(let i=1;i<=k;i++)v=v*BigInt(n-i+1)/BigInt(i);return v};
function polys(w,L,max=500){const a=[Array(max+1).fill(0n)];a[0][0]=1n;for(let l=1;l<=L;l++){let sum=0n,row=[];for(let v=0;v<=max;v++){sum+=a[l-1][v];if(v>=w)sum-=a[l-1][v-w];row.push(sum)}a.push(row)}return a}
function prepare(w,L){const a=polys(w-1,L),all=polys(w,L)[L],m=Math.floor((L-2)/2),bad=Array(3*m).fill(0n);
for(let x=0;x<m;x++)for(let y=0;y<m;y++)for(let z=0;z<m;z++)if(!((3<=x||m-3<=z||m<=y)&&(3<=y||6<=x||m<=z)&&(m-6<=z||m-3<=y||m<=x)))bad[x+y+z]++;
const coeff=(n,v)=>v<0?0n:a[n][v]||0n,cf=(n,v)=>bad.reduce((s,b,t)=>s+b*coeff(n,v-t),0n);
return v=>{let ns=0n;for(let j=0;j<3;j++)ns+=choose(L,j)*coeff(L-j,v-j*(w-1))-choose(L-3,j)*cf(L-3-j,v-j*(w-1));return{NX:all[v],NS:ns}}}
return {choose,polys,prepare};
}
function createInteger(){
const S=1n<<64n,W=1n<<32n,zn=18446798701602677395n,za=18446798701602677371n,Tt=1n<<144n;
const ceil=(n,d)=>(n+d-1n)/d;
const up=(a,b)=>a*b/S+1n,dn=(a,b)=>a*b/S;
function pw(x,f,n,dir=up){let r=S;for(let i=f-1;i>=0;i--){r=dir(r,r);if((n>>BigInt(i))&1n)r=dir(r,x);}return r}
function grid(z,C,A,B,key=(a,b)=>a*b){if(C>=A.length||C>=B.length||C<=0)throw Error("grid cap");let x=up(z,z),out=[];for(let j=1;j<=C;j++){out.push([BigInt(key(j,j)),up(up(x,A[j]),B[j])]);if(j<C){x=up(x,z);out.push([BigInt(key(j+1,j)),up(up(x,A[j+1]),B[j])]);x=up(x,z)}}return out}
function thin(D,G){let n=2,keep=[];for(let i=0;i<G.length;i++){let s=i+2;if(s===n){keep.push(G[i]);n=s+1+Math.floor(s/D)}}return keep}
function run(u,gE,G,q=W,acc=0n){for(const [p,g]of G){const v=u(p);if(v<q){acc+=g*(q-v);q=v;}}return acc+q*gE}
function cheb(X,c1,p){if(p<=X)return W;const v=p*c1,d=p-X;return v*W/(v+d*d)+1n}
const ent=(r,T)=>(r>>(21n*BigInt(T)))&((1n<<21n)-1n);
function runCells(b,G,rs,T){const c=1n<<BigInt(b),X=BigInt(T-1)*c,M=BigInt(b===4?2026:b===3?901:b===2?401:0),thr=X+X/8n+16n*c+M,cs=thin(48,G).filter(x=>x[0]>thr),pc=cs.length?cs[0][0]:S,gE=G.at(-1)[1];let q=W,acc=0n;
const one=(v,g)=>{if(v<q){acc+=g*(q-v);q=v}};
if(T<=80){for(let i=0;i<G.length;i++){const[p,g]=G[i];if(p>=pc)break;one(cheb(X,c-1n,p),g);if(i<rs.length)one(ent(rs[i],T-1)*4096n,g);}}
else{for(const[p,g]of G){if(p>=pc)break;if(p>X)one(cheb(X,c-1n,p),g);}}
for(const[p,g]of cs)one(cheb(X,c-1n,p),g);
return acc+q*gE;
}
function expand(vs,D=200){let out=[S],T=1,k=1;for(const v of vs){for(let i=0;i<k;i++)out.push(v);const step=T<D?1:Math.floor(T/D);T+=step;k=step;}return out}
function level(b,C,A,B,maxT,pairRows){const G=grid(zn,C,A,B),rs=(pairRows[b]||[]).slice(2),vs=[];let T=1,pv=S;
while(true){const r=runCells(b,G,rs,T),v=ceil(r,W);pv=v>pv?v:pv;vs.push(pv);if(T>=maxT)break;T+=T<200?1:Math.floor(T/200)}
const full=expand(vs);return{b,C,maxT,vs,full};}
function checkLevel(b,C,A,B,vs,pairRows){const G=grid(zn,C,A,B),rs=(pairRows[b]||[]).slice(2);let T=1,pv=S;for(const v of vs){if(v<pv||runCells(b,G,rs,T)>v*W)return {ok:false,T};pv=v;T+=T<200?1:Math.floor(T/200)}return{ok:true,checked:vs.length,lastT:T};}
function uv(r,E0,E1,s){const n=(s+1n)/2n,m=s/2n;if(m<=0n||n>8191n)return W;const K=pw(E1,39,n*m*m);const F=S+(K-S)*(r+m-1n)/(r*m)+1n;return up(pw(E0,26,n*m),F)/W+1n;}
function rootParams(b,C,B){const r=1n<<BigInt(b),yn=(S*Tt-(Tt-B)*zn)/Tt,yu=ceil(S*Tt-(Tt-B)*za,Tt);
if(yn<=0n)throw Error("root y nonpositive");
const E0=ceil(r*r*S*S+yn*yn-r*S*yn,r*r*S);
const v=2n*r*S*S,E1=ceil(S*(v*v+v*yu*yu+yu**4n),v*v);
return {b,C,B,yn,yu,E0,E1};}
function root(J,A,D){const G=grid(zn,J.C,A,D,(a,b)=>a+b),sm=run(p=>uv(1n<<BigInt(J.b),J.E0,J.E1,p),G.at(-1)[1],thin(400,G)),R0=ceil(sm,W),R=ceil(J.B*zn*R0,Tt*J.yn);return {...J,R0,R};}
function xWitness(J,nodes,SrN){const M=(1n<<40n)+1n;let lo=0,hi=65000;while(lo<hi){const mid=(lo+hi)>>1,n=nodes+mid-1;if(n<0||((J.R+M)*10000000000n>SrN*pw(za,16,BigInt(n),dn)))lo=mid+1;else hi=mid;}return lo;}
return {S,W,zn,za,Tt,ceil,up,dn,pw,grid,thin,run,ent,runCells,expand,level,checkLevel,uv,rootParams,root,xWitness};
}
function createRational(){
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
function compute(input){
const check=(v,msg)=>{if(!v)throw Error(msg)};
const cp=createCounts(),ic=createInteger(),ra=createRational();
const acc=ra.R(input.old.acc.numerator,input.old.acc.denominator);
const pair=Object.fromEntries(Object.entries(input.pair_rows).map(([k,a])=>[k,a.map(BigInt)]));
check(pair[2].length===41&&pair[3].length===61&&pair[4].length===91,"exact pair table dimensions");
const cells=Object.fromEntries(Object.entries(input.accepted_cells).map(([k,a])=>[k,a.map(BigInt)])),F=i=>i===0?Array(129).fill(ic.S):ic.expand(cells[i]);
const baselineLevelChecks=[];
for(const [id,b,C,ai,bi] of [[44,3,114,0,0],[45,9,1077,44,44],[46,9,1891,45,45],[47,4,156,44,44],[48,9,1077,47,47],[49,9,1891,48,48],[50,4,75,44,44],[51,4,156,50,50],[52,9,1077,51,51],[53,9,1891,52,52]]){
 const r=ic.checkLevel(b,C,F(ai),F(bi),cells[id],pair);check(r.ok,"accepted cost level "+id);baselineLevelChecks.push({id,...r});
}
const pc=[cp.prepare(54,21),cp.prepare(43,22)];
const T=1n<<144n,KH=(1n<<24n)/135n,RS=10000000000000n,RN=RS+29613885n;
const out=(l,V)=>{const r=pc[l%2](V),x=KH*r.NS,dd=RS*T-RN*(T-x),B=BigInt(input.old.B[l]);
 return {...r,V,x,CR:ic.ceil(2n*B*6931471808n*T*T,(2n*x*T+x*x)*10000000000n),CT:135n*(1n<<120n)/r.NX,
 q:ic.ceil((r.NX-r.NS)*10000000n,r.NX),Sr:ic.ceil(RN*x*10000000000n,dd)}};
const baselineCounts=input.old.V.map((V,l)=>out(l,V));
for(let i=0;i<4;i++){const r=baselineCounts[i],old=input.old.counts[i];check(String(r.NX)===old.NX&&String(r.NS)===old.NS,"baseline counts");
 check(r.CT===BigInt(input.old.CT[i])&&r.CR===BigInt(input.old.CR[i])&&r.Sr===BigInt(input.old.SrN[i]),"baseline accepted carries/caps/counter moment");}
const tip=ic.level(2,114,F(0),F(0),1891,pair);
const u8=ic.level(9,1891,tip.full,tip.full,6308,pair);
const u16a=ic.level(9,1077,tip.full,tip.full,1891,pair);
const u16=ic.level(9,1891,u16a.full,u16a.full,6308,pair);
const u32a=ic.level(4,156,tip.full,tip.full,1077,pair);
const u32b=ic.level(9,1077,u32a.full,u32a.full,1891,pair);
const u32=ic.level(9,1891,u32b.full,u32b.full,6308,pair);
const lower={tip,u8,u16a,u16,u32a,u32b,u32};
const tr=(c,n)=>c.reduce((s,v,i)=>s+v*2**(i+1),0)+2*n-2;
const FS=u=>u-2+u*(tr([4,6,8,8],16)+1)+Math.min(16*u,512)*tr([6,7,7,4],16)+12*512*tr([8,8,6],8)+512*154;
const shape=(m,d=0)=>m===0?{tip:114}:{b:m===1?2:[6,9,9,4,4][d],n:d===0?605421:[6308,1891,1077,156,75][d-1],l:shape(m-1,d+1)};
const hardAt=t=>t.tip||2*t.n+2*hardAt(t.l),hard2=t=>t.tip?0:2*hardAt(t.l);
const hard=[3,4,5].map(h=>hard2(shape(h)));check(hard.join(",")==="41272,59416,66232","changed hard caps");
const xs={},rootChecks=[];
for(let k=0;k<4;k++){
 xs[k]={};
 const defs=k===0?[["fts8",6,6308,u8.full,u8.full,14],["fts16",6,6308,u16.full,u16.full,30],["fts32",6,6308,u32.full,u32.full,62]]:
 k===1?[["outer0",6,7476,F(7),F(7),510]]:k===2?[["outer1",6,7603,F(15),F(21),990]]:[["outer2",5,6485,F(27),F(27),510]];
 for(let v=input.old.V[k]-11;v<=input.old.V[k];v++){
  const o=out(k,v);xs[k][v]={};
  for(const[name,b,C,A,D,nodes]of defs){const J=ic.root(ic.rootParams(b,C,o.x),A,D),X=ic.xWitness(J,nodes,o.Sr);
   check(nodes+X-1<65536,"power witness exponent");
   check((J.R+(1n<<40n)+1n)*10000000000n<=o.Sr*ic.pw(ic.za,16,BigInt(nodes+X-1),ic.dn),"new joint-root pays inequality");
   xs[k][v][name]={X,J};}
 }
 if(k>0){const X=xs[k][input.old.V[k]][defs[0][0]].X;check(X===input.old.X[k-1],"accepted outer X reproduction");rootChecks.push({name:defs[0][0],X});}
}
const oldFtsRoot=ic.root(ic.rootParams(6,6308,baselineCounts[0].x),F(46),F(46));
check(oldFtsRoot.R===22233988233776486043n&&ic.xWitness(oldFtsRoot,30,baselineCounts[0].Sr)===13620,"accepted few-time root exact reproduction");
const oldz=input.old.ws.map(x=>ra.R(BigInt(x[3])*2n**BigInt(x[1]),1000000000000n)),oldk=input.old.ab.map(x=>ra.R(x,10000000000n)),oldu=input.old.U.map(x=>ra.R(x,1000000n));
check(ra.verify(oldz,oldk,acc,oldu),"all 26 accepted moment inequalities");
const oldMoment=ra.prod([oldz[0],ra.zr,oldu[0]]);
check(ra.dec(oldMoment)==="65364.6086502369870682127799190517050000000000","accepted moment exact reproduction");
const floor=ra.R(input.previous_six_load_floor.numerator,input.previous_six_load_floor.denominator),needed=ra.div(ra.R(1),floor);
const rowModels=(V,X)=>{
 const o=V.map((v,l)=>out(l,v)),trees=[571518,919830,571518,382025],HB=[123384,152420,123636,hard[2]],ft=[8,16,32].map(FS),mf=Number(o[0].CR)+100,mt=o.slice(1).map(r=>Number(r.CR)+100);
 const rows=[trees[3]+X[3],...ft.map((v,i)=>v+1+X[4+i]),...trees.slice(0,3).map((v,i)=>v+X[i]),930,HB[3]+mf+1,...trees.slice(0,3).map((v,i)=>v+HB[i]+mt[i]+1),1119,930,1119,ft[2]+1+HB[3]];
 const z=rows.map(n=>{check(n<2**24,"rate power exponent");return ra.R(ic.pw(ic.zn,24,BigInt(n)),ic.S)}),k=ra.affine(z,o.map(r=>ra.R(r.Sr,10000000000n)),o.map(r=>r.q));
 return{o,rows,z,k};
};
const profiles=[];let best=null;
for(let a=0;a<=11;a++)for(let b=0;b<=11-a;b++)for(let c=0;c<=11-a-b;c++){
 const d=11-a-b-c,V=[444-a,400-b,444-c,399-d],X=[xs[1][V[1]].outer0.X,xs[2][V[2]].outer1.X,xs[3][V[3]].outer2.X,12478,xs[0][V[0]].fts8.X,xs[0][V[0]].fts16.X,xs[0][V[0]].fts32.X],m=rowModels(V,X),s=ra.solve(m.z,m.k,ra.mul(acc,needed));
 check(s&&ra.verify(m.z,m.k,ra.mul(acc,needed),s.u),"new 26-level recurrence");
 const prev=ra.solve(m.z,m.k,ra.mul(acc,ra.R(3458,3998))),next=ra.solve(m.z,m.k,ra.mul(acc,ra.R(3459,3998)));
 const r={V,X,moment:s.result,decimal:ra.dec(s.result),pass:s.pass,at3458_pass:prev?.pass||false,at3459_pass:next?.pass||false};profiles.push(r);
 if(!best||ra.lt(s.result,best.moment))best={...r,rows:m.rows,z:m.z,k:m.k,CT:m.o.map(r=>r.CT),CR:m.o.map(r=>r.CR),Sr:m.o.map(r=>r.Sr),q:m.o.map(r=>r.q)};
}
check(profiles.length===364&&profiles.every(r=>!r.pass&&!r.at3458_pass)&&profiles.some(r=>r.at3459_pass),"all profile boundary");
const chosen=rowModels(best.V,best.X),values=[3998,3150,3149,3458,3459].map(K=>{const s=ra.solve(chosen.z,chosen.k,ra.mul(acc,ra.R(K,3998)));check(s&&ra.verify(chosen.z,chosen.k,ra.mul(acc,ra.R(K,3998)),s.u),"selected recurrence");return{K,acceptance_ratio:ra.dec(ra.R(K,3998)),moment:ra.dec(s.result),pass:s.pass};});
return JSON.parse(JSON.stringify({kind:"EXACT_CHANGED_U8_TOPOLOGY_COST_SCREEN",source_commit:input.source_commit,baseline:{cost_levels:baselineLevelChecks,root_checks:rootChecks,fts_root:oldFtsRoot,counts:baselineCounts,moment:ra.dec(oldMoment),all26:true},
changed_construction:{owner_counts:[8,16,32],tip_bits:2,FS:[8,16,32,64].map(u=>[u,FS(u)]),hard_caps:hard,conditional_signature_bytes:2744,required_outer_verification_cuts:11,keygen_tree_calls:382026,keygen_search_XK:12511,keygen_cost_bound:394537,keygen_budget:395263,keygen_unchanged_parameters:true},
needed_acceptance:{ratio:needed,decimal:ra.dec(needed),six_load_floor:floor,cost_feasible_min_K:3459,original_K:3998,cost_feasible_ratio:ra.dec(ra.R(3459,3998)),six_load_floor_at_min_cost_ratio:ra.dec(ra.mul(floor,ra.R(3459,3998)))},
best,values,all364_fail_needed:true,all364_fail_K3458:true,at_least_one_pass_K3459:true,profiles,
new_cost_cells:Object.fromEntries(Object.entries(lower).map(([name,v])=>[name,{b:v.b,C:v.C,maxT:v.maxT,cells:v.vs}])),new_joint_roots:xs,
scope:"Exact integer/rational numerical port. No new Lean table or whole scheme certificate. This excludes the unchanged-books U8 control under these sufficient witnesses; it is not an attack or an impossibility result."},(_,v)=>typeof v==="bigint"?String(v):v));
}

module.exports={compute};
if(require.main===module){
 const fs=require("node:fs"),crypto=require("node:crypto");
 const args=process.argv.slice(2);
 function arg(k){const i=args.indexOf(k);if(i<0||!args[i+1])throw Error("Required "+k);return args[i+1];}
 const inputPath=arg("--inputs"),outputPath=arg("--output"),raw=fs.readFileSync(inputPath);
 if(crypto.createHash("sha256").update(raw).digest("hex")!=="f67fa8402cde108251049c7bd2f8318cfcb42d38deb5e6bb82090deaef08ac49")throw Error("Pinned public inputs changed");
 const before=process.hrtime.bigint(),result=compute(JSON.parse(raw.toString("utf8")));
 const receipt={observed_utc:new Date().toISOString(),seconds:Number(process.hrtime.bigint()-before)/1e9,runtime:process.version,result};
 fs.writeFileSync(outputPath,JSON.stringify(receipt,null,2)+"\n",{flag:"wx"});
 process.stdout.write(JSON.stringify({output:outputPath,best:result.best.decimal,all364_fail:result.all364_fail_needed})+"\n");
}
