#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Independent R50 diagnostic port of the public CodeWMeanThy law and inherited NumParam bill.
// See SOURCE-ATTRIBUTION.md and LICENSE.upstream. No selected candidate changes.
"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
function createRecurrence(){

"use strict";
const SCALE=1n<<256n;
const choose=(n,k)=>{if(k<0||k>n)return 0n;k=Math.min(k,n-k);let t=1n;for(let i=1;i<=k;i++)t=t*BigInt(n-k+i)/BigInt(i);return t;};
const powers=(n,q)=>{const a=[1n];for(let i=1;i<=q;i++)a.push(a[i-1]*BigInt(n));return a;};
const pop=n=>{let s=0;for(;n;n>>=1)s+=n&1;return s;};
const words=(caps,E)=>{const out=[];const go=(i,e,w)=>{if(i===caps.length){if(e===0)out.push(w);return;}for(let d=0;d<=Math.min(caps[i],e);d++)go(i+1,e-d,w.concat([d]));};go(0,E,[]);return out;};
function preparedBook(b){const W=words(b.caps,b.E);if(W.length!==b.wt.length||b.wt.reduce((s,x)=>s+x,0)!==255)throw Error("Invalid published book");return {...b,W,N:255};}
function localLaw(raw,mr,Q) {
 const b=preparedBook(raw),{W,L,N}=b,B=1<<L,stride=Q+1,size=stride*stride,masks=1<<L,near=B/mr-1,far=B-B/mr;
 const pn=Array.from({length:Q+1},(_,n)=>Array.from({length:n+1},(_,k)=>choose(n,k)));
 const triples=Array.from({length:masks},()=>new Map());
 for(let wi=0;wi<W.length;wi++)if(b.wt[wi]){
  const lower=Array(masks).fill(0);
  for(let vi=0;vi<W.length;vi++)if(b.wt[vi]){
   let mask=0;for(let j=0;j<L;j++)if(W[vi][j]<W[wi][j])mask|=1<<j;
   for(let J=mask;;J=(J-1)&mask){lower[J]+=b.wt[vi];if(J===0)break;}
  }
  for(let J=0;J<masks;J++){
   let a0=lower[J],an=0,af=0;
   for(let d=0;d<L;d++)if(!(J&(1<<d))){
    const coeff=lower[J&((1<<d)-1)];
    for(let x=1<<(L-d-1);x<(1<<(L-d));x++)if(x%mr===0)an+=coeff;else af+=coeff;
   }
   const key=[a0,an,af].join(",");
   triples[J].set(key,(triples[J].get(key)||0)+b.wt[wi]);
  }
 }
 const SA=Array.from({length:masks},()=>Array.from({length:Q+1},()=>Array(size).fill(0n)));
 for(let J=0;J<masks;J++)for(const [key,weight] of triples[J]){
  const [aa,nn,ff]=key.split(",").map(Number),ap=powers(aa,Q),np=powers(nn,Q),fp=powers(ff,Q),ww=BigInt(weight);
  for(let a=0;a<=Q;a++)for(let x=0;x<=a;x++)if(ap[x])for(let z=0;z<=a-x;z++)if(np[z]&&fp[a-x-z])
   SA[J][a][x*stride+z]+=ww*pn[a][x]*pn[a-x][z]*ap[x]*np[z]*fp[a-x-z];
 }
 for(let bit=0;bit<L;bit++)for(let P=0;P<masks;P++)if(!(P&(1<<bit)))for(let a=0;a<=Q;a++){
  const low=SA[P][a],hi=SA[P|(1<<bit)][a];for(let i=0;i<size;i++)low[i]-=hi[i];
 }
 const TA=SA.map((aa,P)=>aa.map((poly,a)=>{
  const terms=[];for(let x=0;x<=a;x++)for(let z=0;z<=a-x;z++){const c=poly[x*stride+z];if(c<0n)throw Error("Negative TA "+[L,P,a,x,z]);if(c)terms.push([x,z,c]);}return terms;
 }));
 const Npow=powers(N,Q),Dpow=powers(B*N,Q);
 const surj=(n,d,k)=>{let s=0n;for(let i=0;i<=d;i++)s+=(i%2?-1n:1n)*choose(d,i)*(BigInt(n-i)**BigInt(k));if(s<0n)throw Error("negative surjection");return s;};
 const group=[];
 for(let P=0;P<masks;P++){
  let dn=0,df=0;for(let d=0;d<L;d++)if(P&(1<<d))for(let x=1<<(L-d-1);x<(1<<(L-d));x++)if(x%mr===0)dn++;else df++;
  const nn=Array.from({length:Q+1},(_,k)=>surj(near,dn,k)),ff=Array.from({length:Q+1},(_,k)=>surj(far,df,k));
  group[P]=Array.from({length:Q+1},(_,g)=>{
   const terms=[];if(g<dn+df)return terms;
   for(let x=0;x<=g;x++)for(let z=0;z<=g-x;z++){
    const c=pn[g][x]*pn[g-x][z]*nn[z]*ff[g-x-z]*Npow[g];if(c)terms.push([x,z,c]);
   }return terms;
  });
 }
 const rows=[];
 for(let a=0;a<=Q;a++){
  rows[a]=[];
  for(let g=0;g<=Q-a;g++){
   const poly=Array(size).fill(0n);
   for(let P=0;P<masks;P++)for(const [x,z,c]of TA[P][a])for(const [u,v,d]of group[P][g])poly[(x+u)*stride+z+v]+=c*d;
   const terms=[];let total=0n;
   for(let x=0;x<=a+g;x++)for(let z=0;z<=a+g-x;z++){const c=poly[x*stride+z];if(c<0n)throw Error("negative row");if(c&&(a>0||x>0)){terms.push([x,z,c]);total+=c;}}
   const denominator=BigInt(N)*Dpow[a+g];if(total>denominator)throw Error("local probability exceeds1");
   rows[a][g]={terms,denominator,total};
  }
 }
 return {L,mr,B,near,far,N,Q,rows,stats:{L,mr,Q,word_count:W.length,rows:(Q+1)*(Q+2)/2,all_coefficients_nonnegative:true,all_row_sums_le_denominator:true}};
}
function guardLaw(raw,Q){
 const b=preparedBook(raw),{W,N}=b,maskCounts=[];
 for(let wi=0;wi<W.length;wi++)if(b.wt[wi]){
  const avoid=Array(8).fill(0);
  for(let vi=0;vi<W.length;vi++)if(b.wt[vi])for(let x=0;x<4;x++){
   const t=W[wi],v=W[vi];let help=0;
   if(x>=2||t[0]<=v[0])help|=1;
   if(x<2&&(x===1||t[1]<=v[1]))help|=2;
   if((x===0&&t[2]<=v[2])||(t[2]===0&&x<2&&v[1]===b.caps[1]))help|=4;
   const miss=(~help)&7;for(let J=miss;;J=(J-1)&miss){avoid[J]+=b.wt[vi];if(J===0)break;}
  }
  maskCounts.push({weight:b.wt[wi],powers:avoid.map(a=>powers(a,Q))});
 }
 const numerator=[],denominator=[],scaled=[];
 for(let a=0;a<=Q;a++){
  let t=0n;for(const row of maskCounts)for(let J=0;J<8;J++)t+=(pop(J)%2?-1n:1n)*BigInt(row.weight)*row.powers[J][a];
  const den=BigInt(N)*BigInt(4*N)**BigInt(a);if(t<0n||t>den)throw Error("invalid guard probability");
  numerator.push(t);denominator.push(den);scaled.push(SCALE*t/den);
 }
 return {numerator,denominator,scaled};
}
function evaluate(laws,guard,q,U){
 const n=q+1,size=n*n*n,idx=(a,b,h)=>(a*n+b)*n+h,ix=(x,z)=>x*n+z;
 let next=Array(size).fill(0n);
 for(let a=0;a<=q;a++)for(let b=0;b<=q-a;b++)for(let h=0;h<=q-a-b;h++)next[idx(a,b,h)]=guard.scaled[a];
 for(let r=13;r>=0;r--){
  const law=laws[r===0?0:r===1?1:2],{near,far,B}=law,den=BigInt(B),nNear=BigInt(near),nFar=BigInt(far);
  const H=[next];
  for(let h=1;h<=q;h++){
   const aa=Array(size).fill(0n),prev=H[h-1];
   for(let x=0;x<=q-h;x++)for(let b=0;b<=q-h-x;b++)for(let z=0;z<=q-h-x-b;z++)
    aa[idx(x,b,z)]=(nFar*prev[idx(x,b,z)]+prev[idx(x,b+1,z)]+nNear*prev[idx(x,b,z+1)])/den;
   H.push(aa);
  }
  const G=[];
  for(let h=0;h<=q;h++){
   G[h]=[];const first=Array(n*n).fill(0n);
   for(let x=0;x<=q-h;x++)for(let z=0;z<=q-h-x;z++)first[ix(x,z)]=H[h][idx(x,0,z)];
   G[h].push(first);
   for(let o=1;o<=q-h;o++){
    const aa=Array(n*n).fill(0n),prev=G[h][o-1];
    for(let x=0;x<=q-h-o;x++)for(let z=0;z<=q-h-o-x;z++)
     aa[ix(x,z)]=(nFar*prev[ix(x,z)]+BigInt(near+1)*prev[ix(x,z+1)])/den;
    G[h].push(aa);
   }
  }
  const current=Array(size).fill(0n);
  for(let a=0;a<=q;a++)for(let b=0;b<=q-a;b++)for(let h=0;h<=q-a-b;h++){
   const row=law.rows[a][b],gg=G[h][q-a-b-h];let t=0n;for(const [x,z,c]of row.terms)t+=c*gg[ix(x,z)];
   current[idx(a,b,h)]=t/row.denominator;
  }
  next=current;
 }
 const w=U===8?[8,0,24,32]:U===16?[4,0,28,32]:U===32?[2,0,30,32]:U===64?[1,1,30,32]:null;
 if(!w)throw Error("unsupported U");
 let t=0n;
 for(let a=0;a<=q;a++)for(let b=0;b<=q-a;b++)if(w[1]||b===0)for(let h=0;h<=q-a-b;h++){
  const o=q-a-b-h,coef=choose(q,a)*choose(q-a,b)*choose(q-a-b,h)*BigInt(w[0])**BigInt(a)*BigInt(w[1])**BigInt(b)*BigInt(w[2])**BigInt(h)*BigInt(w[3])**BigInt(o);
  t+=coef*next[idx(a,b,h)];
 }
 return {q,U,lower:t/(64n**BigInt(q)),error_units:BigInt(14*(q+1)+2),denominator:SCALE};
}
function exactOne(books,guard,U){
 let n=guard.numerator[1],d=guard.denominator[1]*BigInt(U);
 for(let r=0;r<14;r++){const b=books[r===0?0:r===1?1:2],s=b.wt.reduce((s,w)=>s+BigInt(w*w),0n);n*=s;d*=BigInt((1<<b.L)*255*255);}
 return {numerator:n,denominator:d};
}
return {SCALE,choose,preparedBook,localLaw,guardLaw,evaluate,exactOne};

}
function createBill(numsrc){

const p2=n=>1n<<BigInt(n),ceilDiv=(a,b)=>(a+b-1n)/b;
const scalar=name=>{const m=numsrc.match(new RegExp("^def "+name+" : Nat := (\\d+)\\s*$","m"));if(!m)throw Error("missing scalar "+name);return BigInt(m[1]);};
const natfn=name=>{const line=numsrc.split("\n").find(l=>l.startsWith("def "+name+" : Nat → Nat"));if(!line)throw Error("missing fn");const rows=[...line.matchAll(/\|\s*(\d+|_)\s*=>\s*(\d+)/g)];const def=BigInt(rows.find(r=>r[1]==="_")[2]);return Array.from({length:4},(_,i)=>{const r=rows.find(r=>r[1]===String(i));return r?BigInt(r[2]):def;});};
const exLine=numsrc.split("\n").find(l=>l.startsWith("def ex :"));const ex=[...exLine.matchAll(/\((\d+), (\d+)\)/g)].map(m=>[BigInt(m[1]),BigInt(m[2])]);if(ex.length!==9)throw Error("ex count");
const N=natfn("N"),deep=natfn("deep"),fs=natfn("fs"),fw=natfn("fw"),LD=p2(40)+p2(31)+p2(20);
const Z1=5n*deep[1]+6n*(N[1]-deep[1]),Z3=5n*deep[3]+6n*(N[3]-deep[3]),Z=p2(18)*Z1*Z3;
const npos=[p2(18)*deep[1]*deep[3],p2(18)*(deep[1]*(N[3]-deep[3])+(N[1]-deep[1])*deep[3]),p2(18)*(N[1]-deep[1])*(N[3]-deep[3])],slots=[25n,30n,36n];
const bw=[36n,512n*36n,512n*Z1*6n,p2(18)*Z1*6n];
const Y=[Z,Z-bw.reduce((s,b,i)=>s+b*(fs[i]-1n),0n),Z-bw.reduce((s,b,i)=>s+b*(fw[i]-1n),0n)];
const accNumerator=p2(Number(scalar("RAW")))*scalar("O1")*scalar("O3")*(255n**15n)*(p2(Number(scalar("W2")))/(255n**6n)*scalar("K_MSG")),accDenominator=p2(256);
const fact=n=>{let x=1n;for(let i=2;i<=n;i++)x*=BigInt(i);return x;};
const pe=(y,k,q)=>ceilDiv((LD*slots[k])**BigInt(q)*ex[3*k+y][1],fact(q)*Y[y]**BigInt(q)*p2(40));
const wy=(y,k,q)=>{const a=pe(0,k,q),b=pe(y,k,q);return a>b?a:b;};
const gcd=(a,b)=>{while(b){[a,b]=[b,a%b];}return a<0n?-a:a;};
const rational=(n,d)=>{const g=gcd(n,d);return {numerator:n/g,denominator:d/g};};
const decimal=(n,d,places=42)=>{const neg=n<0n;if(neg)n=-n;return (neg?"-":"")+(n/d)+"."+((n%d)*10n**BigInt(places)/d).toString().padStart(places,"0");};
const charge=(row)=>rational(accNumerator*npos[0]*25n*wy(1,0,row.q)*128n*row.lower,accDenominator*Y[1]*row.denominator);
return {accNumerator,accDenominator,npos,Y,wy,charge,rational,decimal};

}

function compute(inputs) {
 const start=Date.now(),api=createRecurrence(),bill=createBill(inputs.num_param_source),books=inputs.books;
 const laws=[api.localLaw(books[0],4,20),api.localLaw(books[1],8,20),api.localLaw(books[2],8,20)],guard=api.guardLaw(books[3],20);
 const checks={exact_q1:[],accepted_small_table:[],known_q17:[],exact_load_weights:[]};
 for(const U of [8,16]){
  const r=api.evaluate(laws,guard,1,U),e=api.exactOne(books,guard,U);
  const ok=r.lower*e.denominator<=e.numerator*r.denominator&&(r.lower+r.error_units)*e.denominator>=e.numerator*r.denominator;
  if(!ok)throw Error("independent exact q1 formula failed");checks.exact_q1.push({U,passed:true});
 }
 for(let q=1;q<=4;q++){
  const r=api.evaluate(laws,guard,q,16),pub=BigInt(inputs.accepted_U16_low_load_upper_numerators[q]),den=1n<<BigInt(inputs.accepted_table_denominator_bits);
  if(r.lower*den>pub*r.denominator)throw Error("mean exceeds published accepted table");
  checks.accepted_small_table.push({q,computed:Number(r.lower)/Number(r.denominator),published:Number(pub)/Number(den),passed:true});
 }
 const rows=[];let weightedLower=0n,weightedUpper=0n;
 for(let q=15;q<=20;q++){
  const r=api.evaluate(laws,guard,q,8),w=bill.wy(1,0,q),lo=bill.charge(r),hi=bill.charge({...r,lower:r.lower+r.error_units});
  weightedLower+=w*r.lower;weightedUpper+=w*(r.lower+r.error_units);
  rows.push({...r,mean_approx:Number(r.lower)/Number(r.denominator),load_majorant_numerator:w,scaled_charge_lower:lo,scaled_charge_upper:hi,scaled_charge_lower_decimal:bill.decimal(lo.numerator,lo.denominator)});
 }
 for(const U of [8,16]){
  const r=U===8?rows.find(x=>x.q===17):api.evaluate(laws,guard,17,U),observed=Number(r.lower)/Number(r.denominator),reference=Number(inputs.known_q17["U"+U]),error=Math.abs(observed/reference-1);
  if(error>1e-12)throw Error("known q17 reference mismatch");checks.known_q17.push({U,observed,reference,relative_difference:error,passed:true});
 }
 for(const row of inputs.previous_exact_charge_gap_source.rows){
  const [ln,ld]=row.lower_charge_fraction.split("/").map(BigInt),[un,ud]=row.upper_charge_fraction.split("/").map(BigInt),old=bill.rational(un*ld-ln*ud,ud*ld),current=bill.charge({q:row.q,lower:BigInt(14*(row.q+1)+2),denominator:api.SCALE});
  if(old.numerator*current.denominator!==current.numerator*old.denominator)throw Error("inherited weight mismatch");
  checks.exact_load_weights.push({q:row.q,exact_quantization_charge_gap_equal:true});
 }
 const factorN=bill.accNumerator*bill.npos[0]*25n*128n,factorD=bill.accDenominator*bill.Y[1]*api.SCALE,lo=bill.rational(factorN*weightedLower,factorD),hi=bill.rational(factorN*weightedUpper,factorD);
 const acceptance=bill.rational(lo.denominator,lo.numerator),fuel=bill.rational(340n*16n*bill.accDenominator,(1n<<26n)*13n*bill.accNumerator),combined=bill.rational(lo.numerator*fuel.numerator,lo.denominator*fuel.denominator),moment=bill.rational(lo.numerator*3976n,lo.denominator*3998n);
 return {kind:"EXACT_BIGINT_U8_CONTROL_SIX_LOAD_INHERITED_BILL_FLOOR",observed_utc:new Date().toISOString(),seconds:(Date.now()-start)/1000,source_commit:inputs.source_commit,
  initial_owner_count:8,old_position_class:16,loads:[15,16,17,18,19,20],old_books_retained:true,position_and_acceptance_weights_changed:false,
  fixed_point_bits:256,error_units_formula:"14*(q+1)+2",local_law_checks:laws.map(l=>l.stats),crosschecks:checks,rows,
  scaled_lower:lo,scaled_upper:hi,scaled_lower_decimal:bill.decimal(lo.numerator,lo.denominator),scaled_upper_decimal:bill.decimal(hi.numerator,hi.denominator),lower_exceeds_one:lo.numerator>lo.denominator,
  acceptance_sensitivity:{necessary_ratio_at_most:bill.decimal(acceptance.numerator,acceptance.denominator),existing_fuel_minimum_ratio:bill.decimal(fuel.numerator,fuel.denominator),floor_at_existing_fuel_minimum:bill.decimal(combined.numerator,combined.denominator),fuel_alone_rejects:combined.numerator>combined.denominator,floor_at_old_fixed_cost_moment_ratio_3976_3998:bill.decimal(moment.numerator,moment.denominator),changed_topology_cost_envelope_evaluated:false},
  necessary_condition:"c+(m-c+D)^2/(4D)-m=(D-(m-c))^2/(4D)>=0 for D>0; all remaining terms nonnegative",
  scope:"Finite recurrence and inherited coefficient arithmetic only. Excludes the unchanged-books half-owner control under the retained position/load/digest weights from this certificate formula; not an actual adversarial probability lower bound, Lean result, or general impossibility.",
  selected_candidate_changed:false,Lean_executed:false,new_competition_submission:false
 };
}

if(require.main===module){
 const source=fs.readFileSync(path.join(__dirname,"public-inputs.json"),"utf8");
 if(crypto.createHash("sha256").update(source).digest("hex")!=="92fd04a2c102e6e73412a4ce4c65f3a54a050d3df5cf8afd18b48829544e44bd")throw Error("Frozen public input hash mismatch");
 const result=compute(JSON.parse(source));
 process.stdout.write(JSON.stringify(result,(_,v)=>typeof v==="bigint"?v.toString():v,2)+"\n");
}
module.exports={compute};
