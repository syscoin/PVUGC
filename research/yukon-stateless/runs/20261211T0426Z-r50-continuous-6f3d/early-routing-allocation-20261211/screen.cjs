#!/usr/bin/env node
"use strict";
/* R50 early owner-transition and position-allocation numerical screen.
 * See SOURCE-ATTRIBUTION.md and included upstream notices.
 * No selected image is read, changed, assembled or formally certified here.
 */
function createFixed(){
"use strict";
const SCALE=1n<<256n;
const choose=(n,k)=>{if(k<0||k>n)return 0n;k=Math.min(k,n-k);let t=1n;for(let i=1;i<=k;i++)t=t*BigInt(n-k+i)/BigInt(i);return t;};
const powers=(n,q)=>{const a=[1n];for(let i=1;i<=q;i++)a.push(a[i-1]*BigInt(n));return a;};
const pop=n=>{let s=0;for(;n;n>>=1)s+=n&1;return s;};
const words=(caps,E)=>{const out=[];const go=(i,e,w)=>{if(i===caps.length){if(e===0)out.push(w);return;}for(let d=0;d<=Math.min(caps[i],e);d++)go(i+1,e-d,w.concat([d]));};go(0,E,[]);return out;};
function preparedBook(b){const W=words(b.caps,b.E);if(W.length!==b.wt.length||b.wt.reduce((s,x)=>s+x,0)!==255)throw Error("Invalid published book");return {...b,W,N:255};}
function localLaw(raw,mr,Q,nearMask=undefined) {
 const b=preparedBook(raw),{W,L,N}=b,B=1<<L,stride=Q+1,size=stride*stride,masks=1<<L,near=B/mr-1,far=B-B/mr;
 const isNear=x=>nearMask===undefined?x%mr===0:!!((nearMask>>x)&1);
 if(nearMask!==undefined&&(Array.from({length:B},(_,x)=>x).filter(isNear).length!==B/mr||!isNear(0)))throw Error("kernel dimensions");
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
    for(let x=1<<(L-d-1);x<(1<<(L-d));x++)if(isNear(x))an+=coeff;else af+=coeff;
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
  let dn=0,df=0;for(let d=0;d<L;d++)if(P&(1<<d))for(let x=1<<(L-d-1);x<(1<<(L-d));x++)if(isNear(x))dn++;else df++;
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
function createStep(){
const SCALE=1n<<256n;
const choose=(n,k)=>{let t=1n;for(let i=1;i<=k;i++)t=t*BigInt(n-k+i)/BigInt(i);return t;};
function step(law,q,next){
 const n=q+1,size=n*n*n,idx=(a,b,h)=>(a*n+b)*n+h,ix=(x,z)=>x*n+z;
  const {near,far,B}=law,den=BigInt(B),nNear=BigInt(near),nFar=BigInt(far);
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
  return current;
}
function tail(law,guard,q){const n=q+1,size=n*n*n,idx=(a,b,h)=>(a*n+b)*n+h;let next=Array(size).fill(0n);for(let a=0;a<=q;a++)for(let b=0;b<=q-a;b++)for(let h=0;h<=q-a-b;h++)next[idx(a,b,h)]=guard.scaled[a];
 for(let r=13;r>=2;r--)next=step(law,q,next);return next;}
function initial(next,q,U){const n=q+1,idx=(a,b,h)=>(a*n+b)*n+h,w=U===8?[8,24,32]:U===16?[4,28,32]:U===32?[2,30,32]:null;if(!w)throw Error("owner count");
 const P=w.map(t=>Array.from({length:q+1},(_,i)=>BigInt(t)**BigInt(i)));let sum=0n;
 for(let a=0;a<=q;a++)for(let h=0;h<=q-a;h++)sum+=choose(q,a)*choose(q-a,h)*P[0][a]*P[1][h]*P[2][q-a-h]*next[idx(a,0,h)];
 return {q,U,lower:sum/(64n**BigInt(q)),error_units:BigInt(14*(q+1)+2),denominator:SCALE};}
return{step,tail,initial};
}
function createMaps(){
const span=bs=>{let a=[0];for(const b of bs)a=a.concat(a.map(x=>x^b));return [...new Set(a)]};
function makeMap(kernel){let kb=[];for(const x of kernel)if(x&&!span(kb).includes(x))kb.push(x);let full=kb.slice(),comp=[];for(let x=1;full.length<4&&x<16;x++)if(!span(full).includes(x)){full.push(x);comp.push(x)}
const ordered=comp.concat(kb),inv=Array(16);for(let y=0;y<16;y++){let x=0;for(let i=0;i<4;i++)if(y&(1<<i))x^=ordered[i];inv[x]=y;}
if(new Set(inv).size!==16||inv[0]!==0)throw Error("invalid linear map");
for(let x=0;x<16;x++)for(let y=0;y<16;y++)if(inv[x^y]!=(inv[x]^inv[y]))throw Error("nonlinear map");
const bits=4-kb.length,near=inv.map((v,x)=>v%(1<<bits)===0?x:null).filter(x=>x!==null);
if(near.join(",")!==kernel.slice().sort((a,b)=>a-b).join(","))throw Error("wrong kernel");
return {kernel:near,mask:near.reduce((s,x)=>s|(1<<x),0),map:inv,columns:[1,2,4,8].map(x=>inv[x]),bits};
}
function maps(d){const seen=new Set(),out=[];if(d===1){for(let a=1;a<16;a++)out.push(makeMap([0,a]));}else for(let a=1;a<16;a++)for(let b=a+1;b<16;b++){const k=[0,a,b,a^b].sort((a,b)=>a-b),s=k.join(",");if(!seen.has(s)){seen.add(s);out.push(makeMap(k))}}return out;}
function validate(m,stage){let checked=0;const cls=(o,stage)=>o===0?0:o%(stage===0?32:stage===1?32:64)===0?1:o%(stage===0?2:stage===1?4:8)===0?2:3;
for(let o=0;o<512;o++)for(let x=0;x<16;x++){
 const a=cls(o,stage),y=(16*o+m.map[x])%512,z=cls(y,stage+1),near=m.kernel.includes(x);
 const expected=a<2?(x===0?0:near?2:3):a===2?(x===0?1:near?2:3):(near?2:3);
 if(z!==expected)throw Error("quotient failure "+[stage,o,x,a,z,expected]);checked++;
}
return{stage,cases:checked,map_linear:true,regular_four_class_quotient:true};}
return{span,makeMap,maps,validate};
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
function createAllocation(){
const S=1n<<256n,LD=(1n<<40n)+(1n<<31n)+(1n<<20n),ceil=(n,d)=>(n+d-1n)/d;
function expNegLower(n,d,N=256){
 if(n<0n||n>=BigInt(N+1)*d)throw Error("Taylor remainder domain");
 let term=S,total=S;for(let k=1;k<=N;k++){term=ceil(term*n,d*BigInt(k));total+=term;}
 const rem=ceil(term*n,d*BigInt(N+1)-n);
 return S*S/(total+rem);
}
function meanFloor(means,npos,weights,acc){
 const Z=npos.reduce((s,n,k)=>s+n*BigInt(weights[k]),0n),classRows=[];let numerator=0n;
 for(let k=0;k<3;k++){const w=BigInt(weights[k]),lam=LD*w,ex=expNegLower((LD-128n)*w,Z);let power=S,total=0n,byq=[];
  for(let q=1;q<=28;q++){power=power*lam/(Z*BigInt(q));const poisson=power*ex/S,charge=poisson*BigInt(means[q-1].means[k].lower)/S;total+=charge;byq.push(charge);}
  numerator+=npos[k]*w*total;
  classRows.push({k,weight:weights[k],lambda_numerator:lam,lambda_denominator:Z,ex,total,byq});
 }
 return {Z,classRows,numerator:acc[0]*(1n<<127n)*numerator,denominator:acc[1]*Z*S};
}
return {S,LD,expNegLower,meanFloor};
}
function compute(input){
const fixed=createFixed(),step=createStep(),mapsApi=createMaps(),ra=createRational(),alloc=createAllocation();
const first=mapsApi.maps(2),second=mapsApi.maps(1);let checks=0;for(const m of first)checks+=mapsApi.validate(m,0).cases;for(const m of second)checks+=mapsApi.validate(m,1).cases;
function groups(ms){const g=new Map();ms.forEach((m,i)=>{const p=Array.from({length:4},(_,d)=>m.kernel.filter(v=>v>=1<<(3-d)&&v<(1<<(4-d))).length),key=p.join(",");if(!g.has(key))g.set(key,{key,pattern:p,representative:i,members:[]});g.get(key).members.push(i)});return[...g.values()];}
const gs={first:groups(first),second:groups(second)},laws={first:{},second:{}};
for(const kind of ["first","second"])for(const g of gs[kind]){const m=(kind==="first"?first:second)[g.representative];laws[kind][g.key]=fixed.localLaw(input.books[kind==="first"?0:1],kind==="first"?4:8,28,m.mask);}
const middle=fixed.localLaw(input.books[2],8,28),guard=fixed.guardLaw(input.books[3],28),rows=[],minima=[];
for(let q=1;q<=28;q++){const t=step.tail(middle,guard,q),qr=[];
 for(const g1 of gs.second){const a1=step.step(laws.second[g1.key],q,t);
 for(const g0 of gs.first){const a0=step.step(laws.first[g0.key],q,a1),means=[8,16,32].map(U=>step.initial(a0,q,U));qr.push({q,first:g0.key,second:g1.key,means});}}
 minima.push({q,means:[0,1,2].map(k=>qr.reduce((best,r)=>r.means[k].lower<best.means[k].lower?r:best,qr[0]).means[k])});rows.push(...qr);
}
const expected=[8,16,32].map(U=>fixed.exactOne(input.books,guard,U));for(let k=0;k<3;k++){const m=minima[0].means[k],e=expected[k];if(!(m.lower*e.denominator<=e.numerator*m.denominator&&(m.lower+m.error_units)*e.denominator>=e.numerator*m.denominator))throw Error("exact one-disclosure control mismatch");}
const c=input.cost_constants,z=c.z.map(x=>x.map(BigInt)),k=c.k.map(x=>x.map(BigInt)),acc=c.acc.map(BigInt),npos=c.npos.map(BigInt),limit=ra.R(65536),common=ra.prod([z[0],ra.zr,ra.zr,k[0]]);
function optimisticCost(weights){const Z=npos.reduce((s,n,i)=>s+n*BigInt(weights[i]),0n),p=npos.map((n,i)=>ra.R(n*BigInt(weights[i]),Z)),zf=ra.sum(p.map((t,i)=>ra.mul(t,z[i+1]))),den=ra.sub(ra.mul(limit,ra.zr),ra.mul(common,zf)),num=ra.mul(limit,ra.sub(ra.zr,ra.R(1)));if(!ra.lt(ra.R(0),den))return null;return ra.div(ra.div(num,den),acc);}
const allocations=[];
for(let w1=input.position_grid.w1_min;w1<=input.position_grid.w1_max;w1++)for(let w2=input.position_grid.w2_min;w2<=input.position_grid.w2_max;w2++){
 const weights=[25,w1,w2],f=alloc.meanFloor(minima,npos,weights,acc),floor=ra.R(f.numerator,f.denominator),cost=optimisticCost(weights);if(!cost)throw Error("nonpositive cost denominator");const combined=ra.mul(floor,cost);
 allocations.push({weights,floor,floor_decimal:ra.dec(floor),optimistic_cost_ratio:cost,optimistic_cost_decimal:ra.dec(cost),floor_at_optimistic_min:combined,combined_decimal:ra.dec(combined)});
}
allocations.sort((a,b)=>ra.lt(a.floor_at_optimistic_min,b.floor_at_optimistic_min)?-1:1);
return JSON.parse(JSON.stringify({kind:"BOUNDED_EARLY_ROUTING_AND_POSITION_ALLOCATION_SCREEN",source_commit:input.source_commit,transition_checks:checks,map_pairs:first.length*second.length,quotient_pairs:gs.first.length*gs.second.length,maps:{first,second},groups:gs,rows,minima,allocation_count:allocations.length,all_allocations_exceed_one:allocations.every(r=>ra.lt(ra.R(1),r.floor_at_optimistic_min)),best:allocations[0],allocations,scope:"Numerical certificate-family screen only. Complete adaptive security, signing/code equivalence, canonical digest mapping and universal resource proofs are not established."},(_,v)=>typeof v==="bigint"?String(v):v));
}

module.exports={compute};
if(require.main===module){
 const fs=require("node:fs"),crypto=require("node:crypto"),args=process.argv.slice(2);
 const arg=k=>{const i=args.indexOf(k);if(i<0||!args[i+1])throw Error("Required "+k);return args[i+1];};
 const raw=fs.readFileSync(arg("--inputs"));
 if(crypto.createHash("sha256").update(raw).digest("hex")!=="1f74dfcb23d3393311acfe81ba52d788d1202090134059da4710fa9aaabae113")throw Error("Pinned public inputs changed");
 const start=process.hrtime.bigint(),r=compute(JSON.parse(raw.toString("utf8"))),output={observed_utc:new Date().toISOString(),seconds:Number(process.hrtime.bigint()-start)/1e9,result:r};
 fs.writeFileSync(arg("--output"),JSON.stringify(output,null,2)+"\n",{flag:"wx"});
 process.stdout.write(JSON.stringify({best:r.best.combined_decimal,all861_fail:r.all_allocations_exceed_one})+"\n");
}
