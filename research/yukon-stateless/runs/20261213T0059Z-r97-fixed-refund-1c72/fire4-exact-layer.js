// Exact marginal-weighted four-full-group firewall upper bound.
// Model: uniform initial owner and independent uniform leaf digits.
// All arithmetic in BigInt; ratios displayed truncated at 1e-9.
// Generalizes CodeWFireF4.f4b's last-full-round witness only.
// Not a bound on the whole signature security game.
const choose=(n,k)=>{let v=1n;for(let i=1;i<=k;i++)v=v*BigInt(n-i+1)/BigInt(i);return v};
const falling=(q,k)=>{if(q<k)return 0n;let v=1n;for(let i=0;i<k;i++)v*=BigInt(q-i);return v};
const max=a=>a.reduce((x,y)=>x>y?x:y,0n);
const rat=(a,b)=>Number(a*1000000000n/b)/1e9;
const W=(U,ws)=>[U,Math.min(U*16,512),...ws,512];
const trans=(o,x,a,w)=>(a*o+x)%w;
function laws(U,ws){
 let widths=W(U,ws),mass=Array(U).fill(1n),D=BigInt(U),rows=[{mass,D}];
 for(let r=0;r<14;r++){
  const a=r<2?16:8,w=widths[r+1],m=Array(w).fill(0n);
  for(let o=0;o<mass.length;o++)for(let x=0;x<a;x++)m[trans(o,x,a,w)]+=mass[o];
  D*=BigInt(a);if(m.reduce((a,b)=>a+b,0n)!==D)throw Error("mass");mass=m;rows.push({mass,D});
 }return rows;
}
function e4(xs){let e=[1n,0n,0n,0n,0n];for(const x of xs)for(let i=4;i>=1;i--)e[i]+=e[i-1]*x;return e[4]}
function calc(U,ws,q){
 let rows=laws(U,ws),D=rows.at(-1).D,base=0n,terms=Array(4).fill(0n),old=0n,layer=[];
 for(let r=3;r<=14;r++){
  let m=rows[r].mass.map(x=>x*(D/rows[r].D)),p=max(m),G=m.length/8;
  for(let i=0;i<m.length;i++)if(m[i]!==m[i-i%8])throw Error("siblings");
  let e=e4(m.filter((_,i)=>i%8===0).map(x=>x**8n));
  let b0=falling(q,32)*e*D**3n;terms[0]+=b0;
  if(r<14){
   let nr=rows[r+1],p2=max(nr.mass)*(D/nr.D);
   for(let n=1;n<=3;n++){
    // Required slots: at least 32-4n in layer r, exactly 5n in r+1.
    // Distinct slots cannot be filled by the same draw across layers:
    // the first set excludes any owner leading into the selected next groups.
    const nextMass=nr.mass.filter((_,i)=>i%8===0).map(x=>(x*(D/nr.D))**5n).sort((a,b)=>a>b?-1:a<b?1:0).slice(0,32);
    const eN=[1n,0n,0n,0n];for(const x of nextMass)for(let j=n;j>=1;j--)eN[j]+=eN[j-1]*x;
    const eA=e4(m.filter((_,i)=>i%8===0).map(x=>x**BigInt(8-n)));
    terms[n]+=eA*eN[n]*56n**BigInt(n)*falling(q,32+n)*D**BigInt(3-n);
   }
  }
  layer.push({r,width:m.length,maxOwnerRatioTo512:rat(512n*p,D)});
 }
 base=terms.reduce((a,b)=>a+b,0n);
 for(let n=0;n<=3;n++)old+=12n*635376n*choose(32,n)*56n**BigInt(n)*falling(q,32+n)*(D/512n)**BigInt(32+n)*D**BigInt(3-n);
 return {q,upperNumerator:String(base),denominator:String(D**35n),oldNumerator:String(old),ratio:rat(base,old),terms:terms.map(String),layer};
}
function xorWitness(ws){
 let widths=W(64,ws);for(let r=0;r<14;r++){let a=r<2?16:8,w=widths[r+1];for(let o=0;o<widths[r];o++)for(let b=0;b<widths[r];b++){
  if((o^b)>=widths[r])continue;
  let lhs=trans(o^b,0,a,w),rhs=trans(o,0,a,w)^trans(b,0,a,w);
  if(lhs!==rhs)return {r,o,b,a,w,lhs,rhs};
 }}return null;
}
function persistence(ws){
 let widths=W(64,ws);
 // Find pair of histories differing only in a starting owner with same 3 following leaf digits.
 // For original modulus512, after 3 middle rounds all start differences vanish.
 let out=[];for(let r=2;r<=11;r++){
  let v=[];for(let o=0;o<widths[r];o++){let z=o;for(let i=r;i<r+3;i++)z=trans(z,0,8,widths[i+1]);v.push(z)}
  let j=v.findIndex(x=>x!==v[0]);if(j>=0)out.push({r,start0:0,start1:j,end0:v[0],end1:v[j]});
 }return out;
}
function run(){
 let tiny=0;
 // Check weighted elementary symmetric formula against exhaustive q4 draws,
 // 2 groups of 2 children, integer masses (a,a,b,b). e2.
 for(let a=1;a<=4;a++)for(let b=1;b<=4;b++){
  let m=[a,a,b,b],cnt=0n;
  for(let i=0;i<4;i++)for(let j=0;j<4;j++)for(let k=0;k<4;k++)for(let l=0;l<4;l++)if(new Set([i,j,k,l]).size===4)cnt+=BigInt(m[i]*m[j]*m[k]*m[l]);
  if(cnt!==24n*BigInt(a*a*b*b))throw Error("tiny");tiny++;
 }
 let profiles=[];
 for(let [name,ws] of [["old",Array(12).fill(512)],["R95",Array(12).fill(368)],["R97-256",[256,384,384,384,...Array(8).fill(376)]],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]],["R97-400",[400,...Array(7).fill(368),...Array(4).fill(360)]]]){
  for(let U of [16,32,64])profiles.push({name,U,widths:ws,rows:[32,33,34,35,40,64,104,128].map(q=>calc(U,ws,q))});
  if(name==="old"&&(xorWitness(ws)||persistence(ws).length))throw Error("old symmetry");
  if(name!=="old"&&!xorWitness(ws))throw Error("expected XOR witness");
 }
 return {tiny,profiles,witnesses:[["R95",Array(12).fill(368)],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]]].map(([name,ws])=>({name,xor:xorWitness(ws),persistence:persistence(ws)}))};
}

// Isolate direct F4 source terms in inherited firewall recursion; NOT a new recurrence proof.
// Parameters pinned #849 NumParam/NumSheet/NumSec/SkelParams.
function bill(){
 const LD=2n**40n+71761947897n,Z1=4992n,Z3=2160n,Z=2n**18n*Z1*Z3;
 const Zw=Z-(36n*(614408n-1n)+512n*36n*(146n-1n)+512n*Z1*6n*(13n-1n)+2n**18n*Z1*6n*(6n-1n));
 const npos=[2n**18n*960n*312n,2n**18n*(960n*100n+32n*312n),2n**18n*32n*100n],slot=[25n,30n,36n];
 if(npos.reduce((s,v,k)=>s+v*slot[k],0n)!==Z)throw Error("Z");
 const accN=2n**81n*39n*135n*255n**15n*((2n**62n/255n**6n)*4002n),accD=2n**256n;
 const ex=[[46325023419072802999205911139075676745853177n,40004409586897260891728772748088053260445820n],[5834705169246018806696964698631567441124002n,4892936470567728936188243242763944895017835n],[485582288669430452760474579130076570975208n,393118634941165917254651911468445892176331n]];
 const fac=q=>falling(q,q),scale=2n**300n,ceil=(a,b)=>(a+b-1n)/b;
 let profiles=[];
 for(const [name,ws] of [["old",Array(12).fill(512)],["R95",Array(12).fill(368)],["R97-256",[256,384,384,384,...Array(8).fill(376)]],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]],["R97-400",[400,...Array(7).fill(368),...Array(4).fill(360)]]]){
  let sum=0n,peak={q:0,k:0,v:0n};
  for(let k=0;k<3;k++)for(let q=32;q<104;q++){
   let row=calc(16*2**k,ws,q),F=BigInt(row.upperNumerator),FD=BigInt(row.denominator);
   // exact wF = 501/500 * max of endpoint wE
   let w0=ex[k][0]*Zw**BigInt(q),w2=ex[k][1]*Z**BigInt(q),wn=w0>w2?w0:w2;
   let wd=Z**BigInt(q)*Zw**BigInt(q)*fac(q)*2n**160n*500n;
   wn*=501n*(LD*slot[k])**BigInt(q);
   // direct 106*f4 source, weighted by wF, class share and acc, normalized by 2^-127.
   let v=ceil(F*106n*wn*npos[k]*slot[k]*accN*2n**127n*scale,FD*wd*Zw*accD);
   sum+=v;if(v>peak.v)peak={q,k,v};
  }
  profiles.push({name,scaledUpper:String(sum),scale:String(scale),normalized:Number(sum)/Number(scale),fractionOfFireBudget:Number(sum)/Number(scale)*1e6/346,peak:{q:peak.q,k:peak.k,normalized:Number(peak.v)/Number(scale)}});
 }
 return {Z:String(Z),Zw:String(Zw),LD:String(LD),profiles,scope:"Direct F4 source only, inherited load parameters and factors 77+29; no recursive amplification, no changed-geometry recurrence or full security proof."};
}

// Exact probability of at least four fully opened groups at ONE layer.
// Hence a lower bound on F4; it is NOT a lower bound on forgery probability.
function exactLayer(mass,q,a=8,k=4){
 const gcd=(a,b)=>b?gcd(b,a%b):a;let d=mass.reduce(gcd,0n);mass=mass.map(x=>x/d);
 let D=mass.reduce((a,b)=>a+b,0n);
 if(mass.length%a)throw Error("group");
 let C=Array.from({length:q+1},(_,n)=>Array.from({length:n+1},(_,j)=>choose(n,j)));
 let sur=Array.from({length:q+1},(_,t)=>{let v=0n;for(let j=0;j<=a;j++){let z=choose(a,j)*BigInt(a-j)**BigInt(t);v+=j%2?-z:z}return v});
 let dp=Array.from({length:k+1},()=>Array(q+1).fill(0n));dp[0][0]=1n;
 for(let i=0;i<mass.length;i+=a){
  let w=mass[i];for(let j=0;j<a;j++)if(mass[i+j]!==w)throw Error("unequal");
  let full=sur.map((x,t)=>x*w**BigInt(t)),not=full.map((x,t)=>(BigInt(a)*w)**BigInt(t)-x);
  let nd=Array.from({length:k+1},()=>Array(q+1).fill(0n));
  for(let g=0;g<=k;g++)for(let n=0;n<=q;n++)if(dp[g][n])for(let t=0;t<=q-n;t++){
   let z=dp[g][n]*C[n+t][t];nd[g][n+t]+=z*not[t];nd[Math.min(k,g+1)][n+t]+=z*full[t];
  }dp=nd;
 }
 if(dp.reduce((s,v)=>s+v[q],0n)!==D**BigInt(q))throw Error("probability mass");
 return {N:dp[k][q],D:D**BigInt(q)};
}
function verifyLayer(){
 let tiny=0;
 for(let q=0;q<=7;q++)for(let x=1;x<=3;x++)for(let y=1;y<=3;y++){
  let mass=[BigInt(x),BigInt(x),BigInt(y),BigInt(y)],n=0n;
  function rec(j,mask,w){if(j===q){if(mask===15)n+=w;return}for(let i=0;i<4;i++)rec(j+1,mask|1<<i,w*mass[i])}
  rec(0,0,1n);let a=exactLayer(mass,q,2,2),D=BigInt(2*x+2*y)**BigInt(q);
  if(n*a.D!==a.N*D)throw Error("brute");tiny++;
 }
 const LD=2n**40n+71761947897n,Z=2826625351680n,Zw=2787157849860n,accN=2n**81n*39n*135n*255n**15n*((2n**62n/255n**6n)*4002n),accD=2n**256n;
 const ex0=485582288669430452760474579130076570975208n,ex2=393118634941165917254651911468445892176331n,npos=2n**18n*32n*100n,slot=36n,scale=2n**300n;
 let profiles=[];
 for(const [name,ws] of [["old",Array(12).fill(512)],["R95",Array(12).fill(368)],["R97-256",[256,384,384,384,...Array(8).fill(376)]],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]]]){
  let laws0=laws(64,ws);
  for(let r of [3,7,10])for(let q of [48,50,52]){
   let p=exactLayer(laws0[r].mass,q);
   let w0=ex0*Zw**BigInt(q),w2=ex2*Z**BigInt(q),wn=(w0>w2?w0:w2)*501n*(LD*slot)**BigInt(q);
   let wd=Z**BigInt(q)*Zw**BigInt(q)*falling(q,q)*2n**160n*500n;
   let normalized= p.N*106n*wn*npos*slot*accN*2n**127n*scale/(p.D*wd*Zw*accD);
   profiles.push({name,r,q,N:String(p.N),D:String(p.D),weightedNormalizedFloor:String(normalized),normalized:Number(normalized)/Number(scale),fractionOfFireBudget:Number(normalized)/Number(scale)*1e6/346});
  }
 }
 return {tiny,profiles,scope:"Exact direct four-full-group event in one layer; inherited wF and source multiplier applied as an arithmetic diagnostic, not actual security advantage."};
}
console.log(JSON.stringify(verifyLayer(),null,2));


