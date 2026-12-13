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
console.log(JSON.stringify(run(),null,2));
