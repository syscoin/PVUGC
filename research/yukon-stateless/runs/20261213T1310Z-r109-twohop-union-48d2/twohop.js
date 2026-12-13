function experiment(){
const assert=(x,m)=>{if(!x)throw Error(m)},sum=x=>x.reduce((a,b)=>a+b,0n);
const C=(n,k)=>{let a=1n;for(let i=1;i<=k;i++)a=a*BigInt(n-i+1)/BigInt(i);return a};
const log=n=>{if(!n)return null;let s=Math.max(0,n.toString(2).length-50);return Math.log2(Number(n>>BigInt(s)))+s};
let terms=0;
function occ(other,a,f,c,b,q){
 let n=0n;
 for(let j=0;j<=a;j++)for(let k=0;k<=c;k++){
  const z=other+BigInt(j)*f+BigInt(k)*b;
  const t=C(a,j)*C(c,k)*z**BigInt(q);n+=(a+c-j-k)%2?-t:t;terms++;
 }
 assert(n>=0n,"nonnegative");return n
}
let tiny=0;
for(let a of [1,2,3])for(let c of [1,2,3])for(let f of [1n,2n])for(let b of [1n,3n])for(let other of [0n,2n])for(let q=1;q<=5;q++){
 let weights=[...Array(a).fill(f),...Array(c).fill(b),other],dp=new Map([[0,1n]]);
 for(let i=0;i<q;i++){
  let next=new Map();for(let [m,v] of dp)for(let j=0;j<weights.length;j++){
   let t=j===a+c?m:m|1<<j;next.set(t,(next.get(t)||0n)+v*weights[j]);
  }dp=next
 }
 assert((dp.get((1<<(a+c))-1)||0n)===occ(other,a,f,c,b,q),"independent OR recurrence");tiny++;
}
// Literal two-hop closure enumeration in small geometry with spacing and legal paths.
let toy=0;
for(let a of [2,3])for(let c of [2,3]){
 const G=a+1,H=a+1,W=a*G,W2=c*H;
 const g=0, paths=[];
 for(let v=0;v<W;v++)for(let d=0;d<c;d++)paths.push([v,(c*v+d)%W2]);
 // Use q below 2-missing minimum a+2(c-1). Allow repeated paths.
 for(let q=1;q<Math.min(5,a+2*(c-1));q++){
  let lit=0n,dir=0n,extra=0n;
  function visit(start,chosen,mult){
   if(chosen.length===q){
    let O=new Set(chosen.map(i=>paths[i][0])),P=new Set(chosen.map(i=>paths[i][1]));
    let missing=[];for(let v=0;v<a;v++)if(!O.has(v))missing.push(v);
    if(!missing.length){lit+=mult;dir+=mult;return}
    let ok=missing.every(v=>Array.from({length:c},(_,d)=>c*(v%H)+d).every(w=>P.has(w)));
    if(ok){assert(missing.length===1,"only one missing");lit+=mult;extra+=mult}return
   }
   // enumerate ordered paths directly; small q and size. 
   for(let i=0;i<paths.length;i++)visit(0,[...chosen,i],mult)
  }visit(0,[],1n);
  const M=BigInt(W),f=1n,den=M*BigInt(c);
  const d=occ(den-BigInt(a*c),a,BigInt(c),0,0n,q);
  let e=0n;for(let v=0;v<a;v++){let b=BigInt(Array.from({length:W},(_,i)=>i).filter(i=>i%H===v%H&&i!==v).length);
   e+=occ(den-BigInt(c)*f-BigInt((a-1)*c)*f-BigInt(c)*b,a-1,BigInt(c)*f,c,b,q)
  }
  assert(d===dir&&e===extra&&d+e===lit,"literal closure");toy++
 }
}
let profiles=[],groups=0,unique=0,spacing=0,zero=0;
for(let U of [16,32,64])for(let width of [368,512]){
 const W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],maxQ=width===368?19:20;
 let p=Array(U).fill(1n),rows=[];
 for(let r=0;r<A.length;r++){
  let a=A[r],G=W[r+1]/a,n=Array(W[r+1]).fill(0n);
  for(let o=0;o<p.length;o++)for(let d=0;d<a;d++)n[(a*o+d)%W[r+1]]+=p[o];
  if(r+1<A.length){
   let c=A[r+1],H=W[r+2]/c,M=sum(n),D=M*BigInt(c),res=Array(H).fill(0n);
   assert(H>=a,"spacing");spacing++;
   for(let v=0;v<n.length;v++)res[v%H]+=n[v];
   let cache=new Map(),directCache=new Map(),qrows=Array.from({length:maxQ-14},(_,i)=>({q:i+15,dir:0n,extra:0n,maxExtra:0n,maxRatioN:0n,maxRatioD:1n,group:null}));
   for(let g=0;g<G;g++){
    let f=n[g*a];for(let v=g*a;v<(g+1)*a;v++)assert(n[v]===f,"block symmetry");
    let bvals=Array.from({length:a},(_,i)=>res[(g*a+i)%H]-f);
    let key=[f,...bvals.slice().sort((x,y)=>x<y?-1:x>y?1:0)].join(",");
    let data=cache.get(key);
    if(!data){
     data=qrows.map(({q})=>{
      let dir=occ(D-BigInt(a*c)*f,a,BigInt(c)*f,0,0n,q);
      let extra=0n;
      // With q below a+c-1, even one missing is impossible. Two missing require a+2(c-1).
      assert(q<a+2*(c-1),"two missing threshold");
      if(q>=a+c-1)for(let b of bvals){
       let other=D-BigInt(a*c)*f-BigInt(c)*b;
       assert(other>=0n,"disjoint");extra+=occ(other,a-1,BigInt(c)*f,c,b,q)
      }
      assert(dir+extra<=D**BigInt(q),"probability");if(!extra)zero++;
      return {dir,extra}
     });cache.set(key,data);unique++;
    }
    groups++;
    data.forEach(({dir,extra},i)=>{let z=qrows[i];z.dir+=dir;z.extra+=extra;if(extra>z.maxExtra)z.maxExtra=extra;if(dir&&extra*z.maxRatioD>z.maxRatioN*dir){z.maxRatioN=extra;z.maxRatioD=dir;z.group=g}})
   }
   rows.push({r,a,c,G,H,values:qrows.map(z=>({q:z.q,denominator:String(D**BigInt(z.q)),directMassSum:String(z.dir),extraMassSum:String(z.extra),maxExtra:String(z.maxExtra),maxRatioN:String(z.maxRatioN),maxRatioD:String(z.maxRatioD),group:z.group,log2UnionExtra:z.extra?log(z.extra)-log(D**BigInt(z.q)):null,log2MaxRelative:z.maxRatioN?log(z.maxRatioN)-log(z.maxRatioD):null}))})
  }
  p=n;
 }
 profiles.push({U,width,rows});
}
return {scope:"Exact iid uniform-digit marginal probability that a specified child group is full under two-hop closure but not directly full, summed over groups as a union bound, q15..19 modular or q15..20 original. R108 deterministic absence of three consecutive full layers is required. Not full-path or adaptive security.",tiny,toy,terms,groups,unique,spacing,zero,profiles};
}
console.log(JSON.stringify(experiment(),null,2));