function experiment(){
const C=(n,k)=>{let v=1n;for(let i=1;i<=k;i++)v=v*BigInt(n-i+1)/BigInt(i);return v};
const assert=(x,m)=>{if(!x)throw Error(m)};
function cover(k,den,d){let z=0n;for(let j=0;j<=k;j++){let v=C(k,j)*BigInt(den-k+j)**BigInt(d);z+=(k-j)%2?-v:v}return z}
function avoidAndCover(a,d){let z=0n;for(let j=0;j<a;j++){let v=C(a-1,j)*BigInt(j)**BigInt(d);z+=(a-1-j)%2?-v:v}return z}
function numerator(a,c,d,e){return avoidAndCover(a,d)*cover(c,a*c,e)}
function denominator(a,c,d,e){return BigInt(a)**BigInt(d)*BigInt(a*c)**BigInt(e)}
function log(n){let k=Math.max(0,n.toString(2).length-50);return Math.log2(Number(n>>BigInt(k)))+k}
let tiny=0;
for(let a of [2,3])for(let c of [2,3])for(let d=0;d<=5;d++)for(let e=0;e<=5;e++){
 // independent mask recurrence; d target-block suppliers cannot choose missing v.
 let m=new Map([[0,1n]]);
 function push(k,other,offset){let n=new Map();for(let [mask,v] of m){
  if(other){n.set(mask,(n.get(mask)||0n)+v*BigInt(other))}
  for(let j=0;j<k;j++){let t=mask|1<<(offset+j);n.set(t,(n.get(t)||0n)+v)}
 }m=n}
 for(let i=0;i<d;i++)push(a-1,0,0);
 for(let i=0;i<e;i++)push(c,a*c-c,a-1);
 assert((m.get((1<<(a+c-1))-1)||0n)===numerator(a,c,d,e),"OR");tiny++
}
let rows=[],incidenceChecks=0;
for(let U of [16,32,64])for(let width of [368,512]){
 let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],G=A.map((a,r)=>W[r+1]/a),maxQ=width===368?19:20,rr=[];
 for(let r=0;r<A.length-1;r++){
  let a=A[r],c=A[r+1],H=G[r+1],bothPools=0,noEligible=0;
  // Check all blocks and missing leaves. A pre-transition owner either targets g,
  // or has a block with exactly one eligible leaf, or neither.
  for(let g=0;g<G[r];g++)for(let v=a*g;v<a*(g+1);v++){
   let eligible=0;
   for(let h=0;h<G[r];h++){
    let b=0;for(let y=0;y<a;y++)if((a*h+y)%H===v%H&&a*h+y!==v)b++;
    assert(b<=1,"spacing");assert(h!==g||b===0,"separate pools");if(b)eligible++;incidenceChecks++
   }
   if(eligible)bothPools++;else noEligible++;
  }
  let max=[];
  for(let q=15;q<=maxQ;q++){
   let n=0n,z=1n,arg=null,profiles=0;
   for(let d=a-1;d<=q-c;d++)for(let e=c;e<=q-d;e++){
    let x=numerator(a,c,d,e),y=denominator(a,c,d,e);profiles++;
    if(bothPools&&x*z>n*y){n=x;z=y;arg=[d,e]}
   }
   max.push({q,num:String(n),den:String(z),arg,profiles,log2:n?log(n)-log(z):null});
  }
  rr.push({r,a,c,bothPools,noEligible,max})
 }
 rows.push({U,width,rr})
}
return {scope:"Conditional on a fixed labelled vector of owners before transition r, with independent fresh uniform digits in r and r+1. Exact specified missing-v event; maximum over feasible pool sizes, not conditioned on outgoing vector or arbitrary full-path event. Uses R108 closure scope.",tiny,incidenceChecks,rows};
}
console.log(JSON.stringify(experiment(),null,2));