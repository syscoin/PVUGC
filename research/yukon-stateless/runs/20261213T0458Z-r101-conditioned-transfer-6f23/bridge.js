// R101: exact stationary-start likelihood and endpoint-conditioned digit bridge
// for homogeneous width 368 (16*23), radix 8, t>=2.
// Positions indexed from last digit (0). All fixed digit values translate counts.
// For t>=2, stationary uniform start contributes uniform mod23 independently of low16.
// Conditional on endpoint low16: digit 0 fixed; digit 1 has parity fixed
// and (if free) four equiprobable possibilities; digits >=2 have eight.
const assert=(c,m)=>{if(!c)throw Error(m)};
const P=23,W=368;
function conv(v,shift,n){let z=Array(P).fill(0);for(let i=0;i<P;i++)for(let d=0;d<n;d++)z[(i+d*shift)%P]+=v[i];return z;}
let w=Array.from({length:12},(_,i)=>8**i%P);
let checks=0,profiles=0,bridgeProfiles=0;
const ratios=(a,b)=>({n:a,d:b,value:a/b});
const gt=(a,b)=>BigInt(a.n)*BigInt(b.d)>BigInt(b.n)*BigInt(a.d);
const lt=(a,b)=>BigInt(a.n)*BigInt(b.d)<BigInt(b.n)*BigInt(a.d);
let rows=[];
for(let t=2;t<=12;t++){
 let buckets=Array.from({length:t-1},(_,k)=>({freeEarly:k,upper:ratios(0,1),lower:ratios(1,1),bridgeUpper:ratios(0,1),bridgeLower:ratios(1,1),upperPenultFree:ratios(0,1),lowerPenultFree:ratios(1,1),witness:null,bridgeWitness:null}));
 for(let mask=0;mask<2**(t-2);mask++){
  let idx=[];for(let i=2;i<t;i++)if(mask&(1<<(i-2)))idx.push(i);
  for(let pen of [0,1]){
   let v=Array(P).fill(0);v[0]=1;
   for(let i of idx)v=conv(v,w[i],8);
   if(pen)v=conv(v,16%P,4);
   const D=8**idx.length*4**pen;
   assert(v.reduce((a,b)=>a+b,0)===D,"mass");
   let mx=ratios(P*Math.max(...v),D),mn=ratios(P*Math.min(...v),D),b=buckets[idx.length];
   if(gt(mx,b.upper)){b.upper=mx;b.witness={mask,pen,idx,counts:v};}
   if(lt(mn,b.lower))b.lower=mn;
   if(pen){if(gt(mx,b.upperPenultFree))b.upperPenultFree=mx;if(lt(mn,b.lowerPenultFree))b.lowerPenultFree=mn;}
   assert(Number.isSafeInteger(D)&&v.every(Number.isSafeInteger)&&Number.isSafeInteger(mx.n),"safe count");profiles++;
   // Maximum conditional probability ratio for a single previously free
   // EARLY digit when start and endpoint are both fixed; compare to 1/8.
   for(let j of idx){let u=Array(P).fill(0);u[0]=1;for(let i of idx)if(i!==j)u=conv(u,w[i],8);if(pen)u=conv(u,16%P,4);
    for(let y=0;y<P;y++){let s=0;for(let d=0;d<8;d++){let x=u[(y-d*w[j]+8*P*P)%P];s+=x;if(v[y]){let a=ratios(8*x,v[y]);if(lt(a,b.bridgeLower))b.bridgeLower=a;if(gt(a,b.bridgeUpper)){b.bridgeUpper=a;b.bridgeWitness={mask,pen,j,y,d};}}}assert(s===v[y],"bridge sum");}
    bridgeProfiles++;
   }
  }
 }
 rows.push({t,buckets});
}
// independent brute force on raw full modular transitions, all masks t<=4,
// fixed digit values chosen deterministically, three starting owners.
// Verify conditional-low16 counts equal reduced modulus counts up to translation.
for(let t=2;t<=4;t++)for(let mask=0;mask<2**t;mask++)for(let o of [0,17,367]){
 let raw=Array(W).fill(0),fixed=Array.from({length:t},(_,i)=>(i*3+1)%8);
 function visit(i,x){if(i<0){raw[x]++;return;}for(let d=0;d<8;d++)if((mask>>i&1)||d===fixed[i])visit(i-1,(8*x+d)%W);}
 visit(t-1,o);
 for(let l=0;l<16;l++){let cnt=Array.from({length:P},(_,k)=>raw[l+16*k]),D=cnt.reduce((a,b)=>a+b,0);if(!D)continue;
  let v=Array(P).fill(0);v[0]=1;
  // in quotient (endpoint-low16)/16, powers >=2 are divisible by16.
  for(let j=2;j<t;j++)if(mask>>j&1)v=conv(v,(8**j/16)%P,8);
  if(mask>>1&1)v=conv(v,1,4);
  assert(D===v.reduce((a,b)=>a+b,0),"low mass");
  assert(Array.from({length:P},(_,s)=>v.every((x,i)=>x===cnt[(i+s)%P])).some(Boolean),"raw equivalence");
  checks++;
 }
}
console.log(JSON.stringify({profiles,bridgeProfiles,checks,rows,scope:"Exact local fixed-digit cylinder conditioning only, stationary uniform starting owner reference; actual R95 nonuniform entry marginal and adaptive coverage not covered. Ratios retain integer numerators and denominators."},null,2));