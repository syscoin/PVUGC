// Canonical laminar seed/commitment disclosure experiment; Node.js.
function enumerate(a,d,K){
 const all=(1n<<BigInt(a**d))-1n;
 if(d===0||K<a)return new Map([[0n,1],[all,1]]);
 const child=enumerate(a,d-1,K-a+1),out=new Map([[0n,1],[all,1]]),width=BigInt(a**(d-1));
 function visit(i,m,c){
  if(i===a){if(m!==0n&&m!==all&&(!out.has(m)||out.get(m)>c))out.set(m,c);return}
  for(const [v,k] of child)if(c+k+a-i-1<=K)visit(i+1,m|(v<<(BigInt(i)*width)),c+k)
 }
 visit(0,0n,0);return out
}
function wt(x){let n=0;while(x){x&=x-1n;n++}return n}
function width(P){
 const adj=P.map(x=>P.flatMap((y,j)=>x!==y&&(x&y)===x?[j]:[])),right=Array(P.length).fill(-1);
 function aug(i,seen){for(let j of adj[i])if(!seen[j]){seen[j]=true;if(right[j]===-1||aug(right[j],seen)){right[j]=i;return true}}return false}
 let match=0;for(let i=0;i<P.length;i++)match+=+aug(i,Array(P.length).fill(false));return P.length-match
}
function coverage(P){
 let n=P.length, U=new Map();
 for(let x of P)for(let y of P){let z=x|y;U.set(z,(U.get(z)||0)+1)}
 let c2=0,c3=0;
 for(let t of P)for(let [u,f] of U){
  if((t&u)===t){c2+=f;c3+=f*n}
  else{let need=t&~u;for(let z of P)if((need&z)===need)c3+=f}
 }
 return {n,q2Numerator:c2,q2Denominator:n**3,q3Numerator:c3,q3Denominator:n**4,q2:c2/n**3,q3:c3/n**4}
}
// Optimistic per-oracle compression: split seeds 1 per internal node, leaf commit 1,
// Merkle hash 1 per internal node (even arity 4); actual domain encoding may cost more.
function cost(a,d,m){
 let all=(1n<<BigInt(a**d))-1n;
 if(m===0n)return 0;
 if(m===all){let internal=(a**d-1)/(a-1);return 2*internal+a**d}
 let w=BigInt(a**(d-1)),mask=(1n<<w)-1n,n=1;
 for(let j=0;j<a;j++)n+=cost(a,d-1,(m>>(BigInt(j)*w))&mask);return n
}
function bruteCost(a,d,m){
 let all=(1n<<BigInt(a**d))-1n;
 if(m===0n||m===all)return 1;
 let w=BigInt(a**(d-1)),mask=(1n<<w)-1n,n=0;
 for(let j=0;j<a;j++)n+=bruteCost(a,d-1,(m>>(BigInt(j)*w))&mask);return n
}
function main(){
 let rows=[],checks=0,coverageChecks=0;
 for(let a of [2,3,4])for(let d=1;d<=(a===2?5:a===3?3:2);d++){
  if(a**d<=16){let E=enumerate(a,d,5);for(let m=0n;m<1n<<BigInt(a**d);m++){let c=bruteCost(a,d,m);if((E.get(m)??Infinity)!==(c<=5?c:Infinity))throw Error("cut mismatch");checks++}}
  for(let k=2;k<=5;k++){
   let E=enumerate(a,d,k),P=[...E.keys()].filter(m=>m!==0n&&m!==(1n<<BigInt(a**d))-1n),groups=new Map();
   for(let m of P){let w=wt(m);if(!groups.has(w))groups.set(w,[]);groups.get(w).push(m)}
   let antichain=width(P),strata=[...groups.entries()].sort((x,y)=>y[1].length-x[1].length||x[0]-y[0]),best=strata[0];
   let c=best?coverage(best[1]):null;
   if(best&&best[1].length<=12){let N=0;for(let t of best[1])for(let x of best[1])for(let y of best[1])if((t&(x|y))===t)N++;if(N!==c.q2Numerator)throw Error("coverage mismatch");coverageChecks++}
   rows.push({arity:a,depth:d,fields:k,patterns:P.length,antichain,rankBits:antichain?Math.log2(antichain):null,largestWeight:best?.[0]??null,coverage:c,optimisticWorstHash:best?Math.max(...best[1].map(m=>cost(a,d,m))):null})
  }
 }
 // Actual old middle book: weighted fixed-sum three-chain ranks; leaf/path factors excluded.
 const weights=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
 let W=[];for(let x=0;x<=8;x++)for(let y=0;y<=8;y++){let z=9-x-y;if(z>=0&&z<=6)W.push([x,y,z])}
 let slots=[];W.forEach((v,i)=>{let m=0n;v.forEach((n,j)=>{for(let t=0;t<n;t++)m|=1n<<BigInt(8*j+t)});for(let j=0;j<weights[i];j++)slots.push(m)});
 let old=coverage(slots);
 return {scope:"Local fixed deterministic seed tree, canonical mixed cuts, seed reveals all descendant secrets. Width exact by Dilworth; coverage for largest weight stratum, not optimized adaptive security. Optimistic hash model ignores encoding and leaf-path factors.",checks,coverageChecks,profiles:rows.length,old,rows}
}
const result=main();
if(typeof console!=="undefined")console.log(JSON.stringify(result,null,2));
