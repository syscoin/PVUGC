// R62 small exhaustive checks. Independent of recursive DP.
function check(){
 let cases=0,bruteCases=0,assignments=0,mixtures=0,arithmetic=0;
 function seq(M,n){if(n===0)return [[]];return seq(M,n-1).flatMap(a=>Array.from({length:M},(_,i)=>[...a,i]));}
 for(const M of [2,4,8]){
  for(let l=0;l<=3;l++)for(let r=0;r<=3;r++){
   const L=seq(M,l),R=seq(M,r);let count=0n;
   for(const a of L)count+=BigInt(M-new Set(a).size)**BigInt(r);
   const den=BigInt(M)**BigInt(l+r);
   const q=BigInt(l*r);
   if(count*BigInt(M)**q < den*BigInt(M-1)**q)throw Error("occupancy Jensen");
   if(count*(1n<<BigInt(l+r))<den)throw Error("half partition");
   if(M<=4){let c=0n;for(const a of L)for(const b of R){assignments++;if(!a.some(x=>b.includes(x)))c++;}
    if(c!==count)throw Error("enumeration mismatch");bruteCases++;}
   cases++;
  }
  // Random lengths, independently uniform on {l0,l1} and {r0,r1}; exponent ceiling is conservative.
  for(let l0=0;l0<=3;l0++)for(let l1=l0;l1<=3;l1++)for(let r0=0;r0<=3;r0++)for(let r1=r0;r1<=3;r1++){
   const D=4n*BigInt(M)**BigInt(l1+r1);let N=0n;
   for(const l of [l0,l1])for(const r of [r0,r1]){
    let cnt=0n;for(const a of seq(M,l))cnt+=BigInt(M-new Set(a).size)**BigInt(r);
    N+=cnt*BigInt(M)**BigInt(l1+r1-l-r);
   }
   let e=BigInt(Math.ceil((l0+l1)*(r0+r1)/4));
   if(N*BigInt(M)**e < D*BigInt(M-1)**e)throw Error("mixed count occupancy bound");
   e=BigInt(Math.ceil((l0+l1+r0+r1)/2));
   if(N*(1n<<e)<D)throw Error("mixed count half bound");mixtures++;
  }
 }
 function C(n,k){let z=1n;for(let i=1n;i<=BigInt(k);i++)z=z*BigInt(n-Number(i)+1)/i;return z;}
 function tuples(T,k){if(k===0)return 1n;let z=0n;for(let i=1;i<=T-k+1;i++)z+=tuples(T-i,k-1);return z;}
 for(let T=2;T<=16;T++)for(let k=1;k<=Math.min(6,T);k++){if(C(T,k)!==tuples(T,k))throw Error("stars bars");arithmetic++;}
 return {cases,bruteCases,assignments,mixtures,arithmetic};
}
const result=check();if(typeof console!=='undefined')console.log(JSON.stringify(result,null,2));
