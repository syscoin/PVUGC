"use strict";
function obstruction(){
 const T=1n<<128n;
 return [T,135n*(1n<<121n)].map(M=>{
 // cE=2/T, g=1/M, h<=2/T; gap >=9/M-8/T-6/(M*T)-28*alpha/M^2.
 // multiply by T*M^2: gap numerator = 9*T*M-8*M^2-6*M-28*alpha*T.
 let n=9n*T*M-8n*M*M-6n*M;
 let d=28n*T;
 let alphaMin=(n+d-1n)/d;
 if(n<=d)throw Error("alpha=1 not excluded");
 return {radix:M.toString(),T:T.toString(),gapAtAlpha1Numerator:(n-d).toString(),gapDenominator:(T*M*M).toString(),requiredIntegerAlpha:alphaMin.toString(),log2RequiredAlpha:Math.log2(Number(alphaMin))};
 });
}
console.log(JSON.stringify(obstruction(),null,2));
