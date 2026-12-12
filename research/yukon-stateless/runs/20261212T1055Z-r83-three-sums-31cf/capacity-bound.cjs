// Capacity-only upper bound for three independent fixed-sum groups.
// For fixed total cap, balancing two caps cannot decrease ANY coefficient:
// if b>=a+2, transfer one cap from b to a; coefficients of
// (1+...+x^(a+1))(1+...+x^(b-1)) dominate old product pointwise.
function run(){
const B=140, floor=24086936n;
function coeff(caps){let a=[1n];for(const c of caps){let b=Array(a.length+c).fill(0n);for(let i=0;i<a.length;i++)for(let j=0;j<=c;j++)b[i+j]+=a[i];a=b}return a}
function bal(k,T){return Array.from({length:k},(_,i)=>Math.floor(T/k)+(i<T%k?1:0))}
let checks=0;
for(let a=0;a<=20;a++)for(let b=a+2;b<=24;b++){let old=coeff([a,b]),neu=coeff([a+1,b-1]);if(old.some((v,i)=>v>neu[i]))throw Error("balance");checks+=old.length}
function options(k,maxCap){let best=Array(B+1).fill(null);for(let T=0;T<=Math.min(B,k*maxCap);T++){let caps=bal(k,T),co=coeff(caps);for(let s=0;s<=T&&T+s<=B;s++){let cost=T+s,N=co[s];if(!best[cost]||N>best[cost].N)best[cost]={N,T,s,caps}}}return best}
function solve(lens,maxCap){let dp=Array(B+1).fill(null);dp[0]={N:1n,groups:[]};for(let k of lens){let o=options(k,maxCap),next=Array(B+1).fill(null);for(let a=0;a<=B;a++)if(dp[a])for(let b=0;a+b<=B;b++)if(o[b]){let N=dp[a].N*o[b].N;if(!next[a+b]||N>next[a+b].N)next[a+b]={N,groups:[...dp[a].groups,o[b]]}}dp=next}let best=dp.reduce((a,x,i)=>x&&(!a||x.N>a.N)?{...x,cost:i+11}:a,null);return {lens,maxCap,best,feasible:best.N>=floor}}
let out=[];for(let a=1;a<=3;a++)for(let b=a;b<=Math.floor((11-a)/2);b++){let c=11-a-b;if(c<b)continue;for(let cap of [9,140])out.push(solve([a,b,c],cap))}
return {checks, floor, out};}
if(typeof module!=="undefined"&&require.main===module)console.log(JSON.stringify(run(),(_,v)=>typeof v==="bigint"?String(v):v,2));