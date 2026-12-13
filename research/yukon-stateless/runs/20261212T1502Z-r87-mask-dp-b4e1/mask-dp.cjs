"use strict";
function pop(n){let c=0;for(;n;n>>=1)c+=n&1;return c}
function solve(D,R,B){
 const N=1<<D,H=N>>1,w=Array.from({length:N},(_,i)=>3**pop(i)*5**(D-pop(i)));
 let dp=new Map([["0,".repeat(N-1)+"0",{p:Array(N).fill(0),g:0,m:[]}]]);
 let counts=[],trans=0;
 for(let r=R-1;r>=0;r--){
  const next=new Map();
  for(const a of dp.values())for(let choose=0;choose<1<<H;choose++){
   let p=Array(N),mask=0,g=0,ok=true;
   for(let s=0;s<H;s++){
    const v=Math.max(a.p[2*s],a.p[2*s+1]),inc=(choose>>s)&1;
    if(v+inc>B){ok=false;break}
    p[s]=v;p[H+s]=v+inc;
    for(let b=0;b<2;b++){let t=2*s+b;if(inc||a.p[t]<v){mask|=1<<t;g+=w[t]}}
   }
   if(!ok)continue;trans++;
   const key=p.join(","),score=a.g+g,old=next.get(key);
   if(!old||score>old.g)next.set(key,{p,g:score,m:[mask,...a.m]});
  }
  dp=next;counts.push(dp.size);
 }
 let frontier=[];
 for(let b=0;b<=B;b++){
  let best=null;
  for(const a of dp.values())if(Math.max(...a.p)<=b&&(!best||a.g>best.g))best=a;
  frontier.push({b,groups:best.g,saved:3*best.g,masks:best.m,max:Math.max(...best.p)});
 }
 return {D,R,B,counts,trans,frontier};
}
function projectedMax(D,m){
 const N=1<<D,H=N>>1;let p=Array(N).fill(0);
 for(let r=m.length-1;r>=0;r--)
  p=Array.from({length:N},(_,o)=>Math.max(...[0,1].map(b=>{let t=2*(o%H)+b;return p[t]+((o>=H)?(m[r]>>t)&1:0)})));
 return Math.max(...p);
}
function type(o){return ((o>>6)<3?4:0)|(((o>>3)&7)<3?2:0)|((o&7)<3?1:0)}
function fullCheck(m){
 let p=Array(512).fill(0),counts=[],edges=0;
 for(let r=m.length-1;r>=0;r--){
  counts.unshift(Array.from({length:512},(_,t)=>(m[r]>>type(t))&1).reduce((a,b)=>a+b,0));
  p=Array.from({length:512},(_,o)=>{let z=0;for(let l=0;l<8;l++){let t=(o%64)*8+l;z=Math.max(z,p[t]+(o<192?((m[r]>>type(t))&1):0));edges++}return z});
 }
 return {max:Math.max(...p),groups:counts.reduce((a,b)=>a+b,0),counts,edges};
}
function exhaustiveTiny(){
 const D=2,R=3,N=1<<D,w=Array.from({length:N},(_,i)=>3**pop(i)*5**(D-pop(i)));
 const best=Array(R+1).fill(0);let checks=0;
 for(let a=0;a<16;a++)for(let b=0;b<16;b++)for(let c=0;c<16;c++){
  let m=[a,b,c],v=projectedMax(D,m),g=m.reduce((n,k)=>n+w.reduce((s,x,i)=>s+(((k>>i)&1)*x),0),0);
  for(let q=v;q<=R;q++)best[q]=Math.max(best[q],g);checks++;
 }
 const d=solve(D,R,R);if(d.frontier.some((a,i)=>a.groups!==best[i]))throw Error("tiny optimality mismatch");
 return {checks,best};
}
function main(){
 const d=solve(3,12,12),tiny=exhaustiveTiny();
 for(let row of d.frontier){let a=fullCheck(row.masks);if(a.groups!==row.groups||a.max!==row.max)throw Error("full graph mismatch");row.full=a}
 let base=Array.from({length:12},(_,r)=>{let rest=3-r%4,m=0;for(let t=0;t<8;t++){let n=pop(t>>(3-rest));if(n<2)m|=1<<t}return m});
 let b=fullCheck(base);if(b.groups!==5442||b.max!==6)throw Error("baseline mismatch");
 return {tiny,base:b,baseMasks:base,...d};
}
console.log(JSON.stringify(main(),null,2));
