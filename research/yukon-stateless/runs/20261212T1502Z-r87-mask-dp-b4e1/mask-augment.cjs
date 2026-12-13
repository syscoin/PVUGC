"use strict";
function pop(n){let c=0;for(;n;n>>=1)c+=n&1;return c}
const R=12,W=512,B=6;
function base(){
 return Array.from({length:R},(_,r)=>Array.from({length:W},(_,t)=>{
  let d=3-r%4,n=0;for(let j=0;j<d;j++)if(((t>>(6-3*j))&7)<3)n++;
  return n<2?7:0
 }));
}
function potentials(m){
 const f=Array.from({length:R+1},()=>new Int16Array(W)),b=Array.from({length:R+1},()=>new Int16Array(W));
 for(let r=0;r<R;r++)for(let t=0;t<W;t++)for(let j=0;j<8;j++){
  let p=(t>>3)+64*j;f[r+1][t]=Math.max(f[r+1][t],f[r][p]+((m[r][t]>>j)&1));
 }
 for(let r=R-1;r>=0;r--)for(let t=0;t<W;t++)for(let j=0;j<8;j++){
  let p=(t>>3)+64*j;b[r][p]=Math.max(b[r][p],b[r+1][t]+((m[r][t]>>j)&1));
 }
 return {f,b,max:Math.max(...b[0])}
}
function score(m){return m.reduce((a,row)=>a+row.reduce((x,v)=>x+pop(v),0),0)}
function options(m,p){let c=[];
 for(let r=0;r<R;r++)for(let t=0;t<W;t++)if(pop(m[r][t])<3)for(let j=0;j<8;j++)
 if(!((m[r][t]>>j)&1)&&p.f[r][(t>>3)+64*j]+p.b[r+1][t]<B)c.push([r,t,j]);
 return c
}
function main(){
 const m=base(),p=potentials(m);if(score(m)!==16326||p.max!==6)throw Error("base");
 const c=options(m,p),byRound=Array(R).fill(0),byLane=Array(8).fill(0);
 for(const [r,t,j] of c){byRound[r]++;byLane[j]++}
 let adds=0;
 while(true){let c=options(m,potentials(m));if(!c.length)break;
  let [r,t,j]=c[0];m[r][t]|=1<<j;adds++;
 }
 let end=potentials(m);if(end.max>B)throw Error("path");
 const old=base();
 return {initialOptions:c.length,byRound,byLane,adds,score:score(m),max:end.max,changed:m.map((a,r)=>a.map((v,t)=>[t,v]).filter(([t,v])=>v!==old[r][t]))}
}
console.log(JSON.stringify(main(),null,2));
