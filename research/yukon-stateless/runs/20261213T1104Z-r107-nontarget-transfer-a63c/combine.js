const combine=function combine(A,B,E){
 const assert=(b,m)=>{if(!b)throw Error(m)}, I=BigInt, sum=a=>a.reduce((a,b)=>a+b,0n);
 const gcd=(a,b)=>{while(b){let t=a%b;a=b;b=t}return a};
 const F=(n,d)=>{let g=gcd(n,d);return [n/g,d/g]},add=(a,b)=>F(a[0]*b[1]+a[1]*b[0],a[1]*b[1]),mul=(a,b)=>F(a[0]*b[0],a[1]*b[1]),div=(a,b)=>F(a[0]*b[1],a[1]*b[0]);
 const le=(a,b)=>a[0]*b[1]<=b[0]*a[1],s=a=>a.map(String),num=a=>Number(a[0])/Number(a[1]);
 let rows=[],anchors=0,positive=0,min=1,max=0,exMax=0,maxNon=0;
 for(let b of B.rows.filter(b=>b.r===2||b.r===7)){
  let matches=A.rows.filter(a=>["width","r","t","x","i","x2","q"].every(k=>a[k]===b[k]));
  assert(matches.length>0,"matching R104");
  for(let a of matches){
   let directTarget=F(I(a.per[a.x].joint),I(a.den)),local=F(I(a.local),I(a.den)),joint=F(I(a.joint),I(a.den)),non=F(sum(a.per.filter((_,v)=>v!==a.x).map(v=>I(v.joint))),I(a.den));
   assert(le(add(directTarget,non),joint)&&le(joint,add(directTarget,non)),"partition");
   let prev=F(I(b.local),I(b.den));assert(le(directTarget,prev)&&le(prev,directTarget),"R105 anchor");anchors++;
   if(joint[0]===0n)continue;
   let e=E.maxima[`${a.width/8}/${a.q}`];assert(e,"bound");
   let x=F(I(b.joint),I(b.den)),nt=mul(non,F(I(e.num),I(e.den))),ex=a.width===368&&a.q===14?mul(joint,F(I(E.exception.num),I(E.exception.den))):[0n,1n];
   let bound=add(add(x,nt),ex);assert(le(bound,joint),"improved");
   let relative=div(bound,joint),rr=num(relative);positive++;min=Math.min(min,rr);max=Math.max(max,rr);
   exMax=Math.max(exMax,num(div(ex,joint)));maxNon=Math.max(maxNon,num(div(nt,bound)));
   rows.push({width:a.width,r:a.r,t:a.t,x:a.x,i:a.i,x2:a.x2,i2:a.i2,x3:b.x3,i3:b.i3,q:a.q,local:s(local),twoLayer:s(joint),threeLayerTarget:s(x),threeLayerOtherUpper:s(nt),exceptionUpper:s(ex),threeLayerUpper:s(bound),relative:rr});
  }
 }
 return {scope:"Sampled fixed-target iid 3-layer true-coverage upper bounds at r2/7, all inferred v, q9..14, including q14 modular next-block exception. Not all targets, not whole-path/adaptive.",anchors,positive,min,max,maxNon,exMax,rows}
};
const fs=require('node:fs'),path=require('node:path');
const paths=["../20261213T0755Z-r104-coupon-bridge-4d9c/adjacent-transfer.json","../20261213T0859Z-r105-third-layer-73cf/third-transfer.json","../20261213T1104Z-r107-nontarget-transfer-a63c/nontarget.json"];
console.log(JSON.stringify(combine(...paths.map(p=>JSON.parse(fs.readFileSync(path.resolve(__dirname,p),'utf8')))),null,2));
