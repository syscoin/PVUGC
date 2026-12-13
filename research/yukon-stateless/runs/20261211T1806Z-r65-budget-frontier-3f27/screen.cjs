// Run: node screen.cjs /path/to/CodeWBase.lean > results.json
function screen(src){
 const caps=[[4,6,8,8],[6,7,7,4],[8,8,6],[9,14,19]],sums=[9,9,9,20],depth=[4,4,3,2];
 const books=caps.map((c,i)=>{let a=[];function rec(v,n){if(v.length===c.length){if(!n)a.push(v);return}for(let x=0;x<=Math.min(n,c[v.length]);x++)rec([...v,x],n-x)}rec([],sums[i]);let w=JSON.parse(src.match(new RegExp("def wt"+["0","1","M","14"][i]+" : List Nat := (\\[[^\\]]+\\])"))[1]);if(a.length!==w.length||w.reduce((x,y)=>x+y,0)!==255)throw Error("book");return a.map((v,j)=>[v,w[j]]).filter(x=>x[1])});
 const mod=(x,m)=>(x%m+m)%m, d=(r)=>r<2?4:r<14?3:2, group=(W,r)=>W/(r<2?16:8), low=(W,r)=>W/(r===0?256:r===1?128:64), cls=(W,r,o)=>!mod(o,W)?0:!mod(o,group(W,r))?1:!mod(o,low(W,r))?2:3;
 const nt=(W,r,c,x)=>x===0?[0,0,1,2][c]:x%low(W,r+1)===0?2:3;
 let checks=0;
 for(const W of [256,512])for(const r of [0,1,2,13])for(let o=0;o<W;o++)for(let l=0;l<2**d(r);l++)for(let x=0;x<2**d(r);x++){if(cls(W,r+1,o*2**d(r)+x-l)!==nt(W,r,cls(W,r,o),x^l))throw Error("transition "+[W,r,o,l,x]);checks++}
 const states=[];for(let a=0;a<4;a++)for(let b=a;b<4;b++)states.push([a,b]);
 const pairKey=(a,b)=>`${Math.min(a,b)},${Math.max(a,b)}`;
 function kernel(W,r){
  let i=r<2?r:r<14?2:3, D=depth[i],N=2**D,last=r===14,book=books[i],full=(1<<(last?3:D))-1;
  let out=Object.fromEntries(states.map(s=>[s.join(","),{}]));let ops=0;
  for(const [t,tw] of book){
   let pools=[0,1,2,3].map(c=>{
    let m=new Map();
    for(let x=0;x<N;x++)for(const [v,w] of book){
     let e=0;if(c===0)for(let j=0;j<(last?3:D);j++){
      let agr=x>>Math.max(0,D-j)===0; // parentheses required below; explicit replacement
      agr=(x>>Math.max(0,D-j))===0;
      let sub=(x>>Math.max(0,D-j-1))===0;
      if((agr&&(!sub||t[j]<=v[j]))||(last&&j===2&&t[2]===0&&(x>>1)===0&&v[1]===14))e|=1<<j;
     }
     let l=c<=1?1<<x:0,n=last?0:nt(W,r,c,x);
     let k=[e,l,n].join(",");m.set(k,(m.get(k)||0)+w);
    }
    return [...m].map(([k,w])=>[...k.split(",").map(Number),w])
   });
   let sibling=Array.from({length:D},(_,j)=>{let m=0;for(let x=1;x<N;x++)if((x>> (D-j))===0&&(x>>(D-j-1))!==0)m|=1<<x;return m});
   for(const [a,b] of states){if(a!==0)continue;let row=out[pairKey(a,b)];for(const [e,l,n,w] of pools[a])for(const [E,L,M,V] of pools[b]){
    ops++;let em=e|E,lm=l|L;
    if(last?em!==full:!sibling.every((z,j)=>(em&(1<<j))||(lm&z)===z))continue;
    let key=pairKey(n,M);row[key]=(row[key]||0n)+BigInt(tw)*BigInt(w)*BigInt(V)
   }}
  }
  return {out,ops,den:255n*BigInt(N*255)**2n}
 }
 let profiles=[],counts=[],tables={};
 function lg(n){let s=n.toString(2);return s.length-1+Math.log2(Number("0b"+s.slice(0,53))/2**(Math.min(53,s.length)-1))}
 for(const W of [256,512]){
  let ks=[0,1,2,14].map(r=>kernel(W,r));tables[W]=ks.map(k=>k.out);counts.push({W,ops:ks.map(k=>k.ops)});
  for(const base of [16,32,64]){
   let U=W===256?base/2:base, p={},den=BigInt(U)**2n;let freq=[0,0,0,0];for(let x=0;x<U;x++)freq[cls(W,0,x)]++;
   for(const [a,b] of states)p[pairKey(a,b)]=BigInt(freq[a]*freq[b]*(a===b?1:2));
   let hist=[];for(let r=0;r<15;r++){let k=ks[r<2?r:r<14?2:3],z={};for(const [a,v] of Object.entries(p))for(const [b,w] of Object.entries(k.out[a]))z[b]=(z[b]||0n)+v*w;p=z;den*=k.den;let n=Object.values(p).reduce((x,y)=>x+y,0n);hist.push({r,n:n.toString(),den:den.toString(),log2:lg(n)-lg(den)})}
   profiles.push({W,U,base,hist})
  }
 }
 return {checks,counts,bookSizes:books.map(b=>b.length),profiles,tables}
}
const fs=require('fs'); console.log(JSON.stringify(screen(fs.readFileSync(process.argv[2],'utf8')),(_,v)=>typeof v==='bigint'?v.toString():v,2));
