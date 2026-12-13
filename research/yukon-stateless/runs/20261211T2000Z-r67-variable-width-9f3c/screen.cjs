// Run: node screen.cjs /path/to/CodeWBase.lean > results.json
function screen(src){
 const caps=[[4,6,8,8],[6,7,7,4],[8,8,6],[9,14,19]],sums=[9,9,9,20],depth=[4,4,3,2];
 const books=caps.map((c,i)=>{let a=[];function rec(v,n){if(v.length===c.length){if(!n)a.push(v);return}for(let x=0;x<=Math.min(n,c[v.length]);x++)rec([...v,x],n-x)}rec([],sums[i]);let w=JSON.parse(src.match(new RegExp("def wt"+["0","1","M","14"][i]+" : List Nat := (\\[[^\\]]+\\])"))[1]);if(a.length!==w.length||w.reduce((x,y)=>x+y,0)!==255)throw Error("book");return a.map((v,j)=>[v,w[j]]).filter(x=>x[1])});
 const mod=(x,m)=>(x%m+m)%m,group=(W,r)=>W/(r<2?16:8),low=(W,r)=>W/(r===0?256:r===1?128:64),cls=(W,r,o)=>!mod(o,W)?0:!mod(o,group(W,r))?1:!mod(o,low(W,r))?2:3;
 const nt=(W,r,c,x)=>x===0?[0,0,1,2][c]:x%low(W,r+1)===0?2:3;
 const bit=[1,8,64,512], states=[];for(let q=0;q<=6;q++)for(let a=0;a<=q;a++)for(let b=0;b<=q-a;b++)for(let c=0;c<=q-a-b;c++){let d=q-a-b-c;states.push({q,cs:[a,b,c,d],k:a+8*b+64*c+512*d})}
 const pos=states.filter(s=>s.q>=2&&s.cs[0]>0);
 function kernel(W,r,book=books[r<2?r:r<14?2:3],maxQ=6){
 const i=r<2?r:r<14?2:3,D=depth[i],N=2**D,last=r===14,early=r<2,R=book.reduce((a,x)=>a+x[1],0);
 let groups=new Map(),sib=Array.from({length:D},(_,j)=>{let m=0;for(let x=1;x<N;x++)if((x>>(D-j))===0&&(x>>(D-j-1))!==0)m|=1<<x;return m});
 const meet=(t,v,x)=>{let e=0;for(let j=0;j<(last?3:D);j++){let agr=(x>>Math.max(0,D-j))===0,sub=(x>>Math.max(0,D-j-1))===0;if((agr&&(!sub||t[j]<=v[j]))||(last&&j===2&&t[2]===0&&(x>>1)===0&&v[1]===14))e|=1<<j}return e};
 const parity=x=>{let p=0;while(x){p^=1;x&=x-1}return p};
 for(const [t,tw] of book){
 let allow=Array.from({length:1<<(last?3:D)},(_,E)=>Array.from({length:N},(_,x)=>book.reduce((a,[v,w])=>a+((meet(t,v,x)&E)?0:w),0)));
 function add(T,E,sgn){
 let lin=Array(16).fill(0);for(let c=0;c<4;c++)for(let x=0;x<N;x++){if(!last&&c<=1&&(T&(1<<x)))continue;let n=last?0:nt(W,r,c,x);lin[c*4+n]+=c===0?allow[E][x]:R}
 let k=lin.join(",");groups.set(k,(groups.get(k)||0)+sgn*tw)
 }
 if(last){for(let E=0;E<8;E++)add(0,E,parity(E)?-1:1)}
 else{let end=early?256:1<<N;for(let T=0;T<end;T+=2){let E=0;for(let j=early?1:0;j<D;j++)if(T&sib[j])E|=1<<j;let sign=parity(T)?-1:1;add(T,E,sign);if(early)add(T,E|1,-sign)}}
 }
 let out=new Map(pos.filter(s=>s.q<=maxQ).map(s=>[s.k,new Map()])),nonzero=0,ops=0;
 for(const [key,a] of groups){if(!a)continue;nonzero++;let l=key.split(",").map(BigInt),cache=new Map([[0,new Map([[0,1n]])]]),A=BigInt(a);
 function get(s){let p=cache.get(s);if(p)return p;let j=0;while(((s>>(3*j))&7)===0)j++;p=new Map();for(const [k,v] of get(s-bit[j]))for(let c=0;c<4;c++){let w=l[4*j+c];if(w){let n=k+bit[c];p.set(n,(p.get(n)||0n)+v*w);ops++}}cache.set(s,p);return p}
 for(const [k,row] of out){for(const [n,v] of get(k))row.set(n,(row.get(n)||0n)+A*v)}
 }
 for(const [k,row] of out){let q=states.find(s=>s.k===k).q,sum=0n;for(const [n,v] of row){if(v<0n)throw Error("negative");if(v===0n)row.delete(n);sum+=v}if(sum>BigInt(R)*BigInt(N*R)**BigInt(q))throw Error("mass")}
 return {out,groups:groups.size,nonzero,ops,meet,sib,R,N,last}
 }
 function lg(n){let s=n.toString(2);return s.length-1+Math.log2(Number("0b"+s.slice(0,53))/2**(Math.min(53,s.length)-1))}

 const widths=[256,512], d=r=>r<2?4:3;
 const mw=(a,r)=>a[r]||512;
 const cl=(a,r,o)=>!mod(o,mw(a,r))?0:!mod(o,mw(a,r+1)/2**d(r))?1:!mod(o,mw(a,r+2)/2**(d(r)+d(r+1)))?2:3;
 const vn=(a,r,c,x)=>x===0?[0,0,1,2][c]:x%(mw(a,r+3)/2**(d(r+1)+d(r+2)))===0?2:3;
 let checks=0;
 for(const r of [0,1,2,13])for(let m=0;m<16;m++){
  let a=[];for(let j=0;j<4;j++)a[r+j]=widths[(m>>j)&1];
  let W=a[r],N=2**d(r);
  for(let o=0;o<W;o++)for(let l=0;l<N;l++)for(let x=0;x<N;x++){
   if(cl(a,r+1,o*N+x-l)!==vn(a,r,cl(a,r,o),x^l))throw Error("variable transition "+[r,m,o,l,x]);checks++;
  }
 }
 // The transition kernels depend only on the next-round low modulus (W[r+3]).
 // Their classes already encode current-owner equality and next-owner sibling group.
 const ks={};let stats=[];
 for(const W of widths)for(const r of [0,1,2,14]){
  let k=kernel(W,r);ks[W+":"+r]=k;stats.push({W,r,groups:k.groups,nonzero:k.nonzero,ops:k.ops});
 }
 function K(a,r){return ks[mw(a,r+3)+":"+(r<2?r:r<14?2:14)]}
 function init(U,a,q){
  let f=[0,0,0,0];for(let i=0;i<U;i++)f[cl(a,0,i)]++;
  let p=new Map([[0,1n]]);for(let j=0;j<q;j++){let z=new Map();for(const [k,v] of p)for(let c=0;c<4;c++)if(f[c]){let n=k+bit[c];z.set(n,(z.get(n)||0n)+v*BigInt(f[c]))}p=z}return p
 }
 let dpops=0;
 function step(k,F,q){let z=new Map();for(const s of pos.filter(s=>s.q===q)){
  let v=0n;for(const [b,w] of k.out.get(s.k)||[]){v+=w*(F.get(b)||0n);dpops++}if(v)z.set(s.k,v)
 }return z}
 function finish(a,q){
  let F=new Map([[q,1n]]);
  for(let r=14;r>=0;r--)F=step(K(a,r),F,q);
  return F
 }
 function num(U,a,q,F=finish(a,q)){let n=0n;for(const [k,v] of init(U,a,q))n+=v*(F.get(k)||0n);return n}
 function denom(U,q){let D=BigInt(U)**BigInt(q);for(let r=0;r<15;r++)D*=255n*BigInt(2**(r===14?2:d(r))*255)**BigInt(q);return D}
 function sched(mask){let a=Array(15).fill(512);for(let r=1;r<15;r++)if(mask&(1<<(r-1)))a[r]=256;return a}
 function fs(U,a){let n=U,f=U-2+255*U;for(let r=1;r<15;r++){n=Math.min(n*2**d(r-1),a[r]);f+=n*(r===1?190:r===14?154:110)}return f}
 const baseA=sched(0), fullA=sched(16383);
 const allBase=[16,32,64], baseN=Object.fromEntries(allBase.map(U=>[U,num(U,baseA,2)]));
 // Reuse exact backward values for the same W3..W14 suffix.
 const memo=new Map(); let profiles=0;const front=new Map(), selected=new Set([0,16383]);
 function better(x,y){return x.n*y.ud<y.n*x.ud}
 for(let mask=0;mask<16384;mask++){
  let a=sched(mask),key=mask>>2,F=memo.get(key);if(!F){F=finish(a,2);memo.set(key,F)}
  for(let base of allBase)for(let U of [base,base/2]){
   let n=num(U,a,2,F),ud=BigInt(U)**2n,refund=fs(base,baseA)-fs(U,a),k=[base,U,refund].join(","),v={base,U,mask,refund,n,ud};profiles++;
   if(!front.has(k)||better(v,front.get(k)))front.set(k,v)
  }
 }
 // Pareto exact rational q2 objective: minimum direct coverage per construction refund.
 let pareto=[];
 for(let base of allBase)for(let U of [base,base/2]){
  let rows=[...front.values()].filter(v=>v.base===base&&v.U===U).sort((a,b)=>b.refund-a.refund),best=null;
  for(let v of rows)if(!best||better(v,best)){best=v;pareto.push(v);selected.add(v.mask)}
 }
 for(let r=1;r<15;r++){selected.add(1<<(r-1));selected.add(16383^(1<<(r-1)))}
 // Evaluate all q2 Pareto masks and one-round perturbations exactly at q3..6.
 let multi=[];
 for(const mask of [...selected].sort((a,b)=>a-b)){
  let a=sched(mask);
  for(let q=2;q<=6;q++){
   let F=finish(a,q);
   for(let base of allBase)for(let U of [base,base/2]){
    let n=num(U,a,q,F),D=denom(U,q);
    multi.push({mask,base,U,q,refund:fs(base,baseA)-fs(U,a),n:n.toString(),log2:lg(n)-lg(D)})
   }
  }
 }
 const anchors=[];
 for(let base of allBase)for(let q=2;q<=6;q++)for(let mask of [0,16383]){
  let U=mask?base/2:base,a=sched(mask); // W0 may also halve; no effect for U<=64.
  let n=num(U,a,q);anchors.push({base,U,q,mask,n:n.toString(),den:denom(U,q).toString()})
 }
 return {checks,stats,profiles,dpops,suffixes:memo.size,selected:[...selected].sort((a,b)=>a-b),pareto:pareto.map(v=>({...v,n:v.n.toString(),ud:v.ud.toString(),log2ratio:lg(v.n)-lg(baseN[v.base])+2*Math.log2(v.base/v.U)})),multi,anchors};
}

const fs=require('fs'); console.log(JSON.stringify(screen(fs.readFileSync(process.argv[2],'utf8')),null,2));
