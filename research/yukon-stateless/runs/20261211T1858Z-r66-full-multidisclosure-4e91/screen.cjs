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
 let profiles=[],stats=[],tests=0;
 // Independent brute-force tiny weighted books, all q2 states and selected q3 states.
 for(let W of [256,512])for(let r of [0,1,2,14]){
 let i=r<2?r:r<14?2:3,book=books[i].slice(0,2),k=kernel(W,r,book,3),pool=[];for(let x=0;x<k.N;x++)for(const [v,w] of book)pool.push([x,v,BigInt(w)]);
 for(const s of pos.filter(s=>s.q===2||s.q===3&&s.cs[0]===1&&s.cs[1]===1&&s.cs[2]===1)){
 let cs=s.cs.flatMap((n,c)=>Array(n).fill(c)),out=new Map();
 for(const [t,tw] of book){function go(j,E,L,n,v){if(j===cs.length){if(k.last?E===7:k.sib.every((z,i)=>(E&(1<<i))||(L&z)===z))out.set(n,(out.get(n)||0n)+v);return}let c=cs[j];for(const [x,w,m] of pool)go(j+1,E|(c===0?k.meet(t,w,x):0),L|(c<=1?1<<x:0),n+bit[k.last?0:nt(W,r,c,x)],v*m)}go(0,0,0,0,BigInt(tw))}
 let got=k.out.get(s.k);if(got.size!==out.size||[...out].some(([n,v])=>got.get(n)!==v))throw Error("brute "+[W,r,s.k]);tests++
 }
 }
 for(const W of [256,512]){
 let ks=[0,1,2,14].map(r=>kernel(W,r));stats.push({W,kernels:ks.map(({groups,nonzero,ops})=>({groups,nonzero,ops}))});
 for(const base of [16,32,64])for(let q=2;q<=6;q++){
 let U=W===256?base/2:base,freq=[0,0,0,0];for(let x=0;x<U;x++)freq[cls(W,0,x)]++;
 let p=new Map([[0,1n]]),den=BigInt(U)**BigInt(q);for(let j=0;j<q;j++){let z=new Map();for(const [k,v] of p)for(let c=0;c<4;c++)if(freq[c]){let n=k+bit[c];z.set(n,(z.get(n)||0n)+v*BigInt(freq[c]))}p=z}
 let hist=[];for(let r=0;r<15;r++){let k=ks[r<2?r:r<14?2:3],z=new Map();for(const [a,v] of p)for(const [b,w] of k.out.get(a)||[]){z.set(b,(z.get(b)||0n)+v*w)}p=z;den*=255n*BigInt(k.N*255)**BigInt(q);let n=[...p.values()].reduce((x,y)=>x+y,0n);hist.push({r,n:n.toString(),den:den.toString(),log2:lg(n)-lg(den)})}
 profiles.push({W,U,base,q,hist});
 }
 }
 return {tests,stats,profiles,bookSizes:books.map(b=>b.length)}
}
const fs=require('fs'); console.log(JSON.stringify(screen(fs.readFileSync(process.argv[2],'utf8')),null,2));
