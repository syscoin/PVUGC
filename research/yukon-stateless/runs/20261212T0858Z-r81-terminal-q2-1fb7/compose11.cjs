// R80 exact fine-state q2 composition. node screen.cjs CodeWBase.lean transfer.txt
function run(src,transfer){
 const caps=[[5,6,8,8],[6,7,7,4],[8,8,6],[9,12,19]], sums=[8,9,9,19], dep=[4,4,3,2];
 const books=caps.map((c,i)=>{let a=[];function rec(v,n){if(v.length===c.length){if(!n)a.push(v);return}for(let x=0;x<=Math.min(n,c[v.length]);x++)rec([...v,x],n-x)}rec([],sums[i]);let w=JSON.parse(src.match(new RegExp("def wt"+["0","1","M","14"][i]+" : List Nat := (\\[[^\\]]+\\])"))[1]);if(a.length!==w.length||w.reduce((x,y)=>x+y,0)!==255)throw Error("book");return a.map((v,j)=>[v,w[j]]).filter(x=>x[1])});
 const ct=x=>31-Math.clz32(x&-x), cl=t=>Math.ceil(t/3), wt=t=>t===0?1:2**(t-1);
 const step=(d,t,x)=>x===0?Math.max(0,t-d):9-ct(x);
 let checks=0;
 for(let d of [2,3,4,7])for(let o=0;o<512;o++)for(let x=0;x<2**d;x++){let t=o?9-ct(o):0;let v=((o<<d)^x)&511;let expect=v?9-ct(v):0;if(step(d,t,x)!==expect)throw Error("step");checks++}
 function mask(i,t,b,x){let d=dep[i],last=i===3,m=0;for(let j=0;j<(last?3:d);j++){let agree=(x>>Math.max(0,d-j))===0,sub=(x>>Math.max(0,d-j-1))===0;if((agree&&(!sub||t[j]<=b[j]))||(last&&j===2&&t[2]===0&&(x>>1)===0&&b[1]===caps[i][1]))m|=1<<j}return m}
 function kernel(i){
  let d=dep[i],N=1<<d,last=i===3,L=last?3:d,K=1<<L,F=K-1,book=books[i];
  let T=Array.from({length:N*N},()=>Array(K).fill(0)), A=Array.from({length:N},()=>Array(K).fill(0));
  for(const [t,w] of book){
   let P=Array.from({length:N},()=>Array(K).fill(0));for(let x=0;x<N;x++)for(const [b,z] of book)P[x][mask(i,t,b,x)]+=z;
   for(let x=0;x<N;x++)for(let m=0;m<K;m++)A[x][m]+=w*P[x][m]*255;
   for(let x=0;x<N;x++)for(let y=0;y<N;y++)for(let m=0;m<K;m++)if(P[x][m])for(let n=0;n<K;n++)if(P[y][n])T[x*N+y][m|n]+=w*P[x][m]*P[y][n];
  }
  for(let r of [...T,...A])if(r.reduce((a,b)=>a+b,0)!==255**3)throw Error("normalization");
  const sup=r=>Array.from({length:K},(_,m)=>r.reduce((s,w,n)=>s+((n&m)===m?w:0),0));
  T=T.map(sup);A=A.map(sup);
  let siblings=Array.from({length:d},(_,j)=>{let s=0;for(let x=1;x<N;x++)if((x>>(d-j))===0&&(x>>(d-j-1))!==0)s|=1<<x;return s});
  let M=Array.from({length:100},()=>Array(last?1:100).fill(0n));
  for(let a=0;a<10;a++)for(let b=0;b<10;b++)for(let x=0;x<N;x++)for(let y=0;y<N;y++){
   let u=step(d,a,x),v=step(d,b,y);
   if(last?(a!==0&&b!==0):(a&&b&&u&&v))continue;
   let leaves=(a<=d?1<<x:0)|(b<=d?1<<y:0),child=last?0:siblings.reduce((m,s,j)=>m|((leaves&s)===s?1<<j:0),0),need=F^child;
   let w=a===0?(b===0?T[x*N+y][need]:A[x][need]):b===0?A[y][need]:(need===0?255**3:0);
   if(w)M[10*a+b][last?0:10*u+v]+=BigInt(w);
  }
  // Independently enumerate actual word triples for selected route/owner cases.
  let cases=[[0,0,0,0],[0,1,0,N-1],[0,0,1,2],[0,9,N-1,0],[1,0,1,0],[0,0,N-1,N-1]];
  for(const [a,b,x,y] of cases){
   let leaves=(a<=d?1<<x:0)|(b<=d?1<<y:0), child=last?0:siblings.reduce((m,s,j)=>m|((leaves&s)===s?1<<j:0),0),need=F^child;
   let z=0;for(const [t,w] of book)for(const [p,wp] of book)for(const [q,wq] of book){
    // independent per-coordinate direct predicate (not mask())
    let ok=true;for(let j=0;j<L;j++)if(need&(1<<j)){
      let helps=(c,z,l)=>{if(c!==0)return false;let ag=Math.floor(l/2**Math.max(0,d-j))===0,sub=Math.floor(l/2**Math.max(0,d-j-1))===0;return (ag&&(!sub||t[j]<=z[j]))||(last&&j===2&&t[2]===0&&Math.floor(l/2)===0&&z[1]===caps[i][1])};
      if(!helps(a,p,x)&&!helps(b,q,y)){ok=false;break}
    }if(ok)z+=w*wp*wq;
   }
   let expect=a===0?(b===0?T[x*N+y][need]:A[x][need]):b===0?A[y][need]:(need===0?255**3:0);
   if(z!==expect)throw Error("brute "+[i,a,b,x,y,z,expect]);checks++;
  }
  return {M,den:BigInt(255**3*N*N)}
 }
 const ks=[0,1,2,3].map(kernel),mul=(v,m)=>m[0].map((_,j)=>v.reduce((s,x,i)=>s+x*m[i][j],0n));
 const C=Array(16).fill(null);
 for(let a=0;a<10;a++)for(let b=0;b<10;b++){let r=Array(16).fill(0n);for(let u=0;u<10;u++)for(let v=0;v<10;v++)r[4*cl(u)+cl(v)]+=ks[2].M[10*a+b][10*u+v];let i=4*cl(a)+cl(b);if(C[i]===null)C[i]=r;else if(C[i].some((x,j)=>x!==r[j]))throw Error("lump");checks++;}
 const term=Array(16).fill(null);for(let a=0;a<10;a++)for(let b=0;b<10;b++){let i=4*cl(a)+cl(b),v=ks[3].M[10*a+b][0];if(term[i]===null)term[i]=v;else if(term[i]!==v)throw Error("terminal lump");checks++}
 const lg=n=>{let s=n.toString(2);return s.length-1+Math.log2(parseInt(s.slice(0,53),2)/2**(Math.min(53,s.length)-1))},dot=(a,b)=>a.reduce((s,x,i)=>s+x*b[i],0n);
 let G=transfer.slice(0,2).map(str=>{let [header,...ls]=str.trim().split("\n");let h=header.split(" "),N=BigInt(h[3]),den=BigInt(h[5]),m=Array(100).fill(0n);if(den!==N**3n*512n**2n)throw Error("den");for(let l of ls){let [a,b,n]=l.split(" ");m[10*+a+ +b]=m[10*+b+ +a]=BigInt(n)}return {N,den,m,d:9,desc:"R80 profile "+h[1]}});
 for(let line of transfer[2].trim().split("\n")){let [g,c,s,N,den,...v]=line.split(" ").map(BigInt),d=11-Number(g),m=Array(100).fill(0n),i=0;for(let a=0;a<=1;a++)for(let b=a;b<=9;b++){m[10*a+b]=m[10*b+a]=v[i++]};if(i!==v.length||den!==N**3n*2n**BigInt(2*d))throw Error("multi denominator");G.push({N,den,m,d,desc:"guards="+g+" cap="+c+" sum="+s})}
 let out=[];
 for(let U of [16,32,64]){
  let start=Array.from({length:100},(_,i)=>{let a=Math.floor(i/10),b=i%10;return a<=Math.log2(U)&&b<=Math.log2(U)?BigInt(wt(a)*wt(b)):0n});
  let v=mul(mul(start,ks[0].M),ks[1].M);for(let i=0;i<9;i++)v=mul(v,ks[2].M);
  let old=v;for(let i=0;i<3;i++)old=mul(old,ks[2].M);let bn=mul(old,ks[3].M)[0],pd=BigInt(U*U)*ks[0].den*ks[1].den*ks[2].den**9n,bd=pd*ks[2].den**3n*ks[3].den;
  let res=G.map(({N,den,m,d,desc})=>{let n=dot(v,m),D=pd*den,slots=255n**4n*2n**BigInt(11-d),cap=(slots+N-1n)/N, inflation=Number(cap*N)/Number(slots);let rat=2**(lg(n)-lg(D)-lg(bn)+lg(bd));return {desc,N:String(N),num:String(n),den:String(D),log2:lg(n)-lg(D),ratio:rat,rankUpper:rat*inflation**3,rankMax:String(cap),inflation};});
  out.push({U,oldNum:String(bn),oldDen:String(bd),oldLog2:lg(bn)-lg(bd),res});
 }
 return {checks,bookSizes:books.map(x=>x.length),out};
}
const fs=require('fs');console.log(JSON.stringify(run(fs.readFileSync(process.argv[2],'utf8'),process.argv.slice(3).map(p=>fs.readFileSync(p,'utf8'))),null,2));
