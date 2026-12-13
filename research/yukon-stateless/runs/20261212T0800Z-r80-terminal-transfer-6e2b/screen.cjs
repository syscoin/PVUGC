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
 const lines=transfer.trim().split("\n"), E=BigInt(lines[0].split(" ")[1]),G=Array.from({length:100},()=>Array(16).fill(0n));
 for(let line of lines.slice(1)){let [_,a,b,...v]=line.split(" ");G[10*+a+ +b]=v.map(BigInt)}
 let uniform=Array.from({length:100},(_,i)=>BigInt(wt(Math.floor(i/10))*wt(i%10)));let uu=uniform;for(let i=0;i<3;i++)uu=mul(uu,ks[2].M);
 if(uu.reduce((a,b)=>a+b,0n)!==312265047295274518518266n)throw Error("old middle anchor");
 if(mul(uniform,G).reduce((a,b)=>a+b,0n)!==3508448825611681491n)throw Error("new middle anchor");checks+=2;
 const lg=n=>{let s=n.toString(2);return s.length-1+Math.log2(parseInt(s.slice(0,53),2)/2**(Math.min(53,s.length)-1))},dot=(a,b)=>a.reduce((s,x,i)=>s+x*b[i],0n);
 let profiles=[];
 for(let U of [16,32,64]){
  let start=Array.from({length:100},(_,i)=>{let a=Math.floor(i/10),b=i%10;return a<=Math.log2(U)&&b<=Math.log2(U)?BigInt(wt(a)*wt(b)):0n});
  let pre=[mul(mul(start,ks[0].M),ks[1].M)];for(let j=0;j<12;j++)pre.push(mul(pre[j],ks[2].M));
  let bn=mul(pre[12],ks[3].M)[0],bd=BigInt(U*U)*ks[0].den*ks[1].den*ks[2].den**12n*ks[3].den;
  let out=[];
  for(let p=0;p<10;p++){
   let z=mul(pre[p],G);for(let j=0;j<9-p;j++)z=mul(z,C);
   let n=dot(z,term),den=BigInt(U*U)*ks[0].den*ks[1].den*ks[2].den**9n*E*ks[3].den;
   let ratio=Number(n*bd)/Number(den*bn); // these products can exceed float exponent: use logs instead
   ratio=2**(lg(n)-lg(den)-lg(bn)+lg(bd));
   out.push({p,n:String(n),den:String(den),log2:lg(n)-lg(den),ratio,rankUpper:ratio*(80*834031/(4*255**3))**3});
  }
  profiles.push({U,baseNum:String(bn),baseDen:String(bd),baseLog2:lg(bn)-lg(bd),out});
 }
 return {checks,bookSizes:books.map(x=>x.length),profiles,limits:{old:Math.floor(4121*2757/5024),target:Math.floor(4121*2741/5024),cycles:200*2741},terminal:term.map(String)};
}
const fs=require('fs');console.log(JSON.stringify(run(fs.readFileSync(process.argv[2],'utf8'),fs.readFileSync(process.argv[3],'utf8')),null,2));
