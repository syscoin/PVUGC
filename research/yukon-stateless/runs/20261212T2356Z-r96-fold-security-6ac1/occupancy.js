// R96 nonuniform first-closure occupancy. Exact counts, not an adaptive security proof.
const selected=[{"name":"reference","width":[512,512,512,512,512,512,512,512,512,512,512,512]},{"name":"R95","width":[368,368,368,368,368,368,368,368,368,368,368,368]},{"name":"margin-192","width":[192,384,384,384,384,384,384,384,384,384,384,384]},{"name":"margin-256","width":[256,376,376,376,376,376,376,376,376,384,384,384]},{"name":"margin-320","width":[320,368,368,368,368,368,376,376,376,376,376,376]}];
function run(){
 const C=Array.from({length:33},(_,n)=>Array.from({length:n+1},(_,k)=>{let v=1n;for(let j=1;j<=k;j++)v=v*BigInt(n-j+1)/BigInt(j);return v}));
 const choose=(n,k)=>k<0||k>n?0n:C[n][k],fact=n=>{let v=1n;for(let i=2;i<=n;i++)v*=BigInt(i);return v},ratio=(a,b)=>Number(a*10n**12n/b)/1e12;
 const log=n=>{let s=n.toString(2);return s.length-1+Math.log2(parseInt(s.slice(0,53),2)/2**(Math.min(53,s.length)-1))};
 const gcd=(a,b)=>{while(b){let t=a%b;a=b;b=t}return a},add=(a,b)=>{let n=a[0]*b[1]+b[0]*a[1],d=a[1]*b[1],g=gcd(n,d);return [n/g,d/g]};
 function masses(U,width,d=null){let W=[U,Math.min(U*16,512),...width,512],mass=Array(U).fill(1n),den=BigInt(U),out=[];
  for(let r=0;r<14;r++){let A=r<2?16:8,G=W[r+1]/A,g=Array(G).fill(0n);
   for(let o=0;o<mass.length;o++)g[d!==null&&r>=2&&r<=12?(Math.floor(o/8)+d*(o%8))%G:o%G]+=mass[o];
   mass=Array.from({length:W[r+1]},(_,x)=>g[Math.floor(x/A)]);den*=BigInt(A);
   if(mass.reduce((a,b)=>a+b,0n)!==den)throw Error("mass");out.push({A,g,den,W:W[r+1]})
  }return out
 }
 function bound(x,q){let {A,g,den}=x;if(q<A)return [0n,1n];let n=choose(q,A)*fact(A)*g.reduce((s,m)=>s+m**BigInt(A),0n),d=den**BigInt(A);return [n<d?n:d,d]}
 function union(ms,q){let d=2n**BigInt(52*q),n=0n;for(let x of ms){let [a,b]=bound(x,q);if(d%b)throw Error("den");n+=a*(d/b)}return [n,d]}
 function exact(x,q){let {A,g,den}=x;if(q<A)return [0n,den**BigInt(q)];let dp=Array(q+1).fill(0n);dp[0]=1n;
  const bad=Array.from({length:q+1},(_,k)=>{if(k<A)return BigInt(A)**BigInt(k);let z=0n;for(let j=1;j<=A;j++){let v=choose(A,j)*BigInt(A-j)**BigInt(k);z+=j%2?v:-v}return z});
  for(let m of g){let co=bad.map((v,k)=>v*m**BigInt(k)),next=Array(q+1).fill(0n);for(let k=0;k<=q;k++)for(let j=0;j<=k;j++)next[k]+=choose(k,j)*dp[k-j]*co[j];dp=next}
  return [den**BigInt(q)-dp[q],den**BigInt(q)]
 }
 let tests=0;
 for(let [A,g] of [[2,[1n,2n]],[2,[3n,1n,2n]],[3,[1n,2n]]])for(let q=0;q<=5;q++){
  let p=g.flatMap(x=>Array(A).fill(x)),den=p.reduce((a,b)=>a+b,0n),n=0n;
  function dfs(k,mask,w){if(k===q){for(let i=0;i<p.length;i+=A){let m=((1<<A)-1)<<i;if((mask&m)===m){n+=w;break}}return}for(let i=0;i<p.length;i++)dfs(k+1,mask|1<<i,w*p[i])}dfs(0,0,1n);
  let [e,d]=exact({A,g,den},q);if(e!==n||d!==den**BigInt(q))throw Error("brute");tests++;
 }
 const U=[16,32,64],base=U.map(u=>masses(u,selected[0].width));let strides=[];
 for(let d of [null,...Array.from({length:46},(_,i)=>i)]){let vals=U.map((u,i)=>ratio(union(masses(u,Array(12).fill(368),d),8)[0],union(base[i],8)[0]));strides.push({d,vals,max:Math.max(...vals)})}
 strides.sort((a,b)=>a.max-b.max);let best=strides.find(x=>x.d!==null);
 let configs=[...selected,{name:"best-nonmodular-stride",width:Array(12).fill(368),d:best.d}],rows=[],profiles=0;
 for(let p of configs)for(let i=0;i<U.length;i++){let ms=masses(U[i],p.width,p.d),B=base[i],grid=[];
  let floor=ms.filter(x=>x.A===8).reduce((z,x)=>add(z,[fact(8),8n*BigInt(x.W)**7n]),[0n,1n]);
  let [u,v]=union(ms,8);if(u*floor[1]<v*floor[0])throw Error("Jensen floor");
  for(let q of [8,12,16,24,32]){let d=2n**BigInt(52*q),n=0n,b=0n,cap=0n;
   for(let r=0;r<14;r++){let [x,y]=exact(ms[r],q),[xx,yy]=exact(B[r],q),[bn,bd]=bound(ms[r],q);n+=x*(d/y);b+=xx*(d/yy);cap+=bn*(d/bd);if(x*bd>bn*y)throw Error("bound");profiles++}
   grid.push({q,ratioToBase:ratio(n,b),log2Union:log(n)-log(d),subsetBoundRatio:ratio(cap,n),numerator:String(n),denominatorBits:52*q})
  }rows.push({name:p.name,U:U[i],jensenRatio:ratio(u*floor[1],v*floor[0]),grid})
 }
 return {tests,profiles,strides,rows,scope:"Exact one-round occupancy, union upper bounds across rounds, q8 Jensen lower bound on that sum. No adaptive security or executable proof."}
}
console.log(JSON.stringify(run(),null,2));