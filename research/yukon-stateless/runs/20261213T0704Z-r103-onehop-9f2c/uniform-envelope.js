function envelope(){
 const assert=(c,m)=>{if(!c)throw Error(m)},sum=a=>a.reduce((x,y)=>x+y,0n),C=(n,k)=>{let a=1n;for(let i=1;i<=k;i++)a=a*BigInt(n-i+1)/BigInt(i);return a};
 const log=n=>n===0n?null:Math.log2(Number(n>>BigInt(Math.max(0,n.toString(2).length-50))))+Math.max(0,n.toString(2).length-50);
 // b: mass of eligible paths outside target child block; f: forbidden v mass;
 // o: directly opened target-owner mass excluding v. All three disjoint.
 function joint(M,b,f,o,c,q){let n=0n;for(let k=0;k<=c;k++){
   let z=BigInt(c)*(M-f-b)+BigInt(k)*b;
   let v=C(c,k)*(z**BigInt(q)-(z-BigInt(c)*o)**BigInt(q));n+=(c-k)%2?-v:v;
 }return n}
 let tiny=0;
 for(let c of [2,3])for(let M of [5n,7n])for(let b=0n;b<=2n;b++)for(let f=0n;f<=1n;f++)for(let o=0n;o<=1n;o++)for(let q=1;q<=4;q++){
  let n=0n;function go(i,mask,hit,m){if(i===q){if(mask===(1<<c)-1&&hit)n+=m;return}
   let z=M-b-f-o;if(z)go(i+1,mask,hit,m*z*BigInt(c));if(o)go(i+1,mask,true,m*o*BigInt(c));for(let k=0;k<c;k++)if(b)go(i+1,mask|1<<k,hit,m*b);
  }go(0,0,false,1n);assert(n===joint(M,b,f,o,c,q),"literal");tiny++;
 }
 let profiles=[],checks=0,cacheMisses=0;
 for(let U of [16,32,64])for(let width of [512,368]){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],p=Array(U).fill(1n);
  let rows=[];
  for(let r=0;r<A.length;r++){
   const a=A[r],G=W[r+1]/a, n=Array(W[r+1]).fill(0n);
   for(let o=0;o<p.length;o++)for(let y=0;y<a;y++)n[(a*o+y)%W[r+1]]+=p[o];
   if(r+1<A.length&&A[r+1]===8){
    const c=A[r+1],H=W[r+2]/c,M=sum(n),mass=Array(H).fill(0n);assert(H>=a,"spacing");
    for(let v=0;v<n.length;v++)mass[v%H]+=n[v];
    let best=Array(7).fill(0n),args=Array(7).fill(null),cache=new Map();
    for(let t=0;t<p.length;t++){
     const g=t%G,o=p[t]*BigInt(a-1);let ns=Array(7).fill(0n);
     for(let y=0;y<a;y++){
      const v=a*g+y,f=n[v],b=mass[v%H]-f;
      assert(b>=0n&&b+f+o<=M,"disjoint");
      const key=[b,f,o].join(",");let vals=cache.get(key);
      if(!vals){vals=Array.from({length:7},(_,j)=>joint(M,b,f,o,c,j+8));cache.set(key,vals);cacheMisses++;}
      vals.forEach((v,j)=>{assert(v>=0n,"positive");ns[j]+=v});checks++;
     }
     for(let j=0;j<7;j++)if(ns[j]>best[j]){best[j]=ns[j];args[j]=t}
    }
    let vals=best.map((v,j)=>{let den=(M*BigInt(c))**BigInt(j+8);assert(v<=den,"union");return {q:j+8,numerator:String(v),denominator:String(den),owner:args[j],log2:v?log(v)-log(den):null}});
    rows.push({r,a,H,vals});
   }p=n;
  }profiles.push({U,width,rows});
 }
 // Heterogeneous conditioned bridge: each disclosure has its own mask and eligibility law.
 // Product of linear factors replaces powers. Independent small literal check.
 let heterogeneous=0;
 for(let c of [2,3])for(let q of [1,2,3,4])for(let seed=0;seed<5;seed++){
  let a=Array.from({length:q},(_,i)=>BigInt(5+(seed+i)%3)),b=a.map((_,i)=>BigInt((i+seed)%4));
  let n=0n;
  for(let k=0;k<=c;k++){let v=C(c,k)*a.reduce((v,x,i)=>v*(BigInt(c)*(x-b[i])+BigInt(k)*b[i]),1n);n+=(c-k)%2?-v:v}
  let exact=0n;function go(i,mask,w){if(i===q){if(mask===(1<<c)-1)exact+=w;return}
    go(i+1,mask,w*BigInt(c)*(a[i]-b[i]));for(let j=0;j<c;j++)go(i+1,mask|1<<j,w*b[i]);
  }go(0,0,1n);assert(n===exact,"heterogeneous");heterogeneous++;
 }
 return {scope:"Uniform over target owner, word, leaf for relaxed local correction event, iid unconditional owner marginals. Not conditioned on full paths. Exact heterogeneous coupon identity checked separately.",tiny,heterogeneous,checks,cacheMisses,profiles};
}
console.log(JSON.stringify(envelope(),null,2));
