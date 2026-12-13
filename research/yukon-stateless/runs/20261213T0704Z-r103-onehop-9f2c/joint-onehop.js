const weights=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
function jointExperiment(wt){
 const assert=(c,m)=>{if(!c)throw Error(m)}, sum=a=>a.reduce((x,y)=>x+y,0n), C=(n,k)=>{let a=1n;for(let i=1;i<=k;i++)a=a*BigInt(n-i+1)/BigInt(i);return a};
 const log=(n)=>n===0n?null:Math.log2(Number(n>>BigInt(Math.max(0,n.toString(2).length-50))))+Math.max(0,n.toString(2).length-50);
 function ratio(x,y){return y?Number(x*10n**15n/y)/1e15:null}
 function zeta(a, inverse=false){let v=a.slice();for(let k=1;k<v.length;k*=2)for(let i=0;i<v.length;i++)if(i&k)v[i]+=inverse?-v[i^k]:v[i^k];return v}
 // Weighted distribution over union masks, plus "all downstream coupons" if B is given.
 // A = base weights of each mask; B = subset eligible for a uniform coupon in 0..c-1.
 function direct(A,c,q){return zeta(zeta(A).map(x=>(BigInt(c)*x)**BigInt(q)),true)}
 function full(A,B,c,q){let a=zeta(A),b=zeta(B);return zeta(a.map((x,i)=>{let y=b[i],n=0n;for(let k=0;k<=c;k++){let t=C(c,k)*(BigInt(c)*(x-y)+BigInt(k)*y)**BigInt(q);n+=(c-k)%2?-t:t}return n}),true)}
 let tiny=0;
 // Independent literal enumeration: per draw integer masks and downstream coupon or none.
 for(let a of [2,3])for(let c of [2,3])for(let q of [1,2,3,4]){
  let N=1<<a,A=Array.from({length:N},(_,i)=>BigInt((i*7+3)%5)),B=A.map((x,i)=>x?BigInt(i%Number(x+1n)):0n);
  let D=Array(N).fill(0n),F=Array(N).fill(0n);
  function rec(t,m,k,w){if(t===q){D[m]+=w;if(k===(1<<c)-1)F[m]+=w;return}
   for(let i=0;i<N;i++){if(A[i]>B[i])rec(t+1,m|i,k,w*BigInt(c)*(A[i]-B[i]));if(B[i])for(let j=0;j<c;j++)rec(t+1,m|i,k|1<<j,w*B[i])}
  }rec(0,0,0,1n);
  assert(direct(A,c,q).every((x,i)=>x===D[i]),"tiny direct");assert(full(A,B,c,q).every((x,i)=>x===F[i]),"tiny full");tiny++;
 }
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(let x of words(c.slice(1),e-i))a.push([i,...x]);return a}
 const Wds=words([8,8,6],9);assert(Wds.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"weights");
 const D=3,a=8,c=8,L=3,shift=D+1,N=1<<(shift+a),F=(1<<D)-1,owner=1<<D,all=(1<<a)-1;
 function mask(t,h,x,y){let pref=x===y?L:L-1-Math.floor(Math.log2(x^y)),m=0;for(let d=0;d<D;d++)if((d<pref&&t[d]<=h[d])||(d===pref&&pref<L))m|=1<<d;return m}
 function success(m,x,v=-1){let leaves=m>>shift,known=leaves|(v<0?0:1<<v),w=m&F;
  // The directly-opened owner gate used in R102, or a fully directly covered child block.
  // Inferred target owners are counted only by a full direct block, as R102 proves for q<=14.
  if(!(m&owner)&&leaves!==all)return false;
  if(!(known&(1<<x)))return false;
  for(let d=0;d<L;d++){let size=1<<(L-d-1),lo=((x>>(L-d-1))^1)*size,block=((1<<size)-1)<<lo;if((known&block)===block)w|=1<<d}
  return w===F;
 }
 function distribution(U,width,r){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)];let p=Array(U).fill(1n);
  for(let j=0;j<r;j++){let n=Array(W[j+1]).fill(0n);for(let o=0;o<p.length;o++)for(let y=0;y<A[j];y++)n[(A[j]*o+y)%W[j+1]]+=p[o];p=n}
  return {W,A,p};
 }
 let rows=[], profiles=0, inversions=0;
 for(let width of [512,368])for(let r of [2,7,12]){
  const {W,p}=distribution(64,width,r),G=W[r+1]/a,H=W[r+2]/c;
  assert(H>=a,"spacing");
  // Two targets per layer: central vs extreme word; distinct owner residues.
  for(let [t,x,i] of [[0,0,23],[W[r]-1,7,0]]){
   const g=t%G, base=Array(N).fill(0n),eligible=Array.from({length:a},()=>Array(N).fill(0n));
   for(let o=0;o<p.length;o++)for(let y=0;y<a;y++){
    let child=a*(o%G)+y,leaf=o%G===g?1<<(shift+y):0;
    let hist=new Map();if(o===t){for(let j=0;j<wt.length;j++)if(wt[j]){let m=leaf|owner|mask(Wds[i],Wds[j],x,y);hist.set(m,(hist.get(m)||0n)+BigInt(wt[j]))}}else hist.set(leaf,255n);
    for(let [m,w] of hist){let v=p[o]*w;base[m]+=v;for(let k=0;k<a;k++)if(child%H===(a*g+k)%H)eligible[k][m]+=v}
   }
   assert(sum(base)===sum(p)*BigInt(a*255),"base mass");
   for(let q of [8,10,12,14]){
    let raw=direct(base,c,q),den=(sum(base)*BigInt(c))**BigInt(q),d=0n,extra=0n,per=[];
    assert(sum(raw)===den&&raw.every(n=>n>=0n),"raw distribution");
    for(let m=0;m<N;m++)if(success(m,x))d+=raw[m];
    for(let v=0;v<a;v++){
     let f=full(base,eligible[v],c,q),e=0n;inversions++;
     assert(f.every((n,m)=>n>=0n&&n<=raw[m]),"joint counts");
     for(let m=0;m<N;m++){
      // Distinct full downstream blocks are mutually exclusive for q<16;
      // count only genuinely new local successes after adding the inferred owner.
      if(!(m&(1<<(shift+v)))&&!success(m,x)&&success(m,x,v))e+=f[m];
     }
     extra+=e;per.push(String(e));
    }
    assert(d+extra<=den,"sum");rows.push({width,r,t,x,word:Wds[i],q,directNumerator:String(d),additionalNumerator:String(extra),denominator:String(den),directLog2:log(d)-log(den),additionalLog2:extra?log(extra)-log(den):null,relativeExtra:ratio(extra,d),perInferredOwner:per});profiles++;
   }
  }
 }
 return {scope:"Exact local two-layer iid disclosure probability with actual modular owner marginal and middle word weights. Includes one-hop inferred child, direct opened owner or directly full block. Not whole-path, adaptive SUF, or actual verifier proof.",tiny,profiles,inversions,rows};
}
console.log(JSON.stringify(jointExperiment(weights),null,2));
