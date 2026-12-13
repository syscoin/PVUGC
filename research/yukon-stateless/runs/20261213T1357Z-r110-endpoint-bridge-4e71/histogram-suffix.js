function experiment(){
 const assert=(x,m)=>{if(!x)throw Error(m)};
 const choose=(n,k)=>{let x=1n;for(let j=1;j<=k;j++)x=x*BigInt(n-j+1)/BigInt(j);return x};
 // Tiny middle-book graph with 2 leaves and 2 groups (4 owners).
 // Word 0 has weight 1, word 1 has weight 2.
 const A=2,G=2,W=4,M=3n,step=(o,d)=>2*(o%2)+d;
 const dm=c=>c.reduce((s,n,o)=>n?s|1<<o:s,0);
 function infer(d,K){for(let o=0;o<W;o++){let g=o%2;if((K&(3<<(2*g)))===(3<<(2*g)))d|=1<<o}return d}
 function stage(t,x,i,c,h,K){
  if(!(infer(dm(c),K)&1<<t)||!(K&1<<step(t,x)))return 0n;
  let q=c.reduce((s,n)=>s+n,0);
  // If the sibling leaf is known, the only coordinate is recovered.
  if(K&1<<step(t,x^1))return M**BigInt(q);
  // Otherwise a directly open target owner with opposite digit yields coordinate,
  // or an equal digit with word >= target word.
  if(!c[t])return 0n;
  let same=x===0?h[t]:c[t]-h[t],opp=c[t]-same;
  if(opp)return M**BigInt(q);
  return M**BigInt(q)-BigInt(i===0?0:1)**BigInt(same)*M**BigInt(q-same);
 }
 let allocations=0,cacheStates=0;
 function solve(q,targets,R){
  const memo=new Map();
  function f(r,c){
   let key=r+":"+c.join(",");if(memo.has(key))return memo.get(key);
   let res=new Map();
   if(r===R){res.set(dm(c),1n);memo.set(key,res);return res}
   let h=Array(W).fill(0),nc=Array(W).fill(0);
   function go(o,mult){
    if(o===W){
     allocations++;
     for(let [K,n] of f(r+1,nc)){
      const [t,x,i]=targets[r];let weight=stage(t,x,i,c,h,K);
      if(weight){let k=infer(dm(c),K);res.set(k,(res.get(k)||0n)+n*weight*mult)}
     }return
    }
    for(let k=0;k<=c[o];k++){
     h[o]=k;let a=step(o,0),b=step(o,1);
     nc[a]+=k;nc[b]+=c[o]-k;go(o+1,mult*choose(c[o],k));nc[a]-=k;nc[b]-=c[o]-k;
    }
   }go(0,1n);memo.set(key,res);return res;
  }
  let result=0n,initial=Array(W).fill(0);
  function starts(o,left,mult){
   if(o===W-1){initial[o]=left;for(let n of f(0,initial).values())result+=mult*n;return}
   for(let j=0;j<=left;j++){initial[o]=j;starts(o+1,left-j,mult*choose(left,j))}
  }starts(0,q,1n);cacheStates+=memo.size;return result;
 }
 // Independent labelled full-path enumeration, direct backward closure and word counting.
 let literalPaths=0;
 function literal(q,targets,R){
  let o=Array(q).fill(0),os=[],ds=[],ans=0n;
  function counts(v){let d=0;for(let x of v)d|=1<<x;return d}
  function final(){
   literalPaths++;
   let K=counts(os[R]),weight=1n;
   for(let r=R-1;r>=0;r--){
    let [t,x,i]=targets[r],D=counts(os[r]),g=t%2;
    let known=D;
    for(let j=0;j<W;j++){let p=2*(j%2);if((K&1<<p)&&(K&1<<(p+1)))known|=1<<j}
    if(!(known&1<<t)||!(K&1<<step(t,x)))return;
    let n=0n;
    for(let w=0;w<2**q;w++){
     let ok=Boolean(K&1<<step(t,x^1)),m=1n;
     for(let h=0;h<q;h++){let v=w>>h&1;m*=BigInt(v+1);if(os[r][h]===t&&(ds[r][h]!==x||v>=i))ok=true}
     if(ok)n+=m;
    }
    weight*=n;if(!weight)return;K=known;
   }ans+=weight;
  }
  function walk(r,v){
   os[r]=v;if(r===R){final();return}
   for(let d=0;d<2**q;d++){let z=Array.from({length:q},(_,h)=>d>>h&1);ds[r]=z;walk(r+1,v.map((p,h)=>step(p,z[h])))}
  }
  function start(h){if(h===q){walk(0,o.slice());return}for(let v=0;v<W;v++){o[h]=v;start(h+1)}}start(0);return ans;
 }
 let rows=[];
 for(let q=1;q<=3;q++)for(let R of [2,3])for(let p=0;p<8;p++){
  let t=p%4,targets=[];for(let r=0;r<R;r++){let x=(p>>r)&1,i=(p>>(2-r%3))&1;targets.push([t,x,i]);t=step(t,x)}
  let n=solve(q,targets,R),b=literal(q,targets,R);assert(n===b,"full path mismatch");
  rows.push({q,R,targets,numerator:String(n),denominator:String(BigInt(W)**BigInt(q)*(BigInt(A)*M)**BigInt(q*R))});
 }
 return {scope:"Exact histogram and suffix-known-state DP for tiny 2-leaf symbolic middle predicate only. All disclosed trajectories iid; not actual full R95 geometry or terminal book, no adaptive theorem.",rows,allocations,cacheStates,literalPaths};
}
console.log(JSON.stringify(experiment(),null,2));