function experiment(){
 const SCALE=2**30;
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(const v of words(c.slice(1),e-x))a.push([x,...v]);return a}
 function hist(book){const n=book.length,d=book[0].length,M=1<<d;return book.map(i=>{const h=Array.from({length:d+1},()=>new Uint16Array(M));for(const j of book){let m=0;for(let k=0;k<d;k++)if(j[k]>=i[k])m|=1<<k;for(let k=0;k<d;k++)h[k][(m&((1<<k)-1))|(1<<k)]++;h[d][m]++}return h})}
 function floorDiv(a,b){if(!Number.isSafeInteger(a)||a<0)throw Error("not exact");return (a-a%b)/b}
 function minDot(values,cap,W){let left=W,s=0;const ix=values.map((_,i)=>i).sort((a,b)=>values[a]-values[b]||a-b);for(let i of ix){const t=Math.min(left,cap);s+=t*values[i];left-=t;if(!left)break}if(left)throw Error("mass");return s}
 function perTarget(h,cap,W,Q){const d=h.length-1,M=1<<d,F=M-1,D=M*W;let f=new Float64Array(M);f[F]=SCALE;let out=[];let ix=Array.from({length:M},(_,i)=>i);
  for(let q=1;q<=Q;q++){let g=new Float64Array(M);g[F]=SCALE;for(let s=0;s<F;s++){let order=ix.slice().sort((a,b)=>f[s|a]-f[s|b]||a-b),num=0;for(let k=0;k<=d;k++){let left=W,v=0;for(const m of order){let t=Math.min(left,h[k][m]*cap);if(t){v+=t*f[s|m];left-=t;if(!left)break}}if(left)throw Error("empty pool");num+=v*(k===d?1:1<<(d-k-1))}g[s]=floorDiv(num,D)}f=g;out.push(f[0])}
  return out
 }
 function bound(h,cap,W,Q){let v=h.map(x=>perTarget(x,cap,W,Q));return Array.from({length:Q},(_,j)=>{let numerator=minDot(v.map(x=>x[j]),cap,W);return {n:String(numerator),d:String(W*SCALE),p:numerator/(W*SCALE)}})}
 // Exhaustive independent draws with all route-specific admissible integer weights in tiny books.
 function brute(book,W,cap,Q){let d=book[0].length,M=1<<d,n=book.length,ws=[];function gen(a,left){if(a.length===n){if(!left)ws.push(a);return}for(let x=0;x<=Math.min(cap,left);x++)gen([...a,x],left-x)}gen([],W);let lb=bound(hist(book),cap,W,Q),checks=0,min=Array(Q).fill(1),D=M*W;
 function walk(routes){if(routes.length<M){for(const w of ws)walk([...routes,w]);return}
  let sums=Array(Q).fill(0);
  for(let a=0;a<M;a++)for(let i=0;i<n;i++)if(routes[a][i]){let counts=Array(M).fill(0);for(let b=0;b<M;b++)for(let j=0;j<n;j++){let m=0,k=0;while(k<d&&((a^b)&(1<<k))===0){if(book[j][k]>=book[i][k])m|=1<<k;k++}if(k<d)m|=1<<k;counts[m]+=routes[b][j]}
   let v=Array(M).fill(0);v[0]=1;for(let q=0;q<Q;q++){let z=Array(M).fill(0);for(let s=0;s<M;s++)for(let m=0;m<M;m++)z[s|m]+=v[s]*counts[m];v=z;sums[q]+=routes[a][i]*v[M-1]}
  }for(let q=0;q<Q;q++){const p=sums[q]/D**(q+2-1); // q=0 means one disclosure and one target -> D^2
    const correct=sums[q]/D**(q+2);if(correct+1e-15<lb[q].p)throw Error("invalid lower bound");min[q]=Math.min(min[q],correct);checks++}
 }walk([]);return {n,d,W,cap,Q,checks,lb,min}}
 const tiny=[];for(let W of [1,2,3,4])for(let cap of [1,2,3])if(W<=2*cap)tiny.push(brute(words([1,1],1),W,cap,3));
 const book=words([7,7,7,7,7],15),h=hist(book),W=65025,Q=6;
 const old=[0.00007643513474322493,0.0026108335863510588,0.008294732078905928,0.01635109247074151,0.026297840924071732,0.03781472263873567];
 const profiles=[];for(let cap of [30,33,34,36,40]){let v=bound(h,cap,W,Q);profiles.push({cap,deficit:cap*book.length-W,coverage:v,ratios:v.map((x,i)=>x.p/old[i])})}
 return {method:"Relax iid by allowing source mask weights to depend on target word, route category and accumulated mask; exact capacity-constrained greedy Bellman minimization, 2^30 scaled downward rounding at each stage; independently minimize target distribution.",scale:SCALE,words:book.length,W,orderedWordPairs:book.length**2,profiles,tiny,tinyChecks:tiny.reduce((s,x)=>s+x.checks,0),old,scope:"conditional on same initial owner, all 32 routes equiprobable, cap per route per word, direct sibling material only; not full adaptive security"}
}
console.log(JSON.stringify(experiment(),null,2));
