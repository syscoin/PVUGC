function experiment(){
 const wt=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let v of words(c.slice(1),e-x))a.push([x,...v]);return a}
 let pairs=0,profiles=0,tiny=0;
 function make(book){let n=book.length,d=book[0].length,mat=new Uint8Array(n*n);for(let i=0;i<n;i++)for(let j=0;j<n;j++){let m=0;for(let k=0;k<d;k++)if(book[j][k]>=book[i][k])m|=1<<k;mat[i*n+j]=m}pairs+=n*n;return {book,mat,n,d}}
 function evaluate(g,positions,weights,maxq=6){
  let {n,d,mat}=g,G=1<<positions.length,M=1<<d,F=M-1,W=weights.reduce((s,a)=>s+a.reduce((x,y)=>x+y,0),0),D=BigInt(W)*(1n<<BigInt(d-positions.length)),ans=Array(maxq).fill(0n);
  // For each target group and disclosure group, integrate all free route differences.
  let maps=Array.from({length:G},()=>Array.from({length:G},()=>[]));
  for(let a=0;a<G;a++)for(let b=0;b<G;b++){let free=d-positions.length,stopped=false;for(let k=0;k<d;k++){let z=positions.indexOf(k);if(z<0){free--;maps[a][b].push([k,2**free])}else if(((a^b)>>z)&1){maps[a][b].push([k,2**free]);stopped=true;break}}if(!stopped)maps[a][b].push([d,1]);if(maps[a][b].reduce((s,x)=>s+x[1],0)!==2**(d-positions.length))throw Error("route mass")}
  let nonzero=Array.from({length:n},(_,j)=>weights.map((v,i)=>[i,v[j]]).filter(x=>x[1]));
  for(let i=0;i<n;i++){let hs=Array.from({length:G},()=>new Float64Array(M));for(let j=0;j<n;j++){let m=mat[i*n+j];for(let [b,w] of nonzero[j])hs[b][m]+=w}
  for(let [a,wi] of nonzero[i]){let miss=new Float64Array(M);for(let b=0;b<G;b++)for(let [k,mult] of maps[a][b]){let keep=(1<<k)-1,force=k<d?1<<k:0;for(let m=0;m<M;m++)miss[F^((m&keep)|force)]+=hs[b][m]*mult}
  for(let k=0;k<d;k++)for(let m=0;m<M;m++)if(!(m&(1<<k)))miss[m]+=miss[m|(1<<k)];
  if(BigInt(miss[0])!==D)throw Error("mass");
  for(let m=0;m<M;m++){let parity=0;for(let x=m;x;x&=x-1)parity^=1;let coeff=BigInt(wi)*(parity?-1n:1n),p=1n;for(let q=0;q<maxq;q++){p*=BigInt(miss[m]);ans[q]+=coeff*p}}
  }}
  profiles++;return ans.map((num,i)=>({n:num.toString(),d:(BigInt(W)*D**BigInt(i+1)).toString(),p:Number(num)/Number(BigInt(W)*D**BigInt(i+1))}))
 }
 function brute(g,positions,w,q){let {n,d,mat}=g,G=1<<positions.length,free=d-positions.length;let list=[];for(let i=0;i<n;i++)for(let a=0;a<G;a++)if(w[a][i])for(let f=0;f<1<<free;f++){let route=0,j=0;for(let k=0;k<d;k++){let z=positions.indexOf(k);route|=((z<0?f>>j++:a>>z)&1)<<k}list.push([i,route,w[a][i]])}
 let total=0n;for(let [i,ri,wi] of list){let masks=list.map(([j,rj,wj])=>{let v=ri^rj,k=0;while(k<d&&!(v&(1<<k)))k++;return [k===d?mat[i*n+j]:(mat[i*n+j]&((1<<k)-1))|(1<<k),wj]});function rec(t,m,wt){if(t===q){if(m===(1<<d)-1)total+=wt*BigInt(wi);return}for(let [x,v] of masks)rec(t+1,m|x,wt*BigInt(v))}rec(0,0,1n)}
 // evaluate integrates target free routes; brute explicitly enumerates them.
 return total/(1n<<BigInt(free))}
 for(let d=2;d<=3;d++)for(let e=0;e<=2;e++){let g=make(words(Array(d).fill(1),e));for(let pos of [[0],[d-1],[0,d-1]]){let w=Array.from({length:1<<pos.length},(_,a)=>g.book.map((_,j)=>(a+j)%3+1));let z=evaluate(g,pos,w,2);for(let q=1;q<=2;q++){if(BigInt(z[q-1].n)!==brute(g,pos,w,q))throw Error("tiny");tiny++}}}
 let old=words([8,8,6],9),ob=[],ow=[];for(let i=0;i<old.length;i++)for(let j=0;j<old.length;j++){ob.push([...old[i],...old[j]]);ow.push(wt[i]*wt[j])}
 let oldP=evaluate(make(ob),[],[ow]);let g=make(words([7,7,7,7,7],15)),n=g.n,w=g.book.map((_,i)=>Math.floor(65025/n)+(i<65025%n?1:0));let out=[];
 function record(name,pos,weights){let z=evaluate(g,pos,weights);out.push({name,pos,support:weights.flat().filter(Boolean).length,maxWeight:Math.max(...weights.flat()),coverage:z,ratios:z.map((x,i)=>x.p/oldP[i].p)})}
 record("independent all routes",[],[w]);
 let zero=w.map(()=>0);let sides=Array.from({length:5},(_,c)=>{let order=Array.from({length:n},(_,i)=>i).sort((a,b)=>g.book[a][c]-g.book[b][c]||a-b);let v=Array(n).fill(0);for(let j=0;j<n/2;j++)v[order[j]]=1;return v});
 for(let k=0;k<5;k++){
   record("fixed", [k],[w.map(x=>2*x),zero]);
   for(let c=0;c<5;c++){let a=w.map((x,i)=>sides[c][i]?2*x:0);record("median coordinate "+c,[k],[a,w.map((x,i)=>2*x-a[i])])}
 }
 // Fix two route bits, or make each a deterministic median of the corresponding digit.
 for(let a=0;a<5;a++)for(let b=a+1;b<5;b++){
   record("fixed two",[a,b],[w.map(x=>4*x),zero,zero,zero]);
   let v=Array.from({length:4},(_,j)=>w.map((x,i)=>(sides[a][i]+2*sides[b][i])===j?4*x:0));record("two coordinate medians",[a,b],v)
 }
 let oldAnchor=20683962/270608040000;if(Math.abs(oldP[0].p-oldAnchor)>1e-16)throw Error("old anchor");if(Math.abs(out[0].coverage[0].p-111844099/135304020000)>1e-16)throw Error("new anchor");let f=out.find(x=>x.name==="fixed"&&x.pos[0]===4);if(Math.abs(f.ratios[5]-2.379004)>1e-6)throw Error("R69 anchor");
 let sorted=out.slice().sort((a,b)=>Math.max(...a.ratios)-Math.max(...b.ratios));return {tiny,pairs,profiles,old:oldP,out,best:sorted.slice(0,8).map(({name,pos,ratios,maxWeight,support})=>({name,pos,ratios,maxWeight,support})),scope:"iid direct sibling coverage conditional on same initial owner; no full security, cost, or digest mapping proof"}
}
console.log(JSON.stringify(experiment(),null,2));
