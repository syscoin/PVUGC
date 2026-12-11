function screen(){
 const wt=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let v of words(c.slice(1),e-x))a.push([x,...v]);return a}
 function make(book){const n=book.length,d=book[0].length,mat=new Uint8Array(n*n);for(let i=0;i<n;i++)for(let j=0;j<n;j++){let m=0;for(let k=0;k<d;k++)if(book[j][k]>=book[i][k])m|=1<<k;mat[i*n+j]=m}return {book,mat,n,d}}
 function evaluate(g,w0,w1){let {n,d,mat}=g,M=1<<d,F=M-1,P=(1<<(d-1))-1,W=w0.reduce((a,b)=>a+b,0)+w1.reduce((a,b)=>a+b,0),D=BigInt(W)*(1n<<BigInt(d-1)),ans=Array(6).fill(0n);
 for(let i=0;i<n;i++){let h0=new Float64Array(M),h1=new Float64Array(M);for(let j=0;j<n;j++){let m=mat[i*n+j];h0[m]+=w0[j];h1[m]+=w1[j]}let common=new Float64Array(M);for(let k=0;k<d-1;k++){let keep=(1<<k)-1,force=1<<k,mult=1<<(d-2-k);for(let m=0;m<M;m++)common[F^((m&keep)|force)]+=(h0[m]+h1[m])*mult}
 for(let a=0;a<2;a++){let wi=a?w1[i]:w0[i];if(!wi)continue;let h=a?h1:h0,other=a?h0:h1,miss=common.slice();for(let m=0;m<M;m++){miss[F^m]+=h[m];miss[F^((m&P)|(1<<(d-1)))]+=other[m]}
 for(let k=0;k<d;k++)for(let m=0;m<M;m++)if(!(m&(1<<k)))miss[m]+=miss[m|(1<<k)];
 if(BigInt(miss[0])!==D)throw Error("mass");
 for(let m=0;m<M;m++){let par=0;for(let x=m;x;x&=x-1)par^=1;let coeff=BigInt(wi)*(par?-1n:1n),p=1n;for(let q=0;q<6;q++){p*=BigInt(miss[m]);ans[q]+=coeff*p}}
 }}
 return ans.map((num,i)=>({n:num.toString(),d:(BigInt(W)*D**BigInt(i+1)).toString(),p:Number(num)/Number(BigInt(W)*D**BigInt(i+1))}))}
 function brute(g,w0,w1,q){let {n,d,mat}=g,tot=0n;for(let i=0;i<n;i++)for(let a=0;a<2;a++){let wi=(a?w1:w0)[i];let choices=[];for(let j=0;j<n;j++)for(let b=0;b<2;b++)for(let p=0;p<(1<<(d-1));p++){let k=0;while(k<d-1&&!(p&(1<<(d-2-k))))k++;let m=mat[i*n+j],mask=k<d-1?(m&((1<<k)-1))|(1<<k):a!==b?(m&((1<<(d-1))-1))|(1<<(d-1)):m;choices.push([mask,(b?w1:w0)[j]])}function rec(t,mask,w){if(t===q){if(mask===(1<<d)-1)tot+=w*BigInt(wi);return}for(let [m,v] of choices)rec(t+1,mask|m,w*BigInt(v))}rec(0,0,1n)}return tot}
 let tiny=0;for(let d=2;d<=4;d++)for(let e=0;e<=2;e++){let g=make(words(Array(d).fill(1),e)),a=g.book.map((_,i)=>i%3),b=g.book.map((_,i)=>1+(i%2));let r=evaluate(g,a,b);for(let q=1;q<=2;q++){if(brute(g,a,b,q)!==BigInt(r[q-1].n))throw Error("tiny");tiny++}}
 let ow=[],ob=[],old=words([8,8,6],9);for(let i=0;i<old.length;i++)for(let j=0;j<old.length;j++){ob.push([...old[i],...old[j]]);ow.push(wt[i]*wt[j])}let oldP=evaluate(make(ob),ow,ow);
 let g=make(words([7,7,7,7,7],15)),w=g.book.map((_,i)=>Math.floor(65025/g.n)+(i<65025%g.n?1:0)),n=g.n,W=w.reduce((a,b)=>a+b,0),edges=[],adj=Array.from({length:n},()=>[]);
 for(let i=0;i<n;i++)for(let j=0;j<n;j++)if(i!==j&&(g.mat[i*n+j]&15)===15){edges.push([i,j]);adj[i].push(j);adj[j].push(i)}
 function exactQ1(a,b){let s=0n;for(let i=0;i<n;i++)s+=BigInt(a[i]+b[i])**2n;for(let [i,j] of edges)s+=BigInt(a[i]*b[j]+b[i]*a[j]);let den=BigInt(2*W)**2n*16n;return {n:s.toString(),d:den.toString(),p:Number(s)/Number(den)}}
 function profile(name,a,b,full=true){let z=exactQ1(a,b),v=full?evaluate(g,a,b):null;if(v&&BigInt(v[0].n)*BigInt(z.d)!==BigInt(z.n)*BigInt(v[0].d))throw Error("q1 independent crosscheck");return {name,weight0:a.reduce((s,x)=>s+x,0),weight1:b.reduce((s,x)=>s+x,0),support:a.filter(Boolean).length+b.filter(Boolean).length,maxWeight:Math.max(...a,...b),q1:z,coverage:v,ratios:v?.map((x,i)=>x.p/oldP[i].p),q1Ratio:z.p/oldP[0].p}}
 let profiles=[];for(let p of [50,75,90,95,97,98,99,100]){let a=w.map(x=>Math.round(2*x*p/100)),b=w.map((x,i)=>2*x-a[i]);profiles.push(profile("uniform bias "+p+"%",a,b))}
 // Exact graph cut for every balanced coordinate order and a deterministic local bisection.
 function cut(side){let z=0;for(let [i,j] of edges)if(side[i]!==side[j])z+=4*w[i]*w[j];return z}
 let partitions=[];for(let k=0;k<5;k++){let order=Array.from({length:n},(_,i)=>i).sort((a,b)=>g.book[a][k]-g.book[b][k]||a-b),side=new Uint8Array(n);for(let i=0;i<n/2;i++)side[order[i]]=1;partitions.push({k,side,c:cut(side)})}
 partitions.sort((a,b)=>a.c-b.c);let side=partitions[0].side.slice(),initial=cut(side),swaps=0;for(let it=0;it<250;it++){let gain=new Float64Array(n);for(let i=0;i<n;i++)for(let j of adj[i])gain[i]+=(side[i]!==side[j]?1:-1)*4*w[i]*w[j];let A=[],B=[];for(let i=0;i<n;i++)(side[i]?A:B).push(i);A.sort((a,b)=>gain[b]-gain[a]);B.sort((a,b)=>gain[b]-gain[a]);let best=0,ai=-1,bi=-1;for(let a of A.slice(0,32))for(let b of B.slice(0,32)){let z=gain[a]+gain[b]-(adj[a].includes(b)?8*w[a]*w[b]:0);if(z>best){best=z;ai=a;bi=b}}if(best<=0)break;let before=cut(side);side[ai]^=1;side[bi]^=1;let after=cut(side);if(before-after!==best)throw Error("cut delta");swaps++}
 for(let {k,side:s} of partitions){let a=w.map((x,i)=>s[i]?2*x:0),b=w.map((x,i)=>2*x-a[i]);profiles.push(profile("balanced coordinate "+k,a,b,false))}
 let a=w.map((x,i)=>side[i]?2*x:0),b=w.map((x,i)=>2*x-a[i]);profiles.push(profile("refined balanced cut",a,b));
 let oldq1=20683962/270608040000;if(Math.abs(oldP[0].p-oldq1)>1e-16)throw Error("old anchor");if(Math.abs(profiles[0].q1.p-111844099/135304020000)>1e-16)throw Error("new anchor");
 return {tiny,words:n,orderedPairs:n*n+ob.length*ob.length,edges:edges.length,old:oldP,profiles,balanced:{initial,final:cut(side),swaps,partition:Array.from(side),coordinateStarts:partitions.map(({k,c})=>({k,c}))},notes:"conditional iid direct sibling coverage, same initial owner; last route bit may be biased relative to rank and prefix; no full game or cost proof"}
}
console.log(JSON.stringify(screen(),null,2));
