function routed(wt){
 function words(c,e){if(!c.length)return e===0?[[]]:[];let out=[];for(let a=0;a<=Math.min(c[0],e);a++)for(let w of words(c.slice(1),e-a))out.push([a,...w]);return out}
 function evalBook(book,weights,L1,L2){
  const d=L1+L2,M=1<<d,full=M-1,leafs=1<<d,den=BigInt(weights.reduce((a,b)=>a+b,0)*leafs),ans=Array(6).fill(0n);
  let routeCases=[];for(let a=0;a<=L1;a++){if(a<L1){routeCases.push({keep:(1<<a)-1,forced:1<<a,mult:(1<<(L1-a-1+L2))});continue}for(let b=0;b<=L2;b++){routeCases.push({keep:(1<<(a+b))-1,forced:b===L2?0:1<<(a+b),mult:b===L2?1:1<<(L2-b-1)})}}
  if(routeCases.reduce((a,b)=>a+b.mult,0)!==leafs)throw Error("route case count");
  let pairs=0;
  for(let i=0;i<book.length;i++){let h=Array(M).fill(0);for(let j=0;j<book.length;j++){let ok=0;for(let k=0;k<d;k++)if(book[j][k]>=book[i][k])ok|=1<<k;h[ok]+=weights[j];pairs++}let miss=Array(M).fill(0);for(let ok=0;ok<M;ok++)if(h[ok])for(let c of routeCases)miss[full^(ok&c.keep|c.forced)]+=h[ok]*c.mult;
  for(let k=0;k<d;k++)for(let s=0;s<M;s++)if(!(s&(1<<k)))miss[s]+=miss[s|(1<<k)];
  if(BigInt(miss[0])!==den)throw Error("mass");
  for(let s=0;s<M;s++){let parity=0;for(let a=s;a;a&=a-1)parity^=1;let w=BigInt(weights[i])*(parity?-1n:1n),p=1n;for(let q=0;q<6;q++){p*=BigInt(miss[s]);ans[q]+=w*p}}}
  const W=BigInt(weights.reduce((a,b)=>a+b,0));
  return {pairs,routeCases,prob:ans.map((n,i)=>({q:i+1,n:n.toString(),d:(W*den**BigInt(i+1)).toString()}))}
 }
 function brute(book,w,L1,L2,q){let result=0n;const n=1<<(L1+L2);for(let i=0;i<book.length;i++){let choices=[];for(let j=0;j<book.length;j++)for(let a=0;a<(1<<L1);a++)for(let b=0;b<(1<<L2);b++){let mask=0,match=true;for(let k=0;k<L1;k++){if(!match)break;let diff=(a>>(L1-k-1))&1;if(diff||book[j][k]>=book[i][k])mask|=1<<k;if(diff)match=false}
 if(match)for(let k=0;k<L2;k++){if(!match)break;let diff=(b>>(L2-k-1))&1;if(diff||book[j][L1+k]>=book[i][L1+k])mask|=1<<(L1+k);if(diff)match=false}
 choices.push([mask,w[j]])}function rec(depth,mask,prod){if(depth===q){if(mask===n-1)result+=prod*BigInt(w[i]);return}for(let [m,v] of choices)rec(depth+1,mask|m,prod*BigInt(v))}rec(0,0,1n)}return result}
 let tinyChecks=0;for(let L1=1;L1<=2;L1++)for(let L2=1;L2<=2;L2++)for(let e=0;e<=1;e++){let b=words(Array(L1+L2).fill(1),e),w=b.map((_,i)=>1+i%2),r=evalBook(b,w,L1,L2);for(let q=1;q<=2;q++){if(brute(b,w,L1,L2,q)!==BigInt(r.prob[q-1].n))throw Error("brute mismatch");tinyChecks++}}
 const old=words([8,8,6],9);let ob=[],ow=[];for(let i=0;i<old.length;i++)for(let j=0;j<old.length;j++){ob.push([...old[i],...old[j]]);ow.push(wt[i]*wt[j])}
 const b=words([7,7,7,7,7],15),w=b.map((_,i)=>Math.floor(65025/b.length)+(i<65025%b.length?1:0));
 const o=evalBook(ob,ow,3,3),c=evalBook(b,w,3,2),c2=evalBook(b,w,2,3);
 return {tinyChecks,old:o,new32:c,new23:c2,ratios:[c,c2].map(a=>a.prob.map((x,i)=>(Number(x.n)/Number(x.d))/(Number(o.prob[i].n)/Number(o.prob[i].d))))}
}
const wt=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
console.log(JSON.stringify(routed(wt),null,2));
