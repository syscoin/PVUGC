function run(oldWeights){
const capsBudget=68, sizes=[4,5,6], maxWords={};
function enumerateCaps(d,min,remain,p,visit){if(d===0){visit(p);return}for(let a=min;a*d<=remain;a++)enumerateCaps(d-1,a,remain-a,[...p,a],visit)}
let profiles=0;
for(const d of sizes){let best=Array.from({length:capsBudget+1},()=>({count:0}));enumerateCaps(d,0,capsBudget-d,[],c=>{let s=c.reduce((a,b)=>a+b,0);let poly=[1];for(const k of c){let next=Array(poly.length+k).fill(0),v=0;for(let i=0;i<next.length;i++){v+=(poly[i]||0)-(poly[i-k-1]||0);next[i]=v}poly=next}for(let e=0;e<poly.length&&s+e+d<=capsBudget;e++){profiles++;let cost=s+e+d;if(poly[e]>best[cost].count)best[cost]={count:poly[e],caps:c,sum:e,cost}}});for(let i=1;i<best.length;i++)if(best[i-1].count>best[i].count)best[i]=best[i-1];maxWords[d]=best;}
function words(c,e){if(!c.length)return e===0?[[]]:[];let out=[];for(let a=0;a<=Math.min(c[0],e);a++)for(let w of words(c.slice(1),e-a))out.push([a,...w]);return out}
let pairChecks=0, tinyChecks=0;
function moments(book,weights){let d=book[0].length, m=1<<d,total=weights.reduce((a,b)=>a+b,0),out=Array(6).fill(0n);
for(let i=0;i<book.length;i++){if(!weights[i])continue;let counts=Array(m).fill(0);for(let j=0;j<book.length;j++){let mask=0;for(let k=0;k<d;k++)if(book[j][k]<book[i][k])mask|=1<<k;counts[mask]+=weights[j];pairChecks++}
for(let k=0;k<d;k++)for(let s=0;s<m;s++)if(!(s&(1<<k)))counts[s]+=counts[s|(1<<k)];
for(let s=0;s<m;s++){let parity=0;for(let a=s;a;a&=a-1)parity^=1;let w=BigInt(weights[i])*(parity?-1n:1n),p=1n;for(let q=0;q<6;q++){p*=BigInt(counts[s]);out[q]+=w*p}}}
return out.map((n,i)=>({q:i+1,n:n.toString(),d:(BigInt(total)**BigInt(i+2)).toString()}))}
function brute(book,w,q){let ans=0n;for(let i=0;i<book.length;i++){function rec(depth,max,prod){if(depth===q){if(book[i].every((v,k)=>v<=max[k]))ans+=prod*BigInt(w[i]);return}for(let j=0;j<book.length;j++)rec(depth+1,max.map((v,k)=>Math.max(v,book[j][k])),prod*BigInt(w[j]))}rec(0,book[i].map(()=>-1),1n)}return ans}
for(let n=1;n<=5;n++)for(let e=0;e<=n;e++){let b=words([n,n,n],e);if(b.length>12)continue;let w=b.map((_,i)=>1+i%3),a=moments(b,w);for(let q=1;q<=3;q++){if(BigInt(a[q-1].n)!==brute(b,w,q))throw Error("tiny mismatch");tinyChecks++}}
const old=words([8,8,6],9);if(old.length!==47||oldWeights.length!==47||oldWeights.reduce((a,b)=>a+b,0)!==255)throw Error("baseline");
const one=moments(old,oldWeights),base=one.map(x=>({q:x.q,n:(BigInt(x.n)**2n).toString(),d:(BigInt(x.d)**2n).toString()}));
const choices=[];
for(const d of sizes){for(const budget of [42,55,68]){let p=maxWords[d][budget];if(p.count>=2209&&p.count<=6000){let b=words(p.caps,p.sum);if(b.length!==p.count)throw Error("count");let w=b.map((_,i)=>Math.floor(65025/b.length)+(i<65025%b.length?1:0));let a=moments(b,w);choices.push({d,budget,...p,moments:a,ratios:a.map((x,i)=>(Number(x.n)/Number(x.d))/(Number(base[i].n)/Number(base[i].d)))})}}}
let b=words([7,7,7,7,7],15).slice(0,2209),w=b.map((_,i)=>Math.floor(65025/b.length)+(i<65025%b.length?1:0)),a=moments(b,w);choices.push({d:5,budget:55,count:2209,caps:[7,7,7,7,7],sum:15,cost:55,selection:"lexicographic first 2209",moments:a,ratios:a.map((x,i)=>(Number(x.n)/Number(x.d))/(Number(base[i].n)/Number(base[i].d)))});
return {profiles,pairChecks,tinyChecks,frontiers:Object.fromEntries(sizes.map(d=>[d,maxWords[d].slice(35,69)])),base,choices,allowance:{2742:Math.floor(4121*2742/5024),2726:Math.floor(4121*2726/5024),2758:Math.floor(4121*2758/5024)}}}
const wt=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
console.log(JSON.stringify(run(wt),null,2));
