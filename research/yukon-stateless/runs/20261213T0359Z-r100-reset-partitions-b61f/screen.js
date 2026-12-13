// R100 exact finite-memory nested partition screen. Run: node screen.js
function screen(){
const assert=(b,m)=>{if(!b)throw Error(m)};
function parts(n,min=1){if(n===0)return [[]];let out=[];for(let i=min;i<=n;i++)for(let p of parts(n-i,i))out.push([i,...p]);return out}
const sum=x=>x.reduce((a,b)=>a+b,0);
let states=0,choices=0;
function pack(P,s){
 const types=[...new Set(P)], init=types.map(t=>P.filter(x=>x===t).length*s), memo=new Map();
 function solve(c,k){
   let n=sum(c);if(k===0)return n===0?{cost:0,bins:[]}:null;if(n<k)return null;
   if(k===1){let w=sum(c.map((v,i)=>v*types[i]));return {cost:w**8,bins:[c]}}
   let key=k+":"+c.join(",");if(memo.has(key))return memo.get(key);states++;
   let j=c.findIndex(x=>x>0),best=null;
   function subsets(i,a,num,w){if(i===c.length){if(num>n-k+1)return;choices++;
     let r=solve(c.map((x,i)=>x-a[i]),k-1);if(!r)return;let z=w**8+r.cost;
     if(!best||z<best.cost)best={cost:z,bins:[a.slice(),...r.bins]};return}
     for(let v=i===j?1:0;v<=c[i]&&num+v<=n-k+1;v++)subsets(i+1,[...a,v],num+v,w+v*types[i]);
   }subsets(0,[],0,0);memo.set(key,best);return best
 }
 return {types,profiles:Array.from({length:Math.min(sum(init),12)},(_,i)=>solve(init,i+1))};
}
const rows=[];let bruteChecks=0;
for(let P of parts(8)){
 let packs=P.map(s=>pack(P,s));
 // each last digit d has same partition P on previous digit b.
 let dp=new Map([[0,{cost:0,counts:[]}]]);
 for(let d=0;d<8;d++)for(let j=0;j<P.length;j++){
  let nxt=new Map();for(let [n,e] of dp)for(let k=1;k<=packs[j].profiles.length;k++){
   let p=packs[j].profiles[k-1];if(!p||n+k>64)continue;let cost=e.cost+p.cost,old=nxt.get(n+k);
   if(!old||cost<old.cost)nxt.set(n+k,{cost,counts:[...e.counts,k]});
  }dp=nxt;
 }
 for(let G of [40,42,44,45,46,47,48,49,50,52,56,64]){
   let e=dp.get(G);if(!e)continue;
   let sizes=[];for(let i=0;i<e.counts.length;i++){
     let q=packs[i%P.length],p=q.profiles[e.counts[i]-1];for(let b of p.bins)sizes.push(sum(b.map((x,j)=>x*q.types[j])));
   }assert(sum(sizes)===512&&sizes.length===G&&sum(sizes.map(x=>x**8))===e.cost,"sizes");
   rows.push({P,G,cost:e.cost,sizes,counts:e.counts});
 }
}
// independent literal small partition reference (not using multiset recursion)
function brute(a,k){let best=Infinity;function rec(i,b){if(i===a.length){if(b.length===k)best=Math.min(best,sum(b.map(w=>w**8)));return}
 for(let j=0;j<b.length;j++){let z=b.slice();z[j]+=a[i];rec(i+1,z)}if(b.length<k)rec(i+1,[...b,a[i]])}rec(0,[]);return best}
for(let n=1;n<=5;n++)for(let P of parts(n))for(let s=1;s<=2;s++)if(P.length*s<=8){let a=Array.from({length:s},()=>P).flat(),p=pack(P,s);for(let k=1;k<=a.length;k++){assert(brute(a,k)===p.profiles[k-1].cost,"brute");bruteChecks++}}
let best=[];for(let G of [...new Set(rows.map(r=>r.G))]){let a=rows.filter(r=>r.G===G).sort((a,b)=>a.cost-b.cost);let z=a[0],f=Math.floor(512/G),n=512%G,ideal=(G-n)*f**8+n*(f+1)**8;
best.push({...z,ideal,ratio:z.cost/ideal,runnerUp:a[1]?.cost??null});}
return {states,choices,bruteChecks,profiles:rows.length,best,scope:"Exact optimum within identical contiguous P2 digit partitions and <=12 bins per suffix block. Middle stationary occupancy only; no full game."}
}
console.log(JSON.stringify(screen(),null,2));
