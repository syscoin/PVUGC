const result = (function experiment(){
 const W=65025, baseW=[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
 function words(caps,sum){const a=[];function rec(p,s){if(p.length===caps.length){if(s===0)a.push(p);return;}for(let i=0;i<=Math.min(caps[p.length],s);i++)rec([...p,i],s-i)}rec([],sum);return a}
 const old=words([8,8,6],9), ob=old.flatMap(a=>old.map(b=>[...a,...b])), ow=baseW.flatMap(a=>baseW.map(b=>a*b));
 const book=words([5,5,5,5,5,5],15), groups=book.map(a=>a[5]), sizes=Array(6).fill(0);for(const g of groups)sizes[g]++;
 function exact(B,wt,depth=6){
  const M=1<<depth,F=M-1, R=M, sum=wt.reduce((a,b)=>a+b,0),D=BigInt(sum*R),acc=Array(6).fill(0n),sign=Array.from({length:M},(_,s)=>{let p=1;while(s){p=-p;s&=s-1}return BigInt(p)});
  for(let i=0;i<B.length;i++){if(!wt[i])continue;const t=B[i],h=new Float64Array(M);
   for(let j=0;j<B.length;j++){let w=wt[j];if(!w)continue;const x=B[j];let m=0;for(let k=0;k<depth;k++){if(x[k]>=t[k])m|=1<<k;h[F^(m|(1<<k))]+=w*(1<<(depth-k-1));}h[F^m]+=w;}
   for(let k=0;k<depth;k++)for(let s=0;s<M;s++)if(!(s&(1<<k)))h[s]+=h[s|(1<<k)];
   if(h[0]!==Number(D))throw Error("mass");
   for(let s=0;s<M;s++){let z=BigInt(h[s]),p=BigInt(wt[i])*sign[s];for(let q=0;q<6;q++){p*=z;acc[q]+=p;}}
  }
  return acc.map((n,i)=>({n:n.toString(),d:(BigInt(sum)*D**BigInt(i+1)).toString()}))
 }
 // Independently exhaustive test for small binary depth. Enumerate all routes and disclosures.
 function brute(B,wt,d,q){
  let n=0n;const M=1<<d,F=M-1;
  for(let i=0;i<B.length;i++){const opts=[];for(let j=0;j<B.length;j++)for(let r=0;r<M;r++){let m=0;for(let k=0;k<d;k++){if(r&(1<<k)){m|=1<<k;break;}if(B[j][k]>=B[i][k])m|=1<<k;}opts.push([m,BigInt(wt[j])]);}
   function go(k,m,w){if(k===q){if(m===F)n+=w*BigInt(wt[i]);return;}for(const [a,b] of opts)go(k+1,m|a,w*b)}go(0,0,1n);
  }return n.toString()
 }
 let tests=0;for(let d=1;d<=3;d++)for(let s=0;s<=d;s++){const b=words(Array(d).fill(1),s),w=b.map((_,i)=>i+1),v=exact(b,w,d);for(let q=1;q<=3;q++){if(v[q-1].n!==brute(b,w,d,q))throw Error("brute");tests++}}
 const base=exact(ob,ow);if(base[0].n!=="20683962"||base[0].d!=="270608040000")throw Error("baseline");
 const uniform=exact(book,book.map(()=>1));if(uniform[0].n!=="200385"||uniform[0].d!=="1201038336")throw Error("R73 uniform");
 const mat=Array.from({length:6},()=>Array(6).fill(0));for(let i=0;i<book.length;i++){const t=book[i],g=groups[i];for(let j=0;j<book.length;j++){const x=book[j];let ok=true;for(let k=0;k<5;k++)if(x[k]<t[k]){ok=false;break}if(ok)mat[g][groups[j]]++;}mat[g][g]++;}
 const ratio=(a,b)=>Number(a.n)/Number(a.d)/(Number(b.n)/Number(b.d));
 const prob=base.map(z=>Number(z.n)/Number(z.d));
 // Group-level q1 heuristic, exact integer count matrix. Continuous weights only for search.
 const obj=a=>{let sum=0;for(let i=0;i<6;i++)for(let j=0;j<6;j++)sum+=a[i]*a[j]*mat[i][j];return sum/(64*W*W)/prob[0]};
 function normalize(a){let z=a.reduce((s,x,i)=>s+x*sizes[i],0);return a.map(x=>x*W/z)}
 let seed=0x74c125ab;function rnd(){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return (seed>>>0)/4294967296}
 const pool=[];function offer(a,label){a=normalize(a);if(a.some(x=>x>81)||!a.every(Number.isFinite))return;pool.push({a,label,q1:obj(a)})}
 offer(Array(6).fill(1),"uniform");
 for(let m=1;m<64;m++)offer(Array.from({length:6},(_,i)=>+(!!(m&(1<<i)))),"subset-"+m);
 for(let i=0;i<12000;i++)offer(Array.from({length:6},()=>Math.pow(rnd(),3)),"seed-"+i);
 pool.sort((a,b)=>a.q1-b.q1);
 // exact integer rank multiplicity using deterministic round-robin on fractional ties;
 // equal weight words sorted by index. Preserve total W and cap <=81.
 function integer(a){let w=groups.map(g=>Math.floor(a[g])),rem=W-w.reduce((s,x)=>s+x,0);
 let order=book.map((_,i)=>i).sort((i,j)=>(a[groups[j]]%1)-(a[groups[i]]%1)||((i*1877)%4332)-((j*1877)%4332)||i-j);
 for(let k=0;k<rem;k++)w[order[k]]++;if(w.reduce((s,x)=>s+x,0)!==W||Math.max(...w)>81)throw Error("rank");return w}
 const selected=[pool[0],pool.find(p=>p.label.startsWith("subset-")),pool.find(p=>p.label==="uniform"),pool.find(p=>p.label==="subset-21"),pool.find(p=>p.label==="subset-42")].filter(Boolean);
 const results=[];for(const p of selected){if(results.some(z=>z.label===p.label))continue;const w=integer(p.a),v=exact(book,w);results.push({label:p.label,weights:p.a,groupMass:sizes.map((_,g)=>w.reduce((s,x,i)=>s+(groups[i]===g?x:0),0)),min:Math.min(...w),max:Math.max(...w),support:w.filter(x=>x>0).length,continuousQ1:p.q1,prob:v,ratios:v.map((z,i)=>ratio(z,base[i]))})}
 return {tests,base,uniform,wordCount:book.length,sizes,mat,profiles:pool.length,bestContinuous:pool.slice(0,5),results,seed:"0x74c125ab",scope:"conditional same-owner independent-disclosure model; no adaptive, resource, wire, or Lean certification"};
})();
console.log(JSON.stringify(result,null,2));
