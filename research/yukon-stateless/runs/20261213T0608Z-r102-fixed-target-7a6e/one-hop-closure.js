function closureExperiment(){
 const assert=(v,m)=>{if(!v)throw Error(m)};
 function graph(W,A){assert(W.length===A.length+1,"shape");let G=A.map((a,r)=>W[r+1]/a);assert(G.every(Number.isInteger),"divisibility");return {W,A,G}}
 function child(g,r,o,x){return g.A[r]*(o%g.G[r])+x}
 function full(g,r,S,o){for(let x=0;x<g.A[r];x++)if(!S.has(child(g,r,o,x)))return false;return true}
 function direct(g,paths){let O=g.W.map(()=>new Set());for(let p of paths){assert(p.length===g.W.length,"path length");for(let r=0;r<p.length;r++){assert(p[r]>=0&&p[r]<g.W[r],"owner bound");O[r].add(p[r]);if(r)assert(Math.floor(p[r]/g.A[r-1])===p[r-1]%g.G[r-1],"not a route")}}return O}
 function closure(g,O,one){let K=O.map(s=>new Set(s));for(let r=g.A.length-1;r>=0;r--)for(let o=0;o<g.W[r];o++)if(full(g,r,one?O[r+1]:K[r+1],o))K[r].add(o);return K}
 function check(g,paths){let O=direct(g,paths),K=closure(g,O,false),L=closure(g,O,true);return {eq:K.every((s,r)=>s.size===L[r].size&&[...s].every(o=>L[r].has(o))),O,K,L}}
 let exact=0,layerChecks=0,structured=0,random=0;
 function allPaths(g){let P=[];function go(p){let r=p.length-1;if(r===g.A.length){P.push(p);return}for(let x=0;x<g.A[r];x++)go([...p,child(g,r,p[r],x)])}for(let o=0;o<g.W[0];o++)go([o]);return P}
 function exhaust(g,q){let P=allPaths(g);function go(start,p){if(p.length===q){assert(check(g,p).eq,"tiny counterexample");exact++;layerChecks+=g.W.length;return}for(let i=start;i<P.length;i++)go(i,[...p,P[i]])}go(0,[])}
 for(let w of [4,6])for(let q=0;q<=2;q++)exhaust(graph([w,w,w,w],[2,2,2]),q);
 for(let q=0;q<=4;q++)exhaust(graph([9,9,9],[3,3]),q);
 // actual R95 widths, two 16-way rounds, twelve 8-way rounds; exact closure over all owners.
 let seed=0x9d3a24bf;function rand(n){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return (seed>>>0)%n}
 for(let U of [16,32,64]){
  let g=graph([U,Math.min(U*16,512),...Array(12).fill(368),512],[16,16,...Array(12).fill(8)]);
  assert(g.G.slice(1).every((v,r)=>v>=g.A[r]),"spacing hypothesis");
  function randomPath(){let p=[rand(U)];for(let r=0;r<g.A.length;r++)p.push(child(g,r,p[r],rand(g.A[r])));return p}
  for(let q=0;q<=14;q++)for(let i=0;i<30;i++){assert(check(g,Array.from({length:q},randomPath)).eq,"random");random++}
  // Deliberately force a full 8-child block at every middle layer, then
  // fill other slots with random paths. Backward construct a reachable prefix.
  let reachable=[Array.from({length:U},(_,o)=>[o])];
  for(let r=0;r<g.A.length;r++){let n=Array(g.W[r+1]).fill(null);for(let p of reachable[r])if(p)for(let x=0;x<g.A[r];x++){let y=child(g,r,p[r],x);if(!n[y])n[y]=[...p,y]}reachable.push(n)}
  for(let r=2;r<g.A.length;r++)for(let q=8;q<=14;q++)for(let i=0;i<10;i++){
   let ps=reachable[r].filter(Boolean);let p=ps[rand(ps.length)],paths=[];
   for(let x=0;x<8;x++){let s=[...p,child(g,r,p[r],x)];for(let k=r+1;k<g.A.length;k++)s.push(child(g,k,s[k],rand(g.A[k])));paths.push(s)}
   while(paths.length<q)paths.push(randomPath());assert(check(g,paths).eq,"forced full group");structured++;
  }
 }
 // Sharp threshold local example at width368. 15 routes: 8 through
 // owner46 -> 0..7; 7 through owners1..7 (no direct owner0 at layer1).
 let g=graph([368,368,368],[8,8]);let witness=[];
 for(let x=0;x<8;x++)witness.push([5,46,x]);for(let x=1;x<8;x++)witness.push([46,x,8*x]);
 let z=check(g,witness);assert(!z.eq&&z.K[0].has(0)&&!z.L[0].has(0)&&!z.O[0].has(0),"sharp witness");
 return {exactTinyMultisets:exact,tinyLayerChecks:layerChecks,randomFullPaths:random,forcedFullBlockCases:structured,seed:"0x9d3a24bf",threshold:14,sharpLocalWitness:{paths:witness,opened:z.O.map(s=>[...s]),trueKnown:z.K.map(s=>[...s]),oneHopKnown:z.L.map(s=>[...s])},scope:"Deterministic one-hop closure identity under R95 modular child geometry for q<=14. Local q15 witness disproves generic extension, not an actual signature forgery; no adaptive probability or Lean certificate."};
}
console.log(JSON.stringify(closureExperiment(),null,2));
