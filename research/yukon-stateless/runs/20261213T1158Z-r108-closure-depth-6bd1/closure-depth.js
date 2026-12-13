function experiment(){
const assert=(b,m)=>{if(!b)throw Error(m)};
function geometry(U,width){
 const W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],G=A.map((a,r)=>W[r+1]/a),n=A.length;
 let spacing=0,checks=0,H=[];
 for(let r=0;r<n-1;r++){assert(G[r+1]>=A[r],"one intersection per class");spacing++}
 for(let r=0;r<n-2;r++){
  let max=0,witness=[];
  for(let g=0;g<G[r];g++)for(let h=0;h<G[r+2];h++){
   let cnt=0;
   for(let i=0;i<A[r];i++){
    let o=A[r]*g+i,hit=false;
    for(let z=0;z<A[r+1];z++){
     if(((A[r+1]*o+z)%W[r+2])%G[r+2]===h)hit=true;
     checks++;
    }
    if(hit)cnt++;
   }
   if(cnt>max){max=cnt;witness=[g,h]}
  }
  H.push({r,max,witness});
 }
 return {U,width,W,A,G,H,spacing,checks};
}
function screen(geo,q){
 const {A,G,H}=geo,n=A.length;
 // f_r counts child blocks wholly in true known set at r+1.
 // s_r distinct direct paths chosen at r+1 outside next full-group parent classes.
 const need=(r,f,g)=>r>=n?0:f*Math.max(0,A[r]-g);
 let states=new Map([["0,0,0",{f:[0,0,0],seq:[],lead:0,best:0,witness:[],maxF:0}]]),transitions=0,accepted=0;
 for(let r=n-1;r>=0;r--){
  let ns=new Map();
  for(let st of states.values()){
   let [b,c,d]=st.f;
   let sb=need(r+1,b,c),sc=need(r+2,c,d);
   for(let a=0;a<=G[r];a++){
    transitions++;
    let sa=need(r,a,b);
    if(sa>q||sa+sb>q)continue;
    if(r+2<n&&sa+sb+sc-Math.min(sa,sc,H[r].max*a*c)>q)continue;
    accepted++;
    let key=[a,b,c].join(","),lead=a?st.lead+1:0,best=Math.max(lead,st.best),seq=[a,...st.seq];
    let old=ns.get(key);
    if(!old){ns.set(key,{f:[a,b,c],seq,lead,best,witness:lead>=st.best?seq:st.witness,maxF:Math.max(a,st.maxF)});continue}
    // lead is determined by first zeros; store a sequence maximizing lead;
    // best and maxF can arise on a different compatible suffix.
    if(lead>old.lead){old.lead=lead;old.seq=seq}
    if(best>old.best){old.best=best;old.witness=lead>=st.best?seq:st.witness}
    old.maxF=Math.max(old.maxF,a,st.maxF);
   }
  }
  states=ns;
 }
 let maxRun=0,maxF=0,witness=[];
 for(let s of states.values()){if(s.best>maxRun){maxRun=s.best;witness=s.witness}maxF=Math.max(maxF,s.maxF)}
 return {q,maxRun,maxF,witness,transitions,accepted};
}
// Actual closure and selected-support inequalities on arbitrary valid toy/actual routes.
function checkPaths(W,A,paths){
 const n=A.length,G=A.map((a,r)=>W[r+1]/a),O=W.map((_,r)=>new Set(paths.map(p=>p[r]))),K=O.map(s=>new Set(s)),F=Array.from({length:n},()=>new Set());
 for(let r=n-1;r>=0;r--)for(let g=0;g<G[r];g++){
  let full=true;for(let y=0;y<A[r];y++)if(!K[r+1].has(A[r]*g+y))full=false;
  if(full){F[r].add(g);for(let o=g;o<W[r];o+=G[r])K[r].add(o)}
 }
 let P=[];
 for(let r=0;r<n;r++){
  let rep=new Map();
  paths.forEach((p,i)=>{let o=p[r+1];if(F[r].has(Math.floor(o/A[r]))&&(r+1===n||!F[r+1].has(o%G[r+1])))rep.set(o,i)});
  P.push(new Set(rep.values()));
  assert(P[r].size>=F[r].size*Math.max(0,A[r]-(F[r+1]?.size||0)),"support size");
  if(r)assert([...P[r]].every(i=>!P[r-1].has(i)),"adjacent support disjoint");
 }
 let run=0,maxRun=0;for(let f of F){run=f.size?run+1:0;maxRun=Math.max(maxRun,run)}
 // d-hop iterative closure: K^0=O; K^(d+1)_r = O_r union full blocks in K^d_(r+1).
 let B=O.map(s=>new Set(s));
 for(let d=0;d<maxRun;d++){
  let T=O.map(s=>new Set(s));
  for(let r=0;r<n;r++)for(let g=0;g<G[r];g++){
   let full=true;for(let y=0;y<A[r];y++)if(!B[r+1].has(A[r]*g+y))full=false;
   if(full)for(let o=g;o<W[r];o+=G[r])T[r].add(o);
  }
  B=T;
 }
 assert(B.every((s,r)=>s.size===K[r].size&&[...s].every(o=>K[r].has(o))),"closure depth");
 return {maxRun,maxF:Math.max(...F.map(s=>s.size)),support:P.map(s=>s.size),counts:F.map(s=>s.size)};
}
let geometries=[],rows=[],randomChecks=0,forcedChecks=0,seed=0x72c133d1;
const rand=n=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;seed>>>=0;return seed%n};
for(let U of [16,32,64])for(let width of [368,512]){
 let g=geometry(U,width),r=[];for(let q=8;q<=24;q++)r.push(screen(g,q));
 geometries.push(g);rows.push({U,width,rows:r});
 for(let q=8;q<=24;q++)for(let t=0;t<30;t++){
  let paths=Array.from({length:q},()=>{let p=[rand(U)];for(let j=0;j<g.A.length;j++)p.push((g.A[j]*p[j]+rand(g.A[j]))%g.W[j+1]);return p});
  let s=checkPaths(g.W,g.A,paths),b=r[q-8];assert(s.maxRun<=b.maxRun&&s.maxF<=b.maxF,"random bound");randomChecks++;
  // force a direct full group at a middle round, using any valid predecessor.
  let j=2+rand(12),group=rand(g.G[j]);
  let reverse=(o,k)=>{let candidates=[];for(let x=0;x<g.W[k];x++)if(x%g.G[k]===Math.floor(o/g.A[k]))candidates.push(x);assert(candidates.length,"preimage");return candidates[rand(candidates.length)]};
  // A given group may be unreachable only if widths expand beyond predecessor count; actual geometry covers it.
  for(let y=0;y<8;y++){let p=Array(g.W.length);p[j+1]=8*group+y;for(let k=j;k>=0;k--)p[k]=reverse(p[k+1],k);for(let k=j+1;k<g.A.length;k++)p[k+1]=(g.A[k]*p[k]+rand(g.A[k]))%g.W[k+1];paths[y]=p}
  s=checkPaths(g.W,g.A,paths);assert(s.maxRun<=b.maxRun&&s.maxF<=b.maxF,"forced bound");forcedChecks++;
 }
}
return {scope:"Deterministic full-group count inequalities and closure-depth upper bounds; count-DP is a necessary-condition relaxation, not an attainable sequence or SUF probability.",seed:"0x72c133d1",geometries,rows,randomChecks,forcedChecks};
}
console.log(JSON.stringify(experiment(),null,2));
