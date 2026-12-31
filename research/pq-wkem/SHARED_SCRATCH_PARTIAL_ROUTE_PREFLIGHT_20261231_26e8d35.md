# Shared-scratch noninvertible partial routing — preflight, 2026-12-31

Research only. Actual PR #1 syscoin/PVUGC is open/draft/unmerged, branch research/pq-wkem-validation-20260918, observed start and prewrite head 26e8d35ccaf57765d01cbde58f763351a2ea2949. Read metadata, last substantive PR comments (R153/R176/R177/R225 among others), exact head commit filename, and PRODUCT_ACTION_KERNEL_PREFLIGHT_20261231_75e279b.md at that head (blob 8dd423004ae13fec5792cb661fcf720f7f937f97). Destination path checked absent at exact head (NOT_FOUND HTTP 404). Initial metadata call used an incorrect argument name and failed schema validation; corrected to repository_full_name before obtaining metadata. No external literature/web, additional Core source claims, or other agents.

## Selection before computation

Missing original operation: a prebuilt public evaluator of the same release key for every genuine original evidence word, with global occurrence consistency and independently simulatable full public view. The immediately preceding Cartesian product permutation construction exposes a small shadow quotient via public relative products and kernel transports. Change to **noninvertible, partially defined maps with irreversible token loss and shared scratch positions**. No inverses of public rows or whole baseline products exist. Use one initial token per witness/trace variable, assign its value once, and require all tokens to survive local source constraints. A separate selector token binds both halves of each local shared-scratch route. Unlike disjoint edge monitors, overlapping clauses physically share the same scratch positions within their two-layer routes; the layered variable-home tracks are connected even under the public union of choices. Thus the preceding direct-sum orbit and product-kernel attacks do not apply as written. R289 remains a global consistency regression, not a premise that secret labels can be selected freely.

## Candidate and precise correctness scope

For a known bounded three-literal clause system (a possible target of compiling the original deterministic verifier and its trace, NOT an instantiated BTC/SYS verifier), let n variables each have home H_i and colored states C_i,0 and C_i,1. Have three shared scratch slots S_0..S_2 and one selector home B with eight temporary states E_t. All maps are explicit partial functions on N=3n+12 points, undefined represented by -1; composition cannot restore a token that was deleted or separate tokens that merged.

Initial fixed projection is defined exactly on the n+1 homes. For each variable i one public input-selected row maps H_i to C_i,b, leaving other live tokens fixed. For each clause over distinct variables v_0,v_1,v_2, let t range over the seven satisfying three-bit local assignments. In first row A_t, route C_vj,t_j to S_(j+t mod 3); the opposite bit state is undefined. All unaffected colored states are fixed. Route B to E_t. The second row R_u returns S_(j+u mod 3) to C_vj,u_j and E_u to B, undefined on other temporary selector states; unaffected variables remain fixed. Then reset both colored states of each variable to its own home and B to itself. Every satisfying global assignment yields a row word with full initial rank n+1 and final partial map K equal to identity on the homes and undefined elsewhere. Conversely a full-rank word must preserve all initial tokens at every step; for each clause all three colors must agree with t and the selector survives only for u=t. Thus it retains the original assigned colors throughout and every clause must be satisfied. There is no freedom to choose inconsistent satisfying local tuples in a single full-rank word.

For each layer independently sample a permutation D_i of all N positions (fresh uniform in the proposed setup, fixed reproducible pseudorandom tape only in checker). Serialize public rows M_i,b = D_(i+1) after T_i,b after inverse(D_i). Build knows K'=D_L after K after inverse(D_0), and would mask the frozen payload under a domain-separated hash expansion of a canonical encoding of K'. Open computes the original verifier assignment/trace and corresponding allowed row choices, composes the published maps and hashes the result. Correctness of the clause representation is conditional on a real original verifier compiler, and all qualifying original witnesses would yield the same K'. This is an explicit proposed polynomial evaluator at the known-clause level, with no retained evaluator or online release authority. It is not an established secure capsule. Neither actual original trace compilation nor a native signature or hash mask was executed.

## Full public simulator obstruction in this candidate

The attack uses the publicly known ungauged compiler and serialized rows, not a witness, secret gauges, representation provided by the adversary, hash inversion or collision. Form the directed layered graph with one vertex for each point at each layer and one edge of color (layer,row-choice) for every defined map entry. Both the compiler graph and the serialized graph are known. Secret gauges are precisely a color-preserving isomorphism. Start by coloring points by layer. In each refinement round, replace each color with the tuple of its prior color, the next-layer destination color (or undefined) for each outgoing row, and the sorted multiset of prior-layer predecessor colors for each incoming row. Intern tuples jointly across the two graphs. This partition refines monotonically; it stabilizes in at most the total vertex count rounds. Each true gauge pair always has equal colors by induction. For any start or end point whose resulting class at its layer is a singleton in the serialized graph, its gauge image is therefore known. If this holds for both endpoints of every defined entry of K, reconstruct K' exactly, setting other entries undefined. This is a deterministic polynomial preflight; it does not assume general graph isomorphism is easy. The attack may fail on other color partitions.

The checker uses four variables, all eight clauses on variables 0,1,2 (one forbidden tuple each), plus two overlapping clauses connecting variable 3. This is FALSE independent of any cryptography. All four start homes lie in one undirected component of the layered colored graph, and irreversible maps have no group inverse. Nevertheless joint refinement identifies all required target endpoints. Exact K' recovery invalidates FALSE secrecy for this compiler family; any public hash mask of that map is then recoverable. The test does not claim a real BTC/SYS capsule or attack on any deployed system. Shared scratch and irreversible loss do not by themselves hide the target. Repeating gauges, padding with inert points, changing hash placement or increasing the same fixture is not a repair.

## Exact executed checker

JavaScript function evaluated in the isolated V8 tool with the wrapper invocation text(checker()). The RNG is solely a reproducible test tape, not a cryptographic distribution.

```javascript
function checker(){
 const n=4,H=i=>i,C=(i,b)=>n+2*i+b,S=j=>3*n+j,B=3*n+3,E=t=>B+1+t,N=B+9;
 const fresh=()=>Array(N).fill(-1), id=()=>Array.from({length:N},(_,i)=>i);
 const mult=(a,b)=>a.map(x=>x<0?-1:b[x]);
 const word=(rows,w)=>w.reduce((p,b,i)=>mult(p,rows[i][b]),id());
 const rank=p=>new Set(p.filter(x=>x>=0)).size;
 const same=(a,b)=>a.every((v,i)=>v===b[i]);
 const clauses=Array.from({length:8},(_,t)=>({vs:[0,1,2],ban:t})).concat([{vs:[1,2,3],ban:0},{vs:[0,2,3],ban:7}]);
 function build(cl){
  let rows=[],a=fresh();for(let i=0;i<n;i++)a[H(i)]=H(i);a[B]=B;rows.push([a]);
  for(let i=0;i<n;i++)rows.push([0,1].map(b=>{let p=fresh();for(let j=0;j<n;j++){p[H(j)]=j===i?C(j,b):H(j);for(let d=0;d<2;d++)p[C(j,d)]=C(j,d)}p[B]=B;return p;}));
  for(const {vs,ban} of cl){let A=[],R=[];for(let t=0;t<8;t++)if(t!==ban){let p=fresh(),q=fresh();for(let v=0;v<n;v++)if(!vs.includes(v))for(let b=0;b<2;b++)p[C(v,b)]=q[C(v,b)]=C(v,b);
   for(let j=0;j<3;j++){let b=(t>>j)&1,k=(j+t)%3;p[C(vs[j],b)]=S(k);q[S(k)]=C(vs[j],b)}p[B]=E(t);q[E(t)]=B;A.push(p);R.push(q)}rows.push(A,R);}
  a=fresh();for(let i=0;i<n;i++)for(let b=0;b<2;b++)a[C(i,b)]=H(i);a[B]=B;rows.push([a]);return rows;
 }
 const T=build(clauses),L=T.length;
 let state=12491201;function rnd(k){state=(Math.imul(state,1664525)+1013904223)>>>0;return state%k;}
 const perm=()=>{let a=id();for(let i=N-1;i>0;i--){let j=rnd(i+1);[a[i],a[j]]=[a[j],a[i]]}return a;};
 const D=Array.from({length:L+1},perm);
 const inverse=p=>{let q=fresh();p.forEach((v,i)=>q[v]=i);return q;};
 const M=T.map((row,i)=>row.map(p=>mult(mult(inverse(D[i]),p),D[i+1])));
 const K=fresh();for(let i=0;i<n;i++)K[H(i)]=H(i);K[B]=B;
 const maskedK=mult(mult(inverse(D[0]),K),D[L]);
 // Check shared scratch really connects variable home-state tracks in the undirected layered graph.
 function componentCount(rows){let adj=Array.from({length:(L+1)*N},()=>[]);for(let l=0;l<L;l++)for(const p of rows[l])for(let i=0;i<N;i++)if(p[i]>=0){let a=l*N+i,b=(l+1)*N+p[i];adj[a].push(b);adj[b].push(a)}let seen=new Set([H(0)]),todo=[H(0)];for(const a of todo)for(const b of adj[a])if(!seen.has(b)){seen.add(b);todo.push(b)}return Array.from({length:n},(_,i)=>seen.has(H(i))).filter(Boolean).length;}
 function refine(U,V){
  const graphs=[U,V];let colors=graphs.map(()=>Array.from({length:(L+1)*N},(_,i)=>Math.floor(i/N))),rounds=0,last=L+1;
  for(;;){let dict=new Map(),next=[];for(let g=0;g<2;g++){let G=graphs[g],c=colors[g],out=[];for(let l=0;l<=L;l++)for(let i=0;i<N;i++){
    let sig=[c[l*N+i]];
    if(l<L)for(const p of G[l])sig.push(p[i]<0?-1:c[(l+1)*N+p[i]]);
    if(l>0)for(const p of G[l-1])sig.push(p.flatMap((v,j)=>v===i?[c[(l-1)*N+j]]:[]).sort((a,b)=>a-b));
    let s=JSON.stringify(sig);if(!dict.has(s))dict.set(s,dict.size);out.push(dict.get(s));}next.push(out)}
   rounds++;colors=next;if(dict.size===last)break;last=dict.size;
  }
  return {colors,rounds,classes:last};
 }
 const {colors,rounds,classes}=refine(T,M);
 const [a,b]=colors;let rec=fresh(),unique=true;
 for(let i=0;i<N;i++)if(K[i]>=0){
  let A=id().filter(j=>b[j]===a[i]),Z=id().filter(j=>b[L*N+j]===a[L*N+K[i]]);
  if(A.length!==1||Z.length!==1)unique=false;else rec[A[0]]=Z[0];
 }
 // Honest path positive control on a satisfiable subset (ban 7, use zero assignment).
 const P=build([{vs:[0,1,2],ban:7},{vs:[1,2,3],ban:7}]);
 const w=[0,0,0,0,0,0,0,0,0,0];
 if(w.length!==P.length||!same(word(P,w),K))throw Error("positive control");
 // For each assignment, find at least one clause that rejects every local row pair at full rank.
 let covered=0;for(let x=0;x<16;x++){let bad=clauses.findIndex(({vs,ban})=>vs.reduce((t,v,j)=>t|(((x>>v)&1)<<j),0)===ban);if(bad<0)throw Error("not false");let p=word(T.slice(0,n+1),[0,...Array.from({length:n},(_,i)=>(x>>i)&1)]);const j=n+1+2*bad;for(let a=0;a<7;a++)for(let b=0;b<7;b++)if(rank(mult(mult(p,T[j][a]),T[j+1][b]))===n+1)throw Error("bad clause passed");covered++;}
 return {points:N,layers:L+1,connectedVariableHomes:componentCount(T),refinementRounds:rounds,classes,uniqueTargetEndpoints:unique,exactRecovery:same(rec,maskedK),falseAssignments:covered,positiveControl:true};
}
text(checker())
```

Captured actual output:
```json
{"points":24,"layers":27,"connectedVariableHomes":4,"refinementRounds":10,"classes":311,"uniqueTargetEndpoints":true,"exactRecovery":true,"falseAssignments":16,"positiveControl":true}
```

The checker is not an exhaustive enumeration of all row words; the monotonic rank and selector argument supplies the general full-rank correctness for the stated clause representation. It tests all 16 initial assignments against a contradictory clause and all its row-choice pairs. It measures exact recovery of the synthetic target partial map, not a native signature or any QPT security parameter.

## Handoff

Reject this known-compiler gauge-only shared-scratch evaluator. An actual repair needs a distribution with secret source-dependent structure beyond mere relabeling of known partial transitions. Its joint simulation must account for the entire public transition graph, not independent marginal row labels or local source authentication checks, while still computing the same target for every original witness. Making the graph difficult to canonically label is not an independent hash assumption, and ordinary graph symmetry alone does not establish key secrecy. Do not retune this fixture or assert graph-isomorphism hardness as the foundation. No original release, FALSE/hard-TRUE extraction, native forgery, malicious setup, auxiliary/sibling simulation, or endpoint/DA/network completion. Retain R289/R303/R327, corrected R316, R225 slot-global versus activation-specific binding, and all three original OR grounds. Archive-wide novelty not asserted. No ordinary PR comment or user notification warranted.
