# Source-conditioned 2-SAT backdoor, with decoy restrictions — 2026-12-11

NONQUALIFYING research iteration. Actual syscoin/PVUGC PR #1 open, draft, unmerged; branch research/pq-wkem-validation-20260918; start 2fa92df77cc3aa171b1a74c586f4323c5abaa012. Read metadata, latest substantive comments through R225, head commit file names and exact head SOURCE_FIXED_VIEW_BRANCH_EXCHANGE_20261211_2a5a38a.md (blob 4440f796b3ab27a513f9b08b0fb7431428d44e77). No web, other repo, whole diff, agents, consensus or native signature test.

## Selection

Missing operation: public original certificate -> identical frozen native capability, no private evaluator. Instead of the previous fixed-view commitment exchange (which demanded a collision), and instead of local garbled labels (R289), try a **witness-conditioned tractability backdoor**: a serialized public constraint system that becomes a uniquely pad-determining 2-SAT instance on restriction by an entire original verifier trace. Add decoy restrictions for invalid local assignments so that the unrestricted system is not simply a satisfiable union. The mathematical change is public global constraint solving, not collecting or combining secret wire labels or opening commitments. No secret challenge response, coefficient oracle or hash preimage supplied by an ideal evaluator. Test the public pooling attack before attempting any larger compiler. This is a rejected construction layer, not an assumption that tractability backdoors are cryptographic.

## Concrete proposed algorithms

Let x be the complete bound ORIGINAL three-ground statement; V_x(w) is the unchanged deterministic bounded verifier. Convert its circuit to a Boolean trace t with local predicates P_i on constant-size sets S_i of trace coordinates (gate equations, input pins for x, acceptance pin, canonical witness padding). A valid trace is computed from w; conversely a globally consistent trace satisfying all constraints implies an original qualifying w, assuming correct full verifier. This is a compiler interface, not a claim to have implemented or revalidated the actual Core/LC rules.

Build samples lambda-bit r and uses a typed independent hash stream to mask the exact fixed native payload sigma: E=sigma XOR H_pad(ctx,r); public native vk,m and context are retained. Construct a chain of native Boolean variables z_0,...,z_lambda, z_0=0, z_j XOR z_(j-1)=r_j XOR r_(j-1), r_0=0. Each equality is two 2-CNF clauses; the chain uniquely determines z_j=r_j. Partition those clause pairs across the polynomial number of local source predicates (empty groups permitted). Let G_i be group i. Add a public dummy variable d with unit clause d=0. For every local valuation a of S_i, publish a 2-CNF block B_(i,a):
* if P_i(a)=1, include G_i and optionally redundant clauses satisfied by the planted native assignment;
* otherwise include the decoy unit d=1, optionally other decoys.
The base clauses (z_0=0, d=0), complete tables, source coordinate maps and E are serialized public data. Build is classical PPT because local arities are bounded. Open computes the entire deterministic original trace from the supplied w, restricts by selecting B_(i,t|S_i) for every i, solves the resulting 2-SAT using implication-graph SCCs, and unmasks E with the unique z_1,...,z_lambda if satisfiable. Valid t selects a formula containing the complete chain and no conflicting decoys, so returns the same r and exact sigma. Invalid t selects a contradictory restriction, so the honest evaluation fails before unmasking. No honest-code accept flag following recovery is required. However this is not cryptographic invalid-input security.

## Full-public pooling counterexample

The relevant attack does not need to splice hidden labels, guess a secret native variable assignment, access adversary state or find a consistent source trace. Enumerate the bounded local truth tables using public P_i. For each i, take the conjunction of ALL blocks whose local valuation satisfies P_i. Include the base formula. Every clause in the pooled formula is satisfied by the planted native assignment (including any redundant decoys restricted to that assignment). It contains G_i for every locally satisfiable predicate, and therefore the whole chain. In particular, the compiler can keep every local predicate individually satisfiable even for a FALSE instance: split constants, gate equations, and acceptance into separate constraints. In that case the pooled formula is satisfiable and uniquely determines the entire pad. A classical polynomial-time public solver returns r and exact sigma. This also applies to all hard-TRUE instances, whether or not a valid original certificate can be found. Native VK correlations, sibling capsules, fresh hash domains or QROM do not defeat an unconditional classical recovery of the actual pad. No reduction from this recovery to an original witness exists by the proposed mechanism; the FALSE case requires no hash break. No assertion about actual protocol security follows because this compiler is not used.

More generally, for any proposed conditional 2-CNF blocks in *common native coordinates*, if locally admissible rows all preserve one planted complete native assignment and each valid witness restriction forces the native pad, pooling locally admissible rows preserves satisfiability and inherits the forced pad from any valid witness restriction. This general form requires a TRUE instance; the explicit chain construction above also fails on FALSE. Global consistent restriction is a correctness property, not a security enforcement mechanism.

## Attempted nonmonotone repair and exact remaining equation

Make the native coordinates depend on the full original trace by a public signed permutation P_t, so that valid restrictions uniquely force native coordinates P_t(r,rho) (rho is auxiliary native randomness) instead of a common assignment. Open would solve the restricted formula, invert P_t and recover r. This is a possible way to invalidate the pooling premise, not a completed construction. Signed permutations preserve 2-CNF. The desired local compilation is

  for every valid t: F_t = base AND conjunction_i B_(i,t|S_i)
  is satisfiable, and every satisfying solution z has
  projection_r(P_t^(-1)(z)) = r.

For a public coordinate change local to each clause row, with an efficiently computable normalization of each admissible row to common planted coordinates, the same pooling attack applies after normalization. Merely randomizing literal signs, indexes or rows does not repair it. A nonlocal permutation might avoid that particular normalization, but Build must generate all polynomial local blocks without knowing t; for different qualifying traces agreeing on a local row, that row must be simultaneously compatible with their respective transformed planted solutions. There is no algorithm here that meets this compatibility and uniquely forces r, and no joint simulator. A public switch network with freely chosen control bits and unconditional planted input anchors is not a solution: its forward/backward coordinate mapping can be evaluated without the original certificate; source guards on anchors must themselves be cryptographically enforced, rather than manually selecting locally valid rows. Do not develop larger fixtures, additional local decoys, or reindexing variants with public normalization. A genuinely new candidate would need a nonlocal, source-dependent coordinate transformation whose public restricted solver is actually constructible and whose joint public distribution has an independent QPT security argument. No such transformation has been constructed. This observation is not an impossibility theorem for arbitrary conditional constraints, or hash-only source-specific WKEM.

## Executed bounded checker

V8 JavaScript via the code execution tool. Synthetic local predicates only, fixed eight-bit pad, no actual hash masking, no original source or native signature. Implements implication-graph SCC solver; tests two restrictions on a satisfiable and contradictory toy trace system, not QPT hardness. Exact executed code:

```js
const pad=[1,0,1,1,0,0,1,0];
const base=[[-1,-1],[-10,-10]];
const groups=[[],[]];
for(let j=1;j<=pad.length;j++){const a=j,b=j+1,d=pad[j-1]^(j===1?0:pad[j-2]);groups[(j-1)%2].push(...(d?[[a,b],[-a,-b]]:[[-a,b],[a,-b]]));}
function solve(clauses){
 const n=10, g=Array.from({length:2*n},()=>[]),rg=Array.from({length:2*n},()=>[]);
 const ix=l=>2*(Math.abs(l)-1)+(l<0?1:0);
 for(const [a,b] of clauses){const u=ix(a),v=ix(b);for(const [s,t] of [[u^1,v],[v^1,u]]){g[s].push(t);rg[t].push(s);}}
 const seen=Array(2*n).fill(false),order=[];function dfs(u){if(seen[u])return;seen[u]=true;for(const v of g[u])dfs(v);order.push(u);}
 for(let u=0;u<2*n;u++)dfs(u);
 const comp=Array(2*n).fill(-1);function rev(u,k){if(comp[u]>=0)return;comp[u]=k;for(const v of rg[u])rev(v,k);}
 let k=0;for(const u of order.reverse())if(comp[u]<0)rev(u,k++);
 if(Array.from({length:n},(_,i)=>i).some(i=>comp[2*i]===comp[2*i+1]))return null;
 const a=Array.from({length:n},(_,i)=>Number(comp[2*i]>comp[2*i+1]));
 if(!clauses.every(c=>c.some(l=>a[Math.abs(l)-1]===Number(l>0))))throw Error("solver assignment");
 return a.slice(1,9).join("");
}
function build(preds){return preds.map((p,i)=>[0,1].map(v=>p(v)?groups[i]:[[10,10]]));}
for(const [name,idx,preds] of [["true",[0,1],[v=>v===0,v=>v===1]],["false",[0,0],[v=>v===0,v=>v===1]]]){
 const table=build(preds);
 const honest=[];
 for(let a=0;a<2;a++)for(let b=0;b<2;b++){const t=[a,b];honest.push([t.join(""),solve([...base,...table[0][t[idx[0]]],...table[1][t[idx[1]]]])]);}
 const pooled=solve([...base,...table[0][0],...table[1][1]]);
 text({name,honest,pooled,expected:pad.join("")});
}
```

Captured output:
```
{"name":"true","honest":[["00",null],["01","10110010"],["10",null],["11",null]],"pooled":"10110010","expected":"10110010"}
{"name":"false","honest":[["00",null],["01",null],["10",null],["11",null]],"pooled":"10110010","expected":"10110010"}
```

For standalone Node execution replace text with console.log (the executed version used the tool's text). The checker does not implement the nonlocal repair, cryptographic hashes, or actual native signing.

## Handoff

No qualification for notification, no ordinary PR comment. R316 and R225 corrections unchanged. Full ORIGINAL source-dependent release, joint QPT simulation, malicious setup/abort and DA, sibling capsules and exact native binding remain unresolved. Unique path absent at start (404). Head re-read before contents create; create has no expected-head CAS, so use nonoverwriting unique file and verify parent if available, not a claimed atomic CAS. No production changes.
