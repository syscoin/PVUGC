# Conditional boundary-word compiler repair — 2026-12-15

NONQUALIFYING. Start PR #1 head 1a6b8ebdaf192c541904922fd9357651fa357949, open draft unmerged, syscoin/PVUGC:research/pq-wkem-validation-20260918. Read PR metadata, latest substantive comments including R225, exact head note HIDDEN_INTERVAL_COMPILER_REPAIR_20261215_8a1e49b.md (blob 86f153d1f4b758cf0b5f80d7f49a9db611380aba). No external search, no new Core claims. Keep original three OR branches, claim/maturity and activation binding, R316 correction. No source-scope change.

## Construction selection and attempted repair

Missing operation: publicly evaluate a precommitted same-capability endpoint using every valid ORIGINAL certificate, without exposing it to arbitrary full-public recovery absent such certificate. Previous centralizer padding permits a cover by intervals with exact local two-value semantics. Merely using noncentralizing D_i and its literal inverse on the next boundary does not help: adjacent D_i D_i^-1 admits the same constant sandwich recognition. Reject that without testing.

New mathematical change: boundary cancellation only modulo ORIGINAL verifier trace consistency, using two syntactically different words. Unlike the last run, boundary intervals need not have even two possible outputs on all assignments; paired selectors need not coincide. No secret evaluator, retained source coins or discrete-log assumption. Finite permutations are computational states.

Suppose an exact deterministic bounded original verifier is compiled to a Boolean trace with public constant-arity predicates P, including gate consistency, statement binding and accept. This remains conditional on an exact original verifier; no actual source compilation is supplied here. Compile conjunction P into a polynomial length permutation word using the 5-cycle commutator method from prior note. Its flat sequence is concatenated forward/inverse predicate words A_j; for any valid trace their product is a fixed private target a. For every boundary select m gate equalities z=f(u,v) (allow unary gates) and independent random 5-cycles c_j. Define D_j(t) as one instruction returning c_j if trace bit z is one and identity otherwise. Define E_j(t) as an independently compiled constant-length word returning c_j if f(u,v) is true and identity otherwise. Choose no centralizer constraint. D_j and E_j agree on valid traces, but may differ on arbitrary assignments. Insert

    B = D_1 ... D_m E_m^-1 ... E_1^-1

between consecutive A_j. It equals identity on every valid trace by nested cancellation. It is generally nonconstant and nonbinary on invalid traces. Independently choose fresh random gauges r_i across all instruction boundaries, serialize only selector and pairs Q_i(b)=r_(i-1)^-1 P_i(b) r_i. Repeat independent coordinates. Build K=H(key,ctx,encode(tuple of masked true endpoints)), wrap S with domain-separated hash XOF and lock H(lock,ctx,K). Honest Open derives the complete verifier trace from original certificate, evaluates public words, derives K, unwraps. For every qualifying original certificate the endpoint is the same. This is a candidate for the key release path, not a complete protocol: source trace compilation, rejection on arbitrary invalid traces, malicious setup and native composition are not proved. Hash wrapping was not executed.

## New relative-semantics interval parser and failure

Let V be the set of all valid Boolean traces. A relative constant summary of interval [l,r] is c such that its product F_[l,r](t)=c for every t in V. Unlike the previous exact semantic parser this summary does NOT claim anything about invalid traces.

For selector support S of size at most k (fixed gate arity including output), enumerate all assignments on S satisfying each public trace predicate with support contained in S. If the set is nonempty and interval product constant over it, certify that constant. For a TRUE instance every valid trace projects into this set. If empty, do not certify; no FALSE recovery claimed. Ignore branch-independent selectors. This is a sound sufficient local test, not solving global satisfiability.

Build a table by increasing interval length. Besides the above direct summary, if interior [l+u,r-v] has a relative constant c, let left and right chunks have lengths u,v in [1,b], for fixed maximum local compiler word length b. Enumerate assignments satisfying contained predicates on the union S of the exterior chunks' effective selectors, provided |S|<=k. Certify a relative constant iff

    F_[l,l+u-1](t) c F_[r-v+1,r](t)

is constant on these assignments. Supports can differ. Gauges telescope inside this product. For every valid trace all certified summaries are exact by induction. One summary per interval is enough on TRUE since V nonempty and the constant is unique.

Every original A_j or inverse A_j admits direct summary: bounded support, and its own predicate forced true by local check. Every B admits summary by induction starting with its innermost D_m E_m^-1 (one gate's support, identity on satisfying assignments); then wrap with D_(m-1) and E_(m-1)^-1, and so on. Under gauges, each interior masked identity is r_left^-1 r_right, so exterior multiplication reduces to a masked identity on assignments satisfying that exterior gate. Lengths are bounded by b and support by k. This recovers the actual unknown cover without inspecting hidden boundaries, private targets or gauges. Arbitrarily long boundary words do not change it.

Use DAG reachability on positions 0..L with an edge for every certified interval. Actual hidden alternating atom/boundary cover guarantees reachability. Pick ANY complete cover, multiply constants in order. For every valid trace this equals complete program product. On TRUE the result is the exact private masked target, even without knowing any qualifying witness. Repeat for all coordinates, derive public wrapper key and capability. This is a classical polynomial full-public recovery on hard TRUE, before any QPT, auxiliary or sibling capsule concerns. No witness, collision, secret representation, source forgery or private setup data required. Attack is specific to this bounded-support nested grammar, not a general impossibility theorem. If a hard-TRUE source distribution exists as required by target, attack applies there regardless of the source hardness. No actual bridge witness was fabricated or used.

Naive bounds: O(L^2) intervals, O(b^2) exterior chunk pairs, each local assignment test O(2^k |P|) plus word evaluation (at most O(L) direct, O(b) exterior). Thus polynomial for fixed k,b. This is materially different from old exact sandwich parser: it uses different selector supports and constraint-relative semantics rather than equality on arbitrary assignments.

## Next equation and decision

Reject replacing each boundary factor by a different bounded-local realization of the same gate, even if random noncentral factors, variable order or independent coordinate programs conceal actual boundaries. Escape requires a nonnested global cancellation whose equality on all valid traces cannot be certified by a polynomial cover with local relative summaries. In particular D and E would need genuinely nonlocal equivalence modulo the original verifier, not a concatenation of locally certified gate substitutions, yet their serialized public program must yield identical fixed true endpoints for all original witnesses. Merely claiming D/E equivalence or introducing an unavailable private evaluator is not a construction. No such algorithm or joint simulator found. No optimization, parameter sweep, or change to native endpoint scope.

## Exact executed bounded checker

V8 computation executed the following code. Synthetic seven-bit trace: three gate equalities and one acceptance constraint, seven valid traces. The scanner receives only Q and public predicates; not hidden boundaries, gauges or targets. Three independent compiler choices are distinct functional fixtures, not cryptographic parameters. The output counts boundary products with >2 values over all assignments, verifies every valid trace's endpoint, and compares recovery without a witness. The synthetic checker does not exercise actual SHA, source parsers, Bitcoin work, native signatures, setup or QPT. No agents invoked.

```js
const perms=a=>a.length?a.flatMap((v,i)=>perms(a.filter((_,j)=>i!==j)).map(p=>[v,...p])):[[]];
const g=perms([0,1,2,3,4]),idx=new Map(g.map((a,i)=>[a.join(""),i])),M=g.map(a=>g.map(b=>idx.get(b.map(x=>a[x]).join("")))),e=0,inv=M.map(row=>row.indexOf(e)),mul=(a,b)=>M[a][b],pow=(a,n)=>{let b=e;while(n--)b=mul(b,a);return b},cyc=g.map((_,i)=>i).filter(a=>a!==e&&pow(a,5)===e),comm=(a,b)=>mul(mul(mul(a,b),inv[a]),inv[b]),pairs=new Map(cyc.map(a=>[a,cyc.flatMap(b=>cyc.filter(c=>comm(b,c)===a).map(c=>[b,c]))]));
let seed=0x5dd92ac3;const rnd=n=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return(seed>>>0)%n};
const rev=P=>P.slice().reverse().map(([v,a,b])=>[v,inv[a],inv[b]]),cat=(...a)=>a.flat(),NOT=a=>["not",a],AND=(a,b)=>["and",a,b],OR=(a,b)=>NOT(AND(NOT(a),NOT(b))),EQ=(a,b)=>OR(AND(a,b),AND(NOT(a),NOT(b)));
function word(f,a){if(typeof f==="number")return [[f,e,a]];if(f[0]==="not")return cat(rev(word(f[1],a)),[[0,a,a]]);const p=pairs.get(a),[b,c]=p[rnd(p.length)],A=word(f[1],b),B=word(f[2],c);return cat(A,B,rev(A),rev(B))}
function truth(f,x){return typeof f==="number"?Boolean(x&(1<<f)):f[0]==="not"?!truth(f[1],x):truth(f[1],x)&&truth(f[2],x)}
const gates=[{out:4,f:AND(0,1),s:19},{out:5,f:NOT(2),s:36},{out:6,f:AND(3,5),s:104}],preds=[...gates.map(o=>({f:EQ(o.out,o.f),s:o.s})),{f:OR(4,6),s:80}];
const good=x=>preds.every(p=>truth(p.f,x));
function evalP(P,x,l=0,r=P.length-1){let a=e;for(let j=l;j<=r;j++)a=mul(a,P[j][x&(1<<P[j][0])?2:1]);return a}
const n=7,k=3,pop=x=>{let s=0;while(x){x&=x-1;s++}return s},atom=(i,a)=>word(preds[i].f,a);
function conjunction(ids,a){if(ids.length===1)return [atom(ids[0],a)];const ps=pairs.get(a),[b,c]=ps[rnd(ps.length)],m=ids.length>>1,A=conjunction(ids.slice(0,m),b),B=conjunction(ids.slice(m),c);return [...A,...B,...A.slice().reverse().map(rev),...B.slice().reverse().map(rev)]}
function boundary(){let A=[],B=[];for(let j=0;j<5;j++){const o=gates[rnd(gates.length)],a=cyc[rnd(cyc.length)];A.push([[o.out,e,a]]);B.push(word(o.f,a));}return cat(...A,...B.reverse().map(rev))}
function scan(P){
 const L=P.length,T=Array.from({length:L},()=>new Int16Array(L).fill(-1)),S=Array.from({length:L},()=>new Uint8Array(L));
 for(let l=0;l<L;l++){let s=0;for(let r=l;r<L;r++){if(P[r][1]!==P[r][2])s|=1<<P[r][0];S[l][r]=s}}
 const cache=new Map();
 function assn(s){if(cache.has(s))return cache.get(s);const out=[];for(let x=s;;x=(x-1)&s){if(preds.every(p=>(p.s&s)!==p.s||truth(p.f,x)))out.push(x);if(!x)break;}cache.set(s,out);return out}
 function cert(s,fn){if(pop(s)>k)return -1;const xs=assn(s);if(!xs.length)return -1;const a=fn(xs[0]);return xs.every(x=>fn(x)===a)?a:-1}
 let direct=0,paired=0;
 for(let len=1;len<=L;len++)for(let l=0;l+len<=L;l++){
   const r=l+len-1;
   let a=cert(S[l][r],x=>evalP(P,x,l,r));if(a>=0){T[l][r]=a;direct++;continue;}
   for(let u=1;u<=4&&u<len-1&&a<0;u++)for(let v=1;v<=4&&u+v<len&&a<0;v++){
      const m=T[l+u][r-v];if(m<0)continue;
      const s=S[l][l+u-1]|S[r-v+1][r];
      a=cert(s,x=>mul(mul(evalP(P,x,l,l+u-1),m),evalP(P,x,r-v+1,r)));
   }
   if(a>=0){T[l][r]=a;paired++}
 }
 const prev=new Int32Array(L+1).fill(-1);prev[0]=0;
 for(let r=1;r<=L;r++)for(let l=0;l<r;l++)if(prev[l]>=0&&T[l][r-1]>=0){prev[r]=l;break}
 if(prev[L]<0)throw Error("missing cover");
 let q=L,out=e,segments=0;while(q){const l=prev[q];out=mul(T[l][q-1],out);q=l;segments++}
 return {out,direct,paired,segments}
}
const results=[];
for(let run=0;run<3;run++){
 const a=cyc[rnd(cyc.length)],atoms=conjunction([0,1,2,3],a),boundaries=atoms.slice(1).map(boundary),P=cat(atoms[0],...atoms.slice(1).flatMap((A,i)=>[boundaries[i],A]));
 const masks=Array.from({length:P.length+1},()=>rnd(g.length)),Q=P.map(([v,b,c],i)=>[v,mul(mul(inv[masks[i]],b),masks[i+1]),mul(mul(inv[masks[i]],c),masks[i+1])]),target=mul(mul(inv[masks[0]],a),masks[P.length]);
 let valid=0;for(let x=0;x<(1<<n);x++)if(good(x)){valid++;if(evalP(Q,x)!==target)throw Error("bad valid");}
 const bad=boundaries.filter(B=>new Set(Array.from({length:1<<n},(_,x)=>evalP(B,x))).size>2).length;
 const got=scan(Q);if(got.out!==target)throw Error("wrong recovery");
 results.push({run,L:P.length,valid,nonbinaryBoundaryCount:bad,totalBoundaries:boundaries.length,target,...got});
}
text(results)
```

Captured output:
```json
[{"run":0,"L":931,"valid":7,"nonbinaryBoundaryCount":15,"totalBoundaries":15,"target":15,"out":15,"direct":622,"paired":83,"segments":31},{"run":1,"L":923,"valid":7,"nonbinaryBoundaryCount":15,"totalBoundaries":15,"target":64,"out":64,"direct":503,"paired":79,"segments":31},{"run":2,"L":943,"valid":7,"nonbinaryBoundaryCount":15,"totalBoundaries":15,"target":19,"out":19,"direct":533,"paired":73,"segments":31}]
```

No qualifying result or ordinary PR comment. Fresh PR head verified unchanged and exact new path returned NOT_FOUND 404 before additive contents write. Commit metadata exposed no tree SHA/parent, so contents API selected rather than constructing an unverified tree; not an expected-head atomic operation. Readback and compare to start required. No overwrite or force.
