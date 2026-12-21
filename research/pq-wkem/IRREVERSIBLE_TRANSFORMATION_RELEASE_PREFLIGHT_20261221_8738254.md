# Irreversible transformation products as a source-consistency release layer — construction preflight

2026-12-21. Actual start: syscoin/PVUGC PR #1, open/draft/unmerged, same-repository branch research/pq-wkem-validation-20260918, head 8738254aca202b5d7da873f2aa227fec8ef5036b. Read PR metadata, returned substantive comments through R225, exact latest commit filename and CROSSED_FREE_WORD_RELEASE_PREFLIGHT_20261221_53ca51a.md (blob 024d85b32dc46aa60e88268d157aa2cd13907f72), SEMANTIC_OVERWRITE_SAMPLER_PREFLIGHT_20261221_4da7128.md (9ce11b3e645c7e14d3f37da2c15107bbd61caa79), DECOMPOSABLE_SOURCE_JOIN_PREFLIGHT_20261221_cc0272f.md (d345e2cede324655fa1771d996d5ff4e846dc073), and DUAL_MODE_COMMITMENT_RELEASE_PREFLIGHT_20261221_48f68b6.md (73de6e9cbb10737d3739d1241f18278562b83fae). Bounded commit searches for semigroup, automata, synchronizing, absorbing, finite-state, transformation monoid, noninvertible, transition table returned no matches; this is not a novelty determination. Rechecked the head unchanged and target path absent (NOT_FOUND HTTP 404). No external lookup, Core source change/claim, or automation change.

## Selection before implementation

The exact missing original-source operation is public evaluation of one Build-time hidden hash input from EVERY qualifying original certificate, binding all three grounds and the entire claim/native context. The previous free-word product permits inverses and commutators outside the specified sequence; merely changing its group or hash placement does not fix it. Instead, use a *noninvertible* transformation monoid, with a whole-function target and a single ordered choice per global witness bit. All constraints see the SAME chosen bit by definition of the product; there are no separate issued labels or local secret-bearing witness adapters, and the entire function, not a single track state, is required as the hash input. The specific mathematical change is that irreversible transformations collapse state distinctions; the commutator recovery in the prior note is no longer defined. A fresh reset also eliminates the obvious all-true starting state used as a shortcut. The question is whether public serialization leaks the whole hidden target by another route; if so, establish what genuinely coupled repair would have to change before further implementation. No low-degree private-coefficient evaluator and no reliance on group hardness.

For this candidate, conditionally compile the complete bounded original relation into a conjunction F of nonempty clauses over global bits z=(w,trace), with deterministic witness lift and exact acceptance. For a standard bounded deterministic Boolean verifier this is the usual local-gate equivalence encoding (including asserted output); any actual witness has an honest trace, and any satisfying assignment projects to a qualifying original witness. Three-ground OR, all source authentication and relevance remain inside the verifier, not separate trusted booleans. This note does not construct or claim to have audited the actual source circuit. No new Core claim. Empty clauses can be represented by contradictory nonempty unit clauses on a fresh bit without changing satisfiability. We use the explicit generic clause interface only to test this proposed release layer. Its failure below is not a claim that the actual original verifier is incorrect.

## A. Serialized whole-transformation construction

Let F have m clauses and n global variables. Define Q={(i,s):1<=i<=m,s in {0,1}}, d=2m. For each variable j and bit b define a transformation

  A_{j,b}(i,s)=(i,s OR hit(i,j,b))

where hit is 1 iff clause i has a literal made true by the j-th bit b. Define reset R(i,s)=(i,0), and target T(i,s)=(i,1). Use ordinary function composition, rightmost applied first. For an assignment z,

  A_{n,z_n} ... A_{1,z_1} R = T  iff  F(z)=1.

Indeed, the reset forces every input of each clause track to begin unsatisfied, then the status accumulates the truth of that clause. All tracks are processed with the same global z. This is equality of entire functions, with no freely supplied intermediate trace or independent clause choice.

Build chooses n+2 independent uniform secret permutations M_0,...,M_{n+1} of the entire d-element Q, not merely within tracks. Publish the explicit tables

  R'=M_1 R M_0^{-1},
  B_{j,b}=M_{j+1} A_{j,b} M_j^{-1}.

Build computes K=M_{n+1} T M_0^{-1}, and E=sigma XOR H_expand(ctx,canonical_table(K)). Here H_expand is a typed counter-expansion of a hash, with full context including capsule ID, original claim/window/anchors, exact safe native message/VK, protocol/chain IDs and all other original bindings. The payload is the same supplied frozen sigma; no invented source puzzle or online secret. Open takes actual w, computes its trace z, composes the public tables, serializes the resulting table, and unmasks E. Every qualifying witness obtains precisely K by telescoping masks. The output table is polynomial-sized and honest evaluation is polynomial. A hash cannot help if an unauthorized party computes exactly K. This is an actual serialized release candidate at the complete-clause interface, NOT a claim of full original-source implementation or QPT security. Explicit tables need only O(nd log d) bits plus context and payload; no efficiency objective is pursued.

## B. Joint public-view failure without inverses, track labels or a satisfying assignment

The noninvertible reset and rows remove the previous commutator attack, but their collision structure is public. Write S_j for the product of zero-choice public rows strictly after row j, including S_n=identity. All suffix maps are computed publicly once. Construct U, a set of final state names, as follows:

  for every j,b:
    for every image y of B_{j,b} having at least two distinct preimages:
      add S_j(y) to U.

Claim: U is exactly {M_{n+1}(i,1): all clauses i}. Proof: A_{j,b} preserves the track i. Its only possible nontrivial fibers are the two states (i,0),(i,1) mapping to (i,1) when hit=1. The mask permutations preserve precisely the fibers even though they hide their names. The suffix maps preserve semantic status 1, so every inserted value is a final accepting name. Conversely every nonempty clause has a literal made true by some j,b, which gives such a fiber; hence its accepting name is inserted. We deliberately do not inspect reset fibers, which map to unsatisfied states. This argument does not rely on knowing semantic rows, the track partition, the mask permutations, or any supplied witness.

For each possible public input name p in Q, start V_0(p)={R'(p)} and form

  V_j(p)={B_{j,b}(v):v in V_{j-1}(p), b in {0,1}}.

This is the exact set of states reachable from that single p by any ordered choices: induction on j proves both inclusions. A point p=M_0(i,s) stays in its semantic track i. Because clause i is nonempty, some assignment satisfies it, so its accepting name occurs in V_n(p), even if no assignment satisfies F. No other clause's accepting name is in that set. Consequently V_n(p) intersect U has exactly one element, namely K(p). Assemble the unique element for every input p; the result is the complete canonical target table K.

The computation takes O(nd^2) basic table operations: O(nd) for suffix maps and identifying fibers by counting preimages; O(nd) for each of d reachability passes. It works on the actual serialized arrays alone and never uses an inverse of a noninvertible row, accesses a hidden label, or relies on an honest check. It also does not need the formula to be provided to the attacker. It works for arbitrary masks and for FALSE instances with nonempty clauses, not just the diagnostic fixtures. Thus the full public view permits exact recovery of the supplied sigma from E. No QROM claim, SHA break, signature forgery assumption, representation-volunteering extractor or original-consensus defect is involved. Native checking information does not prevent disclosure of the exact supplied signature. This is a new diagnostic for the irreversible-table interface, not a general theorem against transformation products.

## C. Repair selection after the public target recovery

The necessary change is not another per-track masking permutation, nonlinear public postprocessing of the product, or an extra independent consistency track of this form. All such ordinary public processing of the reconstructed whole table can be done by the same recovery algorithm. Simply hiding table entries with a hash would require an actual public evaluator of the hidden maps; granting it explicit point evaluation on all polynomially many inputs recovers their tables, so that repair does not change the interface. Reject these variants before fixtures.

A genuinely different repair would use a transition on the *joint* state vector of all m constraints, not the separate state images of a polynomial-domain transformation. For example, store S in {0,1}^m and apply a joint nonlinear feedback permutation or erasure before the next variable's transition, and have a known target corresponding to all clauses satisfied. The independent pointwise reachability sets above would no longer represent the reachable joint state. However a direct table for arbitrary such transitions is 2^m entries; it is not practical PPT Build. A succinct ordinary circuit for transitions between encoded joint states needs to be constructed and analyzed, not presumed opaque. Conjugating each transition with a secret invertible encoding and publishing the ordinary composition with its inverse as separate subcircuits exposes the encoding/decoding maps; this is not a secure serialized repair. Replacing those maps with secret ideal evaluations or claiming a Merkle commitment alone computes a hidden successor is also not a construction. No implementation of the joint-state repair is claimed. The next precise target in this direction is a polynomial serialized hidden joint-state transition with exact convergence to one fixed high-entropy hash input on every actual qualifying certificate, and a simulator for its entire public code and arbitrary off-path evaluations, rather than assuming the one permitted sequence is enforced. It must handle auxiliary correlations, related capsules, malicious source-coin retention and accepted native forgery as specified by the original target. Do not repeat explicit separable transformation fixtures.

## Executed finite diagnostic

The self-contained JavaScript below was executed in the available V8 tool, using deterministic test permutations solely for reproducibility. It checks the ordered-product identity for every assignment of two fixed small formulas and confirms that the public array-only recovery obtains the whole target even when no assignment satisfies the formula. The proof is independent of these chosen permutations. No actual source verifier, cryptographic hash, native signature or QPT theorem was tested. No independent agent or parameter sweep.

```js
const checker=()=>{
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const assert=(p,msg)=>{if(!p)throw Error(msg)};
const id=d=>Array.from({length:d},(_,i)=>i);
const inv=p=>{let a=[];p.forEach((v,i)=>a[v]=i);return a};
const compose=(g,f)=>f.map(v=>g[v]);
let seed=42;const next=()=>{seed=(Math.imul(1664525,seed)+1013904223)>>>0;return seed};
const perm=d=>{let a=id(d);for(let i=d-1;i>0;i--){let j=next()%(i+1);[a[i],a[j]]=[a[j],a[i]]}return a};
function build(F,n){
 const d=2*F.length;
 const R=id(d).map(q=>q&~1), T=id(d).map(q=>q|1);
 const A=Array.from({length:n},(_,j)=>[0,1].map(b=>id(d).map(q=>{
 const c=F[q>>1],hit=c.includes(b?j+1:-j-1);return (q&~1)|((q&1)||+hit);
 })));
 const M=Array.from({length:n+2},()=>perm(d));
 const mask=(f,j)=>compose(M[j+1],compose(f,inv(M[j])));
 return {R:mask(R,0),A:A.map((row,j)=>row.map(f=>mask(f,j+1))),target:compose(M[n+1],compose(T,inv(M[0])))};
}
function decode(B,w){let f=B.R;w.forEach((b,j)=>f=compose(B.A[j][b],f));return f}
function recover(R,A){
 const n=A.length,d=R.length,S=Array(n+1);S[n]=id(d);
 for(let j=n-1;j>=0;j--)S[j]=compose(S[j+1],A[j][0]);
 const U=new Set();
 for(let j=0;j<n;j++)for(let b=0;b<2;b++){
 const seen=new Set();for(const y of A[j][b]){if(seen.has(y))U.add(S[j+1][y]);seen.add(y)}
 }
 const result=R.map(r=>{
 let reach=new Set([r]);
 for(const row of A){const out=new Set();for(const v of reach){out.add(row[0][v]);out.add(row[1][v])}reach=out}
 const a=[...reach].filter(v=>U.has(v));assert(a.length===1,"unique target");return a[0];
 });
 return {U:[...U].sort((a,b)=>a-b),result};
}
const run=(F,n)=>{
 const B=build(F,n),r=recover(B.R,B.A),sat=[];
 for(let k=0;k<2**n;k++){
 const w=Array.from({length:n},(_,j)=>(k>>j)&1);
 const good=F.every(c=>c.some(l=>w[Math.abs(l)-1]===+(l>0)));
 assert(eq(decode(B,w),B.target)===good,"correctness");
 if(good)sat.push(w);
 }
 assert(eq(r.result,B.target),"public map recovery");
 return {F,sat,target:B.target,recovered:r.result,terminalAcceptLabels:r.U};
};
return [run([[1],[-1],[2,-3],[3]],3),run([[1,2],[-1,3],[-3,2]],3)];
};
console.log(JSON.stringify(checker()));
```

Captured output of checker():
```json
[{"F":[[1],[-1],[2,-3],[3]],"sat":[],"target":[2,5,5,4,7,7,2,4],"recovered":[2,5,5,4,7,7,2,4],"terminalAcceptLabels":[2,4,5,7]},{"F":[[1,2],[-1,3],[-3,2]],"sat":[[0,1,0],[0,1,1],[1,1,1]],"target":[4,3,4,3,0,0],"recovered":[4,3,4,3,0,0],"terminalAcceptLabels":[0,3,4]}]
```

No qualifying advance obtained. All three original OR grounds, actual maturity and source relevance, R316 correction, R225 endpoint scope, N-of-N separate trust boundary, and independent QPT full-public security requirements remain unchanged. No ordinary PR comment. Preservation is a create-only additive contents operation after head check, not an expected-head lease. Commit/readback receipts require separate verification.
