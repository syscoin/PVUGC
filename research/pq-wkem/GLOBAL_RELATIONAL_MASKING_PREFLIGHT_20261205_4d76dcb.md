# Global accepting-CSP relabeling: original-source release preflight

2026-12-05. NONQUALIFYING research; no original-source release construction. Preserve as a rejected candidate, not a new security result for the bridge.

## 0. Selection and provenance

PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 4d76dcb5ad0068cd1351797257ef83f6e8348aaf. Read metadata and recent substantive discussion through R225 and the exact start-head REVERSE_SIGMA_OPENING_PREFLIGHT_20261205_4482205.md (blob 7d9f84829eec4938dc0a1e3dabf3f0e596775126). This is not a historical sweep or novelty claim. Refreshed PR metadata immediately before preservation; proposed note path was absent (NOT_FOUND/404). No external literature/web, Core reads or new Core claims. R316's corrected actual authenticated-history coverage and R225's endpoint scope remain unchanged.

Missing operation: serialized classical-PPT Build_inc(x_W,S) with no future source witness, public Open_inc(C,w)=S for EVERY admitted ORIGINAL w, with FALSE/hard-TRUE full-public security. S is a fixed safe native cancellation capability. Retain all three original disjuncts, including two-sided history evidence when required, admission/relevance/maturity and native-message/slot binding. For preflight only let R_x be the complete bounded original verifier, compiled as a bounded-arity Boolean CSP; no actual source compiler or consensus fixture is asserted here.

Mathematical change selected before the checker: replace independent garbled local correction labels (R289 splice) by **one globally consistent accepting constraint assignment**, with all repeated occurrences sharing one masked variable and acceptance a constraint of the system, not an optional honest-code if-check. Encode the fixed native DEM key in the orientation of designated output variables, not as an additive private-coefficient evaluator (R327) or a native graph cycle (previous head). Evaluate the repaired proposal against the full serialized public constraint system. The closest local label splice does not itself manufacture a globally consistent accepted assignment in this proposal: invertible common relabeling maps every such assignment back to an actual accepting assignment. The new question is whether global consistency suffices to hide the output orientations even from a party that never produces a model.

## 1. Candidate Build and Open

Let V be the variables of a public bounded-arity relation compiler, with ordered external witness coordinates I and output coordinates O, I and O disjoint. Public constraints R_j are sets of admissible local bit tuples on scopes S_j. Require:
- projection of global models onto I is exactly the set of qualified original witnesses (not an easier relation);
- every qualified w admits a model and a polynomial-time completion algorithm;
- every model with external witness w has output f_x(w), a fixed public polynomial-time function of that witness. Auxiliary variables may be nondeterministic. In particular f_x may be a constant; it need not be a common preimage or an additional witness.

Build samples independent uniform masks m_v for variables v; k=m_O is the uniform DEM key. Let E=DEM.Enc(k,S;ctx), with ordinary domain separation and fresh DEM randomness. Publish all translated local relations

    T_j = { a XOR m|S_j : a in R_j },

the external input masks m_I, public compiler specification, E and all context. T_j is a bounded-size truth table for fixed arity. There is no secret evaluator or hidden oracle in this Build. The capsule uses a polynomial number of local tables. An intended opener maps w to w XOR m_I, finds a globally consistent model of T with those external values, and returns DEM.Dec(y_O XOR f_x(w),E;ctx). Every global model with those input values yields k exactly, by the invertible relabeling. Invalid source evidence has no such global model. A successful construction would need a classical-PPT model completion on supplied w and a joint simulator for the public tables and DEM.

This is a more restrictive release route than the task requires, but it does not change the original verifier or presume a common source witness. It is worth preflight because it enforces global consistency even across nondeterministic auxiliary assignments instead of handing the adversary independent gate correction labels. The attempted repair fails even with that enforcement: the public table matching algorithm below does not need to produce a model at all. It could also be used to supply an honest PPT completion (find a compatible orientation, then translate a known unmasked completion), but that same operation reveals k to everybody on TRUE instances.

## 2. Exact public orientation recovery, independent of a source witness

For each scope, enumerate the constant-size set

    D_j = { d : R_j XOR d = T_j }.
    K_j = { e : R_j XOR e = R_j }.

K_j is a subgroup of the Boolean translation group, hence a linear subspace over F2: 0 belongs, composition is XOR, every element is its own inverse. D_j is nonempty for honest Build and equals d_j + K_j for any d_j in D_j (translate the equalities in both directions). Equivalently, for every h in the annihilator K_j^perp,

    <h, d> = <h, d_j>.

These are *public* linear equations, even if R_j is highly nonlinear and even if some local relations are nondeterministic. Lift each h onto the full variable set. Adjoin equations d_i=m_i for external coordinates i in I. Solve by ordinary GF(2) elimination. The true mask m is one solution. Denote the full solution affine space by L. This attack uses the local tables themselves, not an adversary evaluation transcript, chosen invalid inputs or a representation supplied by an adversary.

Take ANY d in L. Then e=d XOR m preserves each R_j, and e_I=0. For ANY original accepted global assignment a, a XOR e is also a global model of the ORIGINAL CSP, with identical input witness. The deterministic-output requirement gives

    (a XOR e)_O = f_x(a_I) = a_O,

so e_O=0. Consequently every d in L satisfies d_O=m_O=k whenever x is TRUE. This proof uses existence of a source witness, not access to it. It remains valid with arbitrarily many nondeterministic hidden auxiliary variables. The attacker can pick a particular solution by setting free variables to zero, or derive only the fixed output bits by row-space reduction. There is no need to decide whether x is TRUE, find a satisfying assignment, or query any hash preimage.

For hard TRUE instances this is an unconditional polynomial-time recovery of the exact DEM key for every honest Build. DEM correctness gives the exact S, not merely a different signature on the same message. Stronger DEM, native SLH security, extra hash commitments to the public tables, or asking for a proof of global consistency at the UI/Open entry point cannot fix the serialized-view attack. This conclusion already holds for classical attackers, so full-public QPT security and multi-capsule composition fail before simulation. For FALSE, the proof by existence does not constrain all output bits; some FALSE systems still leak, but no universal FALSE attack is claimed. The construction fails the required hard-TRUE security irrespective of FALSE behavior. This is NOT an impossibility theorem for arbitrary hash-only WKEM, or for secret randomized encodings that do not expose local relation tables.

## 3. Bounded executed check

A single synthetic accepting-only CSP was used to check the proposed public attack, not original source admission or security parameters. There are three external bits, an AND, an XOR accept flag constrained to one, a freely chosen auxiliary bit, and two XOR relations computing output from the AND through a cancelling auxiliary. All local tables are explicit; one auxiliary mask direction remains free. The public solver never receives a satisfying source witness. No hash, DEM, native signature or actual BTC/SYS consensus code was executed.

Exact executed JavaScript (V8 tool, no external calls; text() emits result):

```js
const n=8, mask=173, input=[0,1,2], out=7;
const bit=(x,i)=>(x>>i)&1;
const parity=x=>{let p=0;while(x){p^=x&1;x>>=1}return p};
const table=(s,f)=>Array.from({length:1<<s.length},(_,v)=>v).filter(v=>f(...s.map((_,i)=>bit(v,i))));
const specs=[
 [[0,1,3],(a,b,c)=>(a&b)===c],
 [[3,2,4],(a,b,c)=>(a^b)===c],
 [[4],a=>a===1],
 [[3,5,6],(a,b,c)=>(a^b)===c],
 [[6,5,7],(a,b,c)=>(a^b)===c]
];
const eq=[];
const project=(m,s)=>s.reduce((v,j,i)=>v|(bit(m,j)<<i),0);
const lift=(m,s)=>s.reduce((v,j,i)=>v|(bit(m,i)<<j),0);
const same=(a,b)=>a.length===b.length&&a.every(v=>b.includes(v));
const tables=specs.map(([s,f])=>{
 const r=table(s,f), t=r.map(v=>v^project(mask,s));
 const shifts=Array.from({length:1<<s.length},(_,v)=>v).filter(d=>same(r.map(v=>v^d),t));
 for(let h=1;h<(1<<s.length);h++){
  const p=parity(h&shifts[0]);
  if(shifts.every(d=>parity(h&d)===p))eq.push([lift(h,s),p]);
 }
 return {s,r,t,shifts};
});
for(const j of input)eq.push([1<<j,bit(mask,j)]);
const rows=eq.map(([a,b])=>a|(b<<n));
let rank=0;const pivots=[];
for(let j=0;j<n;j++){
 const i=rows.findIndex((r,i)=>i>=rank&&bit(r,j));
 if(i<0)continue;
 [rows[rank],rows[i]]=[rows[i],rows[rank]];
 for(let k=0;k<rows.length;k++)if(k!==rank&&bit(rows[k],j))rows[k]^=rows[rank];
 pivots.push(j);rank++;
}
if(rows.some(r=>(r&((1<<n)-1))===0&&bit(r,n)))throw Error("inconsistent");
let p=1<<out,b=0;
for(let i=0;i<rank;i++)if(bit(p,pivots[i])){p^=rows[i]&((1<<n)-1);b^=bit(rows[i],n);}
if(p!==0||b!==bit(mask,out))throw Error("attack failed");
text({tables,rank,free:n-rank,recovered_output_mask:b,residual:p,actual_output_mask:bit(mask,out),source_witness_used:false})
```

Captured output:

```json
{"tables":[{"s":[0,1,3],"r":[0,1,2,7],"t":[5,4,7,2],"shifts":[5]},{"s":[3,2,4],"r":[0,3,5,6],"t":[3,0,6,5],"shifts":[0,3,5,6]},{"s":[4],"r":[1],"t":[1],"shifts":[0]},{"s":[3,5,6],"r":[0,3,5,6],"t":[3,0,6,5],"shifts":[0,3,5,6]},{"s":[6,5,7],"r":[0,3,5,6],"t":[6,5,3,0],"shifts":[0,3,5,6]}],"rank":7,"free":1,"recovered_output_mask":1,"residual":0,"actual_output_mask":1,"source_witness_used":false}
```

The Build and the end-of-check assertion use the fixed creation mask. The attacker-side equations use only original tables, published translated tables and explicitly disclosed input masks. The check is not a hardness experiment. It supports a derived exact failure, rather than counting a family of small fixtures as progress.

## 4. Repair decision and handoff

Per-occurrence masks with public equality-link relations do not help: treat occurrences as separate variables and links as further translated constraints. The same coset equation procedure applies as long as all serialized relations are locally translated known tables and external witness coordinates have disclosed orientations. Neither higher-degree local predicates, larger Boolean circuits, nor a different basis changes the algebra. Do not run another parameter or fixture sweep.

A genuinely different candidate could hide the relation-table matching operation while retaining the ability of EVERY original witness to compute a complete translated accepted assignment. Merely replacing Boolean translations with arbitrary local alphabet permutations does not supply that operation or a simulator: local matches are still cosets of relation stabilizers, now in a permutation product, and a public global match that agrees on input labels transports the witness-independent designated constant output to the same encoded symbol. No computational hardness of these matching problems is asserted here; using such hardness as a new foundation is outside the hash-only constraint. Nor does hashing table entries solve public evaluation: one must give the opener a way to obtain the exact consistent entries from arbitrary valid ORIGINAL w without publicly enabling recovery of the native capability. That is the missing operation, not a new assumption to rename SourceOpen.

Next candidate must make the source-bearing global linkage itself cryptographic and serialized, and prove why public relation matching or arbitrary nonlinear recovery does not recover the native capability. In particular don't substitute CSP-model production as the adversary's required output: this candidate explicitly separates recovery from production of an accepting assignment. Do not report this rejection or the checker as a qualifying advance. No original verifier compilation, practical hash-only WKEM, full-public QPT simulator, native cancellation endpoint or malicious setup proof produced. No ordinary PR progress comment.
