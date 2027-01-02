# Independent hidden-interval compiler repair — 2026-12-15

NONQUALIFYING. PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 8a1e49ba35ace23d91c87e253136bc06a441a18c. Read actual PR metadata, recent substantive comments (including R225), and exact start note PERMUTATION_TRACE_GAUGE_PREFLIGHT_20261215_129c641.md, blob 472b518339b2caab309d558d82500dbae7926513. No external search or new Core claims. Preserve original three OR grounds, source admission and maturity, R316 correction, native endpoint scope and claim binding.

## Selection and proposed change

Missing operation: a publicly serialized classical Build/Open of one frozen capability S, where every qualifying original certificate produces the same hidden key and arbitrary unauthorized recovery does not follow from the public representation.

The preceding synchronized-gauge attempt has one common latent permutation state; its tuple reachability is polynomial. The public-skeleton variant permits propagation of gauge masks. Instead try independently randomized, non-gauge-equivalent private compiler programs with hidden syntax/segment boundaries, randomized clause order and wide-support padding. Their public instruction sequences can differ, and neither a shared latent product nor known underlying instruction pairs are available to the previous attacks. Actual public evaluation uses the original certificate's deterministic full verifier trace, not a source oracle or private evaluator. Internal permutations are finite computational states only, not a discrete-log or group-hardness foundation.

For the complete original bounded deterministic verifier, form a Boolean trace circuit and its set P of local predicates: each gate consistency equation, public-input binding, and output-one. Every valid trace satisfies every predicate. A bounded-fanin circuit yields max support k constant. This is a generic trace compilation proposal, not an implemented parser or verified consensus circuit. It retains the full relation if the starting verifier is exact.

For each independent coordinate, choose a private target 5-cycle a in S5. Compile the conjunction of all local predicates into an ordered commutator word, with secret choices of 5-cycle commutator factors and child orders. Any 5-cycle a can be represented as [b,c] of two 5-cycles (finite enumeration verifies this in the checker). Each atom is a Boolean formula on at most k variables. A variable instruction returns e or a. NOT is inverse of the child word followed by a constant instruction a; AND uses the commutator of words returning b,c on truth and e on false. The resulting word returns a iff the conjunction holds and e otherwise. The outer conjunction's balanced tree has polynomial length (each binary AND doubles each child word). Inverses reverse order and invert both branch permutations.

To conceal atom identity/boundaries and remove bounded-selector locality in the serialized sequence, pad each atom word B(t) with a wide-support conjugation:
    W(t) = D(t)^(-1) B(t) D(t),
where D(t) is a product of instructions selected by arbitrary trace bits; each branch permutation lies in the centralizer of the atom's target a_B. Each nested conjugation preserves both possible outputs e,a_B for ALL assignments, even globally inconsistent traces. Padding can involve all trace bits. Independently randomize all instruction boundary gauges r_i, then publish only the complete selector/pair sequence Q_i(b)=r_(i-1)^(-1) P_i(b) r_i. No published boundaries, compiler choices, targets, padding roles or gauges. Inverses of padded words are equally padded atom words with inverse targets. The outer conjunction is a concatenation of forward/inverse padded atom occurrences.

Build derives V* from the tuple of true endpoints r_0^(-1) a r_L across coordinates; K=H(key,ctx,encode(V*)); Z=S XOR XOF(wrap,ctx,K,|S|), T=H(lock,ctx,K). Open evaluates each public sequence on the complete trace derived from the original witness, hashes the tuple, checks T and unwraps. This is an explicit proposed serialization conditional on correct verifier compilation. It uses no independent puzzles or retained source secrets. Its independent private programs and full-support padding are the precise changes intended to defeat the previous synchronized reachability and public skeleton attacks.

## Exact semantic interval parsing despite secret boundaries and full-support padding

The repair fails, not because the prior shared-state argument applies, but because one can certify local semantics of hidden intervals without discovering the private compiler. The attacker knows the public predicate list P from the relation, NOT which atom is implemented at which interval.

For public instruction interval [l,r], define F_[l,r](t) as its ordered product on the same trace t. A sound summary is either a constant c, or (p,Y0,Y1) with p in P and the exact identity
    F_[l,r](t) = Y_(p(t)) for EVERY binary trace assignment t.
These are identities on all assignments, not on valid traces alone. Endpoints can be arbitrary masked permutations.

Compute summaries in increasing interval length:

1. If the interval reads at most k distinct effective selectors (ignore instructions with equal public branch permutations), evaluate all assignments on that support. A constant summary is exact. For each public predicate p, compare against p's truth table over the union of that support and supp(p); accept the factorization only if every assignment agrees. This uses at most 2^(2k) evaluations/comparisons per p. Equivalently, for predicates with essential support and nonconstant output, only p with support contained in the interval support need be tested. This orients the endpoints without guessing true vs false.

2. If both exterior instructions use the same selector v and the interior has an exact summary, then
    F_[l,r](t)=Q_l(t_v) Y_(p(t)) Q_r(t_v)
or the same with constant Y. Evaluate over supp(p) union {v}, or just {v} for a constant. Reclassify against all public predicates by enumerating support unions as in step 1. This is exact even if the exterior instructions do not look inverse under public gauges. No other selector dependence is possible by induction.

One summary per interval suffices: all exact summaries compute the same total function, so either yields exactly the same exterior composition. Every real padded atomic interval is recognized: its unpadded core has effective support <=k. Each outer pair reads the same selector, and in the unmasked word conjugates the previous endpoints e,a_B by a centralizer element. Thus it preserves the atom predicate. Gauges telescope and replace endpoints by r_left^(-1) e r_right and r_left^(-1) a_B r_right. Induction recognizes every nested pair, irrespective of how many selectors the whole padded word reads. The same holds for inverse atom occurrences.

Construct a public DAG on positions 0,...,L: edge l -> r+1 whenever [l,r] has any certified summary. It has a path 0 to L because the actual hidden padded-atom concatenation gives one. Use reachability to pick ANY path. Multiply constant endpoints or Y1 for every predicate summary. Call this V.

On TRUE choose an actual qualifying certificate only for the proof, not the attacker. Its trace t* makes every predicate in P true. Every edge on the chosen path computes exactly its interval evaluation on t*, even if the edge crosses a private boundary or is classified as a different predicate than the compiler atom. Therefore V=F_[0,L-1](t*)=r_0^(-1) a r_L, the exact coordinate target. No unique parse, secret label, private gauge or witness needed. Repeat separately for every independent coordinate, recover V*, then K and S by public wrap operations. This is a classical full-public hard-TRUE failure before QPT/sibling-capsule issues. No hash collision, source or native forgery, or volunteered attacker representation. FALSE recovery via arbitrary parse is not claimed.

Naive runtime is polynomial: O(L^2) intervals, each direct evaluation O(L 2^k) and each predicate comparison O(2^(2k+1)) on support unions; sandwich uses constant-size endpoint products. Multiply by |P| and number of coordinates. No assumption that the joint reachable tuple set is small. This is specifically an attack on this grammar, not all hidden permutation programs or hash-only WKEM.

## Next repair and unresolved operation

The DP's premise is a complete cover by intervals with publicly certifiable local semantics. Increasing dummy support, hiding boundaries, changing atom order, using new commutator factors or more independent coordinates does not remove it. Escape would require a public compiler whose true endpoint depends inseparably on global original trace consistency, with no such interval cover. For example, interleave noncentralizing input-dependent wide-state transformations with the actual computation so no padded atom returns two fixed local values at a public interval. But moving a noncentralizing conjugator around an atom changes its true endpoint to D(t)^(-1) a_B D(t), which varies across traces. Conjugation cancellation at the next stage must remove this dependence across distinct original witnesses while hiding target and serializing transitions without secret evaluator keys. Revealing corrections or assuming a witness-dependent hidden evaluator is not an independent solution. No such global correction algorithm or joint simulator has been obtained. Do not repeat local padding or group size changes.

## Executed bounded regression and provenance

The code below actually ran in the V8 computation tool. A synthetic two-predicate conjunction over eight bits checks the hidden-boundary/wide-padding compiler and exact parser. It enumerates S5 and chooses distinct randomized compiler instances, clause orders, conjugating powers and gauges; the scanner receives public sequences and predicates, never boundaries or private targets. Every trace assignment is checked against the compiler's two endpoints before comparing the scanner's recovered target.

An initial run terminated with Error: no segmentation at scan; it counted the dummy selector of a branch-independent constant instruction as a real dependency (the NOT compiler chose selector 0). The only checker change was in the support loop: count the selector only when P[r][1]!==P[r][2]. This is sound because equal branch permutations have identical effects and equality is invariant under boundary masking. The failed run is not counted as passed. The corrected run below executed separately.

No source consensus fixture, source hardness, actual SHA, native signature, QPT reduction, malicious setup or endpoint composition was tested. No agent invoked. The exact attack is the reason to reject the repair, not the test counts.

Exact corrected checker (call checker()):

```js
function checker(){
  let seed=0x7152ab3d;
  const rnd=n=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return (seed>>>0)%n};
  function perms(a){return a.length===0?[[]]:a.flatMap((x,i)=>perms(a.filter((_,j)=>i!==j)).map(p=>[x,...p]));}
  const g=perms([0,1,2,3,4]), index=new Map(g.map((p,i)=>[p.join(""),i]));
  const M=g.map(a=>g.map(b=>index.get(b.map(x=>a[x]).join("")))), e=0;
  const inv=g.map((_,i)=>M[i].indexOf(e)), mul=(a,b)=>M[a][b];
  const pow=(a,n)=>{let r=e;while(n--)r=mul(r,a);return r};
  const cyc=g.map((_,i)=>i).filter(a=>a!==e&&pow(a,5)===e);
  const comm=(a,b)=>mul(mul(mul(a,b),inv[a]),inv[b]);
  const pairs=new Map(cyc.map(a=>[a,cyc.flatMap(b=>cyc.filter(c=>comm(b,c)===a).map(c=>[b,c]))]));
  if([...pairs.values()].some(p=>!p.length))throw Error("commutator");
  const choose=a=>{const p=pairs.get(a);return p[rnd(p.length)]};
  const reverse=p=>p.slice().reverse().map(([v,a,b])=>[v,inv[a],inv[b]]);
  const cat=(...p)=>p.flat();
  function word(f,a){
    if(typeof f==="number")return [[f,e,a]];
    if(f[0]==="not")return cat(reverse(word(f[1],a)),[[0,a,a]]);
    let [b,c]=choose(a), l=f[1],r=f[2];if(rnd(2)) [l,r]=[r,l];
    const P=word(l,b),Q=word(r,c);
    return cat(P,Q,reverse(P),reverse(Q));
  }
  const n=8,k=2, forms=[0,["not",["and",["not",1],["not",2]]]];
  const preds=[{s:1,fn:x=>x&1},{s:6,fn:x=>Number(Boolean(x&6))}];
  const pop=x=>{let n=0;for(;x;x&=x-1)n++;return n};
  function wrapped(i,a){
    const v=Array.from({length:n},(_,i)=>i);
    for(let j=n-1;j>0;j--){const t=rnd(j+1);[v[j],v[t]]=[v[t],v[j]];}
    const D=v.map(j=>[j,e,pow(a,1+rnd(4))]);
    return cat(reverse(D),word(forms[i],a),D);
  }
  const evaluate=(P,x,l=0,r=P.length-1)=>{let a=e;for(let i=l;i<=r;i++){const [v,b,c]=P[i];a=mul(a,x&(1<<v)?c:b)}return a};
  function recognize(s,ev){
    const xs=[];let x=s;for(;;){xs.push(x);if(x===0)break;x=(x-1)&s;}
    const ys=xs.map(ev);
    if(ys.every(y=>y===ys[0]))return {p:-1,lo:ys[0],hi:ys[0]};
    for(let i=0;i<preds.length;i++){
      const p=preds[i];if((p.s&s)!==p.s)continue;
      let lo=-1,hi=-1,ok=true;
      for(let j=0;j<xs.length;j++){
        if(p.fn(xs[j])){if(hi!==-1&&hi!==ys[j])ok=false;hi=ys[j]}
        else{if(lo!==-1&&lo!==ys[j])ok=false;lo=ys[j]}
      }
      if(ok&&lo!==-1&&hi!==-1)return {p:i,lo,hi};
    }
    return null;
  }
  function scan(P){
    const L=P.length, T=Array.from({length:L},()=>Array(L).fill(null));
    let direct=0,sandwich=0;
    const supports=Array.from({length:L},()=>Array(L).fill(0));
    for(let l=0;l<L;l++){let s=0;for(let r=l;r<L;r++){if(P[r][1]!==P[r][2])s|=1<<P[r][0];supports[l][r]=s;}}
    for(let len=1;len<=L;len++)for(let l=0;l+len<=L;l++){
      const r=l+len-1,s=supports[l][r];
      if(pop(s)<=k){T[l][r]=recognize(s,x=>evaluate(P,x,l,r));if(T[l][r])direct++;}
      if(!T[l][r]&&len>=3&&P[l][0]===P[r][0]&&T[l+1][r-1]){
        const I=T[l+1][r-1],v=P[l][0],u=(1<<v)|(I.p<0?0:preds[I.p].s);
        T[l][r]=recognize(u,x=>{
          const bit=x&(1<<v)?2:1,mid=I.p<0?I.lo:preds[I.p].fn(x)?I.hi:I.lo;
          return mul(mul(P[l][bit],mid),P[r][bit]);
        });if(T[l][r])sandwich++;
      }
    }
    const prev=Array(L+1).fill(-1);prev[0]=0;
    for(let r=1;r<=L;r++)for(let l=0;l<r;l++)if(prev[l]>=0&&T[l][r-1]){prev[r]=l;break;}
    if(prev[L]<0)throw Error("no segmentation");
    let end=L,path=[];while(end){const l=prev[end];path.unshift(T[l][end-1].hi);end=l;}
    return {target:path.reduce(mul,e),direct,sandwich,segments:path.length};
  }
  const out=[];
  for(let j=0;j<6;j++){
    const a=cyc[rnd(cyc.length)],[b,c]=choose(a),i=rnd(2);
    const A=wrapped(i,b),B=wrapped(1-i,c),P=cat(A,B,reverse(A),reverse(B));
    const masks=Array.from({length:P.length+1},()=>rnd(g.length));
    const Q=P.map(([v,b,c],i)=>[v,mul(mul(inv[masks[i]],b),masks[i+1]),mul(mul(inv[masks[i]],c),masks[i+1])]);
    const target=mul(mul(inv[masks[0]],a),masks[P.length]);
    const reject=mul(inv[masks[0]],masks[P.length]);
    for(let x=0;x<(1<<n);x++){
      const expect=preds.every(p=>p.fn(x))?target:reject;
      if(evaluate(Q,x)!==expect)throw Error("compiler correctness");
    }
    const got=scan(Q);if(got.target!==target)throw Error("wrong extracted endpoint");
    out.push({program:j,instructions:Q.length,...got,expected:target});
  }
  return out;
}
```

Captured output:
```json
[
  {
    "program": 0,
    "instructions": 84,
    "target": 49,
    "direct": 34,
    "sandwich": 28,
    "segments": 4,
    "expected": 49
  },
  {
    "program": 1,
    "instructions": 84,
    "target": 12,
    "direct": 30,
    "sandwich": 30,
    "segments": 4,
    "expected": 12
  },
  {
    "program": 2,
    "instructions": 84,
    "target": 60,
    "direct": 36,
    "sandwich": 26,
    "segments": 4,
    "expected": 60
  },
  {
    "program": 3,
    "instructions": 84,
    "target": 75,
    "direct": 34,
    "sandwich": 28,
    "segments": 4,
    "expected": 75
  },
  {
    "program": 4,
    "instructions": 84,
    "target": 70,
    "direct": 28,
    "sandwich": 30,
    "segments": 4,
    "expected": 70
  },
  {
    "program": 5,
    "instructions": 84,
    "target": 86,
    "direct": 28,
    "sandwich": 30,
    "segments": 4,
    "expected": 86
  }
]
```

No ordinary PR comment or claim of qualifying progress. The original hash-only release and joint simulator/extractor remain missing. Preservation uses one additive research path only. Commit metadata does not expose a tree SHA/parent; the contents API is used after a fresh head and exact-path absence check, with exact readback and compare requested. No force or overwrite.
