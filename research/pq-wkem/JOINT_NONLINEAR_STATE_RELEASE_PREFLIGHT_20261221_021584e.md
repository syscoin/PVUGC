# Succinct nonlinear joint-state conjugation — original-source release construction/repair preflight

2026-12-21. Actual starting head 021584e4522d5b897b14a0ab7c2bdde7672e83ae, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read metadata, returned substantive comments through R225, exact latest commit filename, IRREVERSIBLE_TRANSFORMATION_RELEASE_PREFLIGHT_20261221_8738254.md (blob 0bb997d5f12ab9e47edf72549874332545f2c11b), SEMANTIC_OVERWRITE_SAMPLER_PREFLIGHT_20261221_4da7128.md and CROSSED_FREE_WORD_RELEASE_PREFLIGHT_20261221_53ca51a.md at that ref. Bounded commit searches for Toffoli, joint state, reversible frame returned no matches; this is not novelty proof. First diagnostic executed successfully; following absent-path lookup threw NOT_FOUND HTTP 404 before the write was invoked. Rechecked actual head unchanged and target path absent with explicit 404 handling; reran identical diagnostic. No external research, new Core claim or automation change.

## Selection before implementation

The missing operation is public recovery of the SAME hidden Build-time hash input from every qualifying ORIGINAL certificate, covering all three grounds. The preceding irreversible whole-transformation representation exposes polynomial-domain tables, whose fibers and independent pointwise reachability recover the target. Here the mathematical change is a single joint m-bit state (exponential domain), coupled by dense nonlinear bijections with polynomial-size explicit transition circuits. The pointwise table recovery no longer scales; maps are irreversible, so the free-word commutator does not apply. There are no separately issued intermediate labels (R289) and no private low-degree additive evaluator on invalid traces (R327). This is a compact joint-state representation, not another coefficient basis for that additive evaluator. The question is whether the full public description can hide its target.

Conditionally compile the entire bounded original relation into a conjunction F of m nonempty clauses over n global variables (original witness and deterministic verifier trace); standard local-gate equivalences plus asserted output give this interface for a bounded deterministic Boolean verifier. All three independently sufficient OR grounds, source authentication and relevance/maturity and claim context must be inside F. Every qualifying original witness lifts to satisfying bits and every satisfying assignment projects to a qualifying original witness. No actual original-source compiler is claimed/tested here. Replace any empty clause by contradictory unit clauses if needed.

## A. Explicit public Build/Open at the clause interface

For choice b of global bit j, define hit vector h(j,b) whose ith coordinate is one iff the choice satisfies a literal of clause i. Semantic joint transition A(j,b)(s)=s OR h(j,b) on the whole m-bit state, initially zero. After all n choices, the state is 1^m iff F is satisfied. Each A is affine over F2 (force certain coordinates to one, leave the rest unchanged).

Choose independent random invertible affine maps and quadratic shear masks M_j=B_j o S_j o A'_j, for j=0..n, with S_j(u,v)=(u,v XOR q_j(u)) for a partition of state bits and a quadratic vector q_j. The shear is its own inverse; M_j and its inverse both have algebraic degree at most two. These are coordinate encodings, not group hardness. Publish initial state M_0(0) and the ordinary expanded squarefree algebraic normal forms for

  P(j,b)=M_j o A(j,b) o M_(j-1)^(-1), j=1..n.

Each output has degree <=4. Symbolic bounded-degree substitution, using x_i^2=x_i, constructs the coefficients in polynomial time: at most O(m^4) monomials per output and polynomially many multiplication terms. No secret factors or inverse maps are published. No ideal evaluator or exponential table in this algorithm.

Build sets K=M_n(1^m), E=sigma_cancel XOR H_expand(ctx,K), where ctx includes all original claim, protocol/chain, source anchor, maturity/window, replay, safe fixed message/native VK, capsule ID and other stipulated bindings, with typed domain separation and counter expansion. Open computes the honest complete trace from a qualifying original witness and iterates the explicit P(j,z_j) beginning at M_0(0). Masks telescope, so every satisfying trace yields exactly K and unmasks the same supplied frozen capability. This is correctness at the stated interface, not a cryptographic hiding claim, native signature construction or source verifier audit.

## B. New public-view failure of the coupled nonlinear representation

Despite not having polynomially many states, it exposes sampled images of semantic subcubes. The following uses only public transition evaluations on arbitrary joint-state vectors; it does not learn the private mask coefficients, ask an invalid-trace oracle for secret evaluations, use a transition inverse or assume a volunteered representation.

Generalize the degrees of final M_n and its inverse to fixed d,e (both two here). For each j,b let Q(j,b) apply P(j,b) to arbitrary input then P(k,0) for all k>j. Uniform encoded input maps to a uniform decoded input because M_(j-1) is a permutation. Thus the Q output distribution is exactly M_n of a uniform subcube whose fixed-to-one set I(j,b) is the union of hit coordinates of j,b and later zero choices. Every image contains K. The union of all I(j,b) covers every clause coordinate, since every clause is nonempty. The attacker need not know these sets.

Put D=d*e, N=sum_{k=0}^{min(D,m)} binom(m,k). Define V(j,b) as the F2 space of all multilinear degree <=D polynomials in encoded output y vanishing on the Q(j,b) image; V is the sum of those spaces. All elements vanish at K. In fact y_l+K_l is in V for every output coordinate l.

Proof: f_l(s), coordinate l of M_n(s), has degree <=d. Write f_l(s)+f_l(1^m)=sum_i (s_i+1) a_i(s), with deg a_i<=d-1: for each monomial prod_{i in J} s_i, telescope prod s_i+1 by replacing the coordinates one at a time, producing (s_i+1) times the preceding factors. Extend linearly. Substitute s=M_n^{-1}(y). Every summand is a polynomial of degree <=e*d after Boolean reduction, and vanishes on any image whose I includes i. Choose such an image for each i (exists by coverage). Thus the sum belongs to V and is precisely y_l+K_l. Conversely the other linear polynomial y_l+1+K_l and constant 1 cannot belong to V because they do not vanish at K.

Learn each V(j,b) by public sampling. Lift sampled outputs to their N-dimensional vectors of squarefree monomials through degree D. Nullspace of the sample matrix consists of polynomials vanishing on all samples. A nonzero Boolean polynomial of degree r has relative support >=2^(-r) on a uniform cube: induct on degree, take a variable in a highest-degree monomial; its derivative has degree r-1, and a nonzero derivative forces one nonzero original value among the two choices; the constant case is immediate. A degree <=D polynomial not vanishing identically on the Q image composes with M_n and the subcube restriction to a nonzero degree <=D*d polynomial. Hence it has nonzero sample probability >=2^(-D*d). With T=ceil(2^(D*d)*(N ln 2+ln(2n)+lambda ln 2)) independent uniform input samples per Q, union bound over <=2^N polynomials and 2n maps bounds any false nullspace membership probability by 2^(-lambda). True vanishing polynomials always pass. All of this is classical polynomial time for fixed d,e; not an efficiency claim. Sum the recovered bases, test membership of y_l and y_l+1, and read K_l from the unique one belonging to V. No mask factors or semantic coordinates need to be recovered. The exact K and thus sigma are recovered with overwhelming probability even on FALSE, not just on hard-TRUE. Neither hashing K nor native EUF prevents disclosure of the exact supplied signature. No claim about actual source verifier defects, concrete SHA or QROM security.

## C. Repair selection and handoff

Raising a fixed degree, changing basis, densifying masks, adding separable checks or moving the hash cannot repair this construction. Reject these variants before fixtures. A meaningful change would require a high-degree succinct final encoding/inverse (degree unbounded in security parameter, invalidating this polynomial learning argument), or a change to semantic images that destroys the displayed ideal-membership identity. Iterated nonlinear bijections can raise degrees, but ANF expansion no longer has a polynomial bound; merely publishing the private encoding/decoding factors as subcircuits exposes the secret coordinates. A new actual compiler would need compact high-degree transitions whose full public syntax and arbitrary off-path evaluations admit a joint simulator without exposing the decoder; claiming those factors are opaque is not a construction. This is a specific obstruction to the proposed representation, not a general impossibility theorem for hash-only WE. No full original-source construction, QPT theorem, malicious setup or auxiliary/sibling-capsule composition is supplied. No changes to R316 maturity correction, R225 endpoint scope, three grounds or separate one-honest N-of-N boundary.

## Executed finite diagnostic

The following self-contained V8 checker was executed twice with identical output. Deterministic mask coins are for reproducibility only. The fixed three-variable, six-clause FALSE fixture uses exhaustive six-bit evaluation to get ANFs by Boolean Moebius transform and the exact image vanishing spaces; it is not an implementation of general symbolic polynomial setup or randomized sampling. The attack only reads serialized ANF arrays (the fixture dimension and number of rows are public). No hash, native signature, actual source history, QPT simulator or independent agent tested. No parameter sweep.

```js
function diagnostic(){
 const m=6,n=3,limit=1<<m,all=limit-1;
 const F=[[1],[-1],[2,3],[-2,3],[1,-3],[-1,-3]];
 const assert=(p,msg)=>{if(!p)throw Error(msg)};
 const pop=x=>{let c=0;while(x){x&=x-1;c++}return c};
 let seed=173;const next=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed>>>8};
 function affine(){
  const ops=[];for(let k=0;k<24;k++){let a=next()%m,b=next()%m;if(a===b)b=(b+1)%m;ops.push([a,b]);}
  const t=next()&all;
  const step=(x,[a,b])=>x^(((x>>a)&1)<<b);
  return {f:x=>ops.reduce(step,x)^t,g:x=>ops.slice().reverse().reduce(step,x^t)};
 }
 function mask(){
  const A=affine(),B=affine();
  const shear=x=>x^((((x&1)&&((x>>1)&1))?1:0)<<3)^((((x>>1)&1)&&((x>>2)&1)?1:0)<<4)^((((x&1)&&((x>>2)&1))?1:0)<<5);
  return {f:x=>B.f(shear(A.f(x))),g:x=>A.g(shear(B.g(x)))};
 }
 const M=Array.from({length:n+1},mask);
 for(const a of M)for(let x=0;x<limit;x++)assert(a.g(a.f(x))===x,"mask inverse");
 function serialize(f){
  const a=Array.from({length:limit},(_,x)=>f(x));
  for(let j=0;j<m;j++)for(let x=0;x<limit;x++)if(x&(1<<j))a[x]^=a[x^(1<<j)];
  return a.flatMap((v,x)=>v?[[x,v]]:[]);
 }
 const hit=(j,b)=>F.reduce((acc,c,i)=>acc|(c.includes(b?j+1:-j-1)?1<<i:0),0);
 const rows=JSON.parse(JSON.stringify(Array.from({length:n},(_,j)=>[0,1].map(b=>serialize(x=>M[j+1].f(M[j].g(x)|hit(j,b)))))));
 const ev=(poly,x)=>poly.reduce((v,[q,c])=>((x&q)===q?v^c:v),0);
 let degree=0;for(const row of rows)for(const p of row)for(const [q] of p)degree=Math.max(degree,pop(q));
 assert(degree<=4,"transition degree");
 const initial=M[0].f(0),target=M[n].f(all);
 let accepting=0;
 for(let w=0;w<(1<<n);w++){
  let state=initial;for(let j=0;j<n;j++)state=ev(rows[j][(w>>j)&1],state);
  const good=F.every(c=>c.some(l=>((w>>(Math.abs(l)-1))&1)===+(l>0)));
  assert((state===target)===good,"ordered completeness and soundness");
  if(good)accepting++;
 }
 assert(accepting===0,"FALSE fixture");
 function recover(publicRows){
  const mon=Array.from({length:limit},(_,x)=>x).filter(x=>pop(x)<=4),N=mon.length;
  const bits=mon.map((_,i)=>1n<<BigInt(i));
  const feat=x=>mon.reduce((a,q,i)=>((x&q)===q?a|bits[i]:a),0n);
  const basis=vs=>{const B=bits.map(()=>0n);for(let v of vs)for(let p=0;p<N;p++)if(v&bits[p]){if(B[p])v^=B[p];else{B[p]=v;break;}}return B;};
  const red=(B,v)=>{for(let p=0;p<N;p++)if(B[p]&&(v&bits[p]))v^=B[p];return v};
  const parity=x=>{let p=0;while(x){x&=x-1n;p^=1;}return p;};
  const nulls=B=>{const out=[];for(let q=0;q<N;q++)if(!B[q]){
   let v=bits[q];for(let p=N-1;p>=0;p--)if(B[p]&&parity(B[p]&v))v|=bits[p];out.push(v);
  }return out;};
  const V=[];for(let j=0;j<n;j++)for(let b=0;b<2;b++){
   const image=[];for(let x=0;x<limit;x++){let y=ev(publicRows[j][b],x);for(let k=j+1;k<n;k++)y=ev(publicRows[k][0],y);image.push(feat(y));}
   V.push(...nulls(basis(image)));
  }
  const B=basis(V);assert(red(B,1n)!==0n,"constant must not vanish");
  let r=0;for(let i=0;i<m;i++){
   const e=bits[mon.indexOf(1<<i)];
   if(red(B,e)===0n)continue;
   assert(red(B,e^1n)===0n,"unique linear coordinate");r|=1<<i;
  }
  return {recovered:r,featureCount:N,vanishingSpanDimension:B.filter(x=>x!==0n).length};
 }
 const R=recover(rows);assert(R.recovered===target,"exact target recovery");
 return {F,accepting,initial,target,maxTransitionDegree:degree,...R};
}
console.log(JSON.stringify(diagnostic()));
```

Captured output:
```json
{
  "F": [
    [
      1
    ],
    [
      -1
    ],
    [
      2,
      3
    ],
    [
      -2,
      3
    ],
    [
      1,
      -3
    ],
    [
      -1,
      -3
    ]
  ],
  "accepting": 0,
  "initial": 43,
  "target": 18,
  "maxTransitionDegree": 3,
  "recovered": 18,
  "featureCount": 57,
  "vanishingSpanDimension": 56
}
```

No qualifying constructive advance. No ordinary PR comment. This is additive create-only preservation after head check, not an atomic expected-head lease. Commit/readback verification is separate from research progress.
