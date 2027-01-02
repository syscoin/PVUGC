# Overlap-annihilating exact-cover release and compressed exterior tokens — 2026-12-13

Nonqualifying construction/repair iteration. Actual start syscoin/PVUGC PR #1 4e669b3ee9150a28d171b7e2fc5698d2b50de5bc, open/draft/unmerged on research/pq-wkem-validation-20260918. Read metadata, recent substantive discussion (R153/R176/R177/R225), exact NATIVE_CHAIN_FRONTIER_RELEASE_20261213_667049a.md (blob a5c33f1ee38add1b6f3e64f9dd2b161b8c9a71b0), STREAMING_TRACE_FS_CORRELATION_20261213_18c52a5.md, OFFLINE_ACCEPT_SHARE_BEAVER_20261213_51f3b9b.md, REVERSE_SIMULATOR_TAPE_COUPLING_20261213_9bc77d6.md and PROJECTED_CNF_BACKBONE_RELEASE_20261213_76e1bcc.md. No web/external literature, new Core claims, native signing implementation, agents or source fixture. No claim of exhaustive archival novelty.

## Selection and exact missing operation

Retain the entire ORIGINAL R_x(w), all three independently sufficient OR grounds, authenticated and claim-relevant admission, ancestry, maturity/work, window and safe fixed endpoint. Use a witness-preserving reduction to Exact Cover as an abstract mathematical interface: for a bounded Boolean verifier, a polynomial transformation supplies universe U=[n], sets S_1,...,S_m, an efficient map from each satisfying original w to a disjoint family covering U, and a decoder back to an ORIGINAL w from any exact cover. This is the usual NP-completeness style reduction obligation; the actual Core/source reduction has not been implemented. Require full context u to bind claim/outpoint, source/chain IDs and baseline, all prescribed source policy, exact native VK/message, safe cancellation endpoint, capsule ID, replay/reset/deadline and the R225 scope choice.

The missing operation is to turn a genuine exact cover induced by an original certificate into one fixed secret product K, not into an independently selected tape or locally reusable encrypted occurrence label. The mathematical change relative to the previous additive/group carrier attacks is **annihilation of overlaps**: multiply public set tokens in a commutative noninvertible algebra so an element occurring twice forces the product to zero. Ordinary group products and XOR permit cancellation of repeated coordinates, and the closest affine attack cannot be transferred by simply dividing by a nonunit. The intended raw release would depend on one disjoint full cover; one cannot just sum all available local labels. This is not an assertion that the new representation is secure. Reject ordinary additive/multiplicative-unit incidence encodings before implementation; do not retune those. Examine a concrete noninvertible repair and its compressed representation.

## A. Correct but exponential literal algebra

Let F=GF(2^lambda) and use A=F[X_1,...,X_n]/(X_1^2,...,X_n^2). For random nonzero scalars a_i, let z_i=a_i X_i. A token T_j=product_{i in S_j} z_i. Build knows Z=product_i z_i, publishes the T_j and E=sigma_cancel XOR XOF(mask||u||encode(Z),len(sigma_cancel)), canonical exact signature checking data and VK/M. Open maps a genuine original w to exact cover J, multiplies T_j for j in J, obtains Z, unmasks. Overlap kills a product. This is exact same-output correctness for every cover, with no canonical cover requirement. It is not an implementable practical public release: the obvious sparse representation exposes individual set scalar products (the previous multiplicative incidence attack applies); the faithful general algebra dimension is exponential.

For the latter point, in ANY unital commutative F-algebra with z_i^2=0 and product of all z_i nonzero, all 2^n squarefree monomials are linearly independent. In a nontrivial linear dependence choose an inclusion-minimal index subset I with nonzero coefficient, multiply by the product of z_k for k outside I. Every term whose index set is not contained in I vanishes because it repeats a factor. All strict-subset terms have zero coefficient by minimality. The remaining term is the nonzero coefficient times the full nonzero product, a contradiction. Thus replacing the full multiplication table by faithful polynomial-dimensional matrices does not implement this exact overlap rule with independent nonzero full product. This is a representation bound, not a claim that succinct data types or all source-dependent encoders are impossible. The actual repair is below, bypassing the explicit algebra dimension by storing only decomposable elements.

## B. Succinct decomposable exterior-product repair

Sample a uniform invertible n by n matrix A over F before any source witness exists (resample random columns until independent), with columns v_i. Let P_j be the exterior product of v_i for i in S_j in public increasing index order. In characteristic 2 the exterior product is commutative on homogeneous elements and a repeated v_i annihilates the product. Store a decomposable degree-k wedge as (B,c), with B an ordered canonical basis of its k-dimensional subspace and c the nonzero scalar relating the wedge to that basis's exterior product. Zero has a separate encoding. Build forms each P_j by row/column elimination, computes D=det A and E=sigma_cancel XOR XOF(mask||u||encode(D),len(sigma_cancel)), and publishes all P_j, E, exact native checking data, VK/M and context. Never publish A or D. Empty set tokens can be omitted. Classical Build uses polynomial field operations and ordinary hash/XOF. Given an ORIGINAL w, public Open obtains its exact cover, multiplies those P_j by concatenating their basis columns, reducing to canonical basis and multiplying by the basis-change determinant (zero on dependence). The final top wedge's scalar relative to the standard ordered basis is D. Hence all covers obtain the exact same mask and signature. No hidden evaluator and no exponential exterior vector is required for this particular compressed representation. This is a genuine nonlinear public evaluator, but its security must survive what its serialization reveals.

### Full-public attack on the compressed repair

The serialization exposes V_j=span{v_i:i in S_j}. It also exposes the exterior scale of that entire subspace, but not necessarily the individual columns. An arbitrary public attacker can recover the hidden block determinant products without finding an exact cover, as follows.

Define incidence pattern P_i={j:i in S_j}. Group elements with identical pattern into classes C_P. All patterns and dimensions are public from the Exact Cover instance. For every occurring pattern P define

    W_P = intersection_{j in P} V_j
        = span{v_i : P subseteq P_i};
    L_P = sum_{Q occurring, Q strict superset P} W_Q
        = span{v_i : P strict subset P_i}.

For empty P take W_P=F^n. Both identities follow because the v_i form a basis, so intersections and sums of coordinate subspaces in that basis correspond to intersection and union of index sets. Compute W_P,L_P by public field elimination. Choose an ordered basis B_P of a complement of L_P in W_P. This is possible with exactly |C_P| columns. Concatenate all B_P in an order of patterns with strict supersets earlier. The resulting B is an invertible matrix: in the hidden v_i basis it is block triangular with invertible diagonal blocks, each B_P having entries only in class P or strict supersets. Its inverse preserves the same triangular incidence order (or derive this by back substitution). In B coordinates, the original v_i for class C_P therefore have an invertible diagonal block M_P and entries only in supersets of P. Let alpha_P=det(M_P) (unknown). Then

    D = det(B) * product_P alpha_P.

For each set S_j, B_j' obtained by concatenating B_P for j in P is a public basis of V_j: its number of columns is |S_j| and all its columns lie there. The restriction of the original columns in S_j to this basis is block triangular with diagonal blocks M_P for j in P (all supersets also contain j). Since characteristic is 2, ordering signs disappear. Convert the published P_j to its scalar d_j relative to wedge(B_j') by multiplying the published scale by the public determinant of the canonical-to-B_j' basis change. The resulting identity is exact:

    d_j = product_{P : j in P} alpha_P.

Thus the overlap-annihilating exterior operation itself did avoid the original group cancellation attack, but this **particular polynomial serialization** gives a new efficient route to a multiplicative incidence system on hidden block determinants. We are not treating the original exterior tokens as units or assuming their coordinates are the original secret columns.

Let I be the public 0/1 incidence matrix with rows P, columns j and I[P,j]=1 iff j in P. Solve I e = 1 modulo q-1 (q=2^lambda). This is a modular linear system over integers; a polynomial-bit Smith normal form algorithm gives a solution when one exists, by solving the resulting single-variable congruences using gcd/extended Euclid and transforming back. No field-order factorization or discrete logarithm required. Equivalently an actual exact cover supplies an integer solution, but the attacker does not need that 0/1 solution. In every TRUE instance a modular solution exists because a cover supplies one. For any such e,

    product_j d_j^{e_j} = product_P alpha_P,
    D = det(B) * product_j d_j^{e_j}.

Every alpha_P and d_j is nonzero, so exponent arithmetic modulo q-1 is legitimate even though the original wedge algebra contains nonunits. Polynomial public raw recovery of D decrypts the exact frozen sigma, without the original witness, on all TRUE instances of this representation. On a hard-TRUE distribution the recovery does not entail obtaining an ORIGINAL certificate by the given algorithm. A general reduction from this recovery to a source witness would imply efficient original witness finding on that distribution; we do not make that inference. This attack is classical and thus within arbitrary QPT. It does not claim a discrete-log break or an attack on SHA, nor any theorem about arbitrary compressed algebra representations. It also does not assert that every FALSE instance has a modular solution.

### Explicit FALSE counterexample and bounded check

For U={1,2,3} and sets {1,2},{1,3},{2,3}, no exact cover exists (all sets have even size, universe has odd size). The three nonzero public pair wedges reveal their planes; pairwise intersections recover the three column lines. Choose any nonzero representatives b_i of those lines. Public pair scales d12,d13,d23 relative to wedge(b_i,b_j) have product (alpha_1 alpha_2 alpha_3)^2. In characteristic 2 square root is public, exponent 2^(lambda-1), since q-1 is odd. Recover det(A)=det(B)*sqrt(d12*d13*d23). This is an exact FALSE recovery for this exact-cover example and sampler. It is not a demonstration that the actual source-to-Exact-Cover compiler outputs this specific false instance; the universal hard-TRUE argument above does not depend on the counterexample. One local deterministic V8 checker executed this concrete serialization/recovery for GF(16), with wedge coordinates represented by the three pairwise minors (cross product in characteristic 2). Its attack function receives only public pair wedges; the builder's columns and determinant are outside its arguments and body. It checks an algebraic example, not native or QPT security.

```js
function checker() {
  // GF(16), x^4+x+1; all arithmetic local, no libraries.
  const mul=(a,b)=>{let c=0;while(b){if(b&1)c^=a;b>>=1;a<<=1;if(a&16)a^=19;}return c;};
  const pow=(a,e)=>{let r=1;while(e){if(e&1)r=mul(r,a);a=mul(a,a);e>>=1;}return r;};
  const dot=(a,b)=>a.reduce((z,v,i)=>z^mul(v,b[i]),0);
  const cross=(a,b)=>[mul(a[1],b[2])^mul(a[2],b[1]),mul(a[2],b[0])^mul(a[0],b[2]),mul(a[0],b[1])^mul(a[1],b[0])];
  const normalize=a=>{const v=a.find(x=>x!==0);if(v===undefined)throw Error("zero");return a.map(x=>mul(x,pow(v,14)));};
  const same=(a,b)=>a.every((v,i)=>v===b[i]);
  const v=[[1,2,4],[3,1,5],[7,6,1]];
  const target=dot(v[0],cross(v[1],v[2]));
  if(!target)throw Error("singular builder");
  const publicTokens=[cross(v[0],v[1]),cross(v[0],v[2]),cross(v[1],v[2])];
  // Attack input only: three public pair wedges; no original columns.
  function attack(p){
    const b=[normalize(cross(p[0],p[1])),normalize(cross(p[0],p[2])),normalize(cross(p[1],p[2]))];
    const pairs=[[0,1],[0,2],[1,2]];
    const d=pairs.map(([i,j],t)=>{
      const c=cross(b[i],b[j]),k=c.findIndex(z=>z!==0);
      const s=mul(p[t][k],pow(c[k],14));
      if(!same(p[t],c.map(z=>mul(z,s))))throw Error("not same wedge");
      return s;
    });
    const scalar=pow(d.reduce(mul,1),8);
    return {basis:b,scalars:d,scalar,recovered:mul(scalar,dot(b[0],cross(b[1],b[2])))};
  }
  const a=attack(publicTokens);
  if(a.recovered!==target)throw Error("recovery failed");
  // All three sets have size two, so no exact cover of three elements.
  return {publicTokens, ...a, target, exactCover:false};
}
console.log(checker());
```

Actual output: {"publicTokens":[[14,9,7],[9,14,8],[12,11,13]],"basis":[[1,2,4],[1,14,3],[1,7,6]],"scalars":[3,7,9],"scalar":9,"recovered":8,"target":8,"exactCover":false}

## Joint simulator and next equation

There is a serialized classical-PPT Build and Open for this *abstract exact-cover interface*, including every-cover same output, but the full public view explicitly gives the attacker the same output even without a cover. A simulator cannot establish the required hard-TRUE security for this sampler; the above false example also distinguishes hidden-message hybrids when that instance is used. Native context correlations and auxiliary/sibling capsules do not repair an attack that already uses the full public capsule itself. Exact sigma recovery is distinct from arbitrary accepted signature forgery, and no separate forgery reduction is established. No claim of an ORIGINAL secure release, concrete consensus validation, malicious distributed setup, pre-funding capsule correctness, QROM proof, or concrete SHA security.

A further meaningful repair would need polynomial serialized representations of decomposable tokens with public multiplication for **arbitrary disjoint interleaved subsets** but no public subspace/scale recovery enabling the block-determinant attack, and a jointly simulatable arbitrary-recovery-to-ORIGINAL reduction. Public coordinate change on every token does not help when the inverse/normalization map is public; if the coordinate changes are secret, the actual cross-token wedge evaluator must be supplied. Merely hiding the canonical basis behind a secret evaluator does not implement it. Do not iterate field sizes, sparse versus dense Pluecker coordinates, public conjugations or another incidence basis. Do not treat the exponential algebra dimension argument as ruling out all succinct encodings: B demonstrates actual succinct multiplication, and fails for a different, full-public reason.

No ordinary PR progress comment. Path checked absent (404) at exact start and PR head re-read unchanged before append; single new file via contents API (no expected-head argument), preserve concurrent work. No source or other repository writes.
