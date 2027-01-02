# Singular branching-program occurrence masking and path-lattice recovery — 2026-12-13

Nonqualifying construction/repair iteration. Actual starting syscoin/PVUGC PR #1 c7d15346836264307f4f51530dae134be32db91b, open/draft/unmerged, research/pq-wkem-validation-20260918. Read actual metadata, recent substantive discussion (R153/R176/R177/R225), exact head EXACT_COVER_EXTERIOR_RELEASE_20261213_4e669b3.md (blob 7cede4071e38c8282a9bbfdc9a212f0c83c05f57), NATIVE_CHAIN_FRONTIER_RELEASE_20261213_667049a.md, OFFLINE_ACCEPT_SHARE_BEAVER_20261213_51f3b9b.md, STREAMING_TRACE_FS_CORRELATION_20261213_18c52a5.md. No external research, new Core claim, agents, source fixture, or native implementation. No assertion of novelty across entire archive.

## Selection and missing original operation

Explore a noncommutative, globally occurrence-masked branching-program capsule. The exact missing operation is to let every genuine ORIGINAL certificate evaluate a single product yielding the fixed native mask key, even if its trace differs from every other certificate. In contrast to the previous exterior-set serialization, the matrices are ordered and generally singular, so overlapping occurrences do not simply divide out of the matrix product. In contrast to the independent occurrence label splice, introduce fresh per-variable/per-bit multiplicative masks whose product across all occurrences of that same bit is exactly one. An inconsistent sequence that switches bits within a variable does not generally reconstruct the native key: it yields a different unknown scalar times the key. The repair deliberately uses singular deterministic transition matrices, not invertible group branching programs (where determinant ratios can normalize branch-specific scalar differences, e.g. when the width is coprime to the field multiplicative order). Neither a discrete-log nor a matrix-group hardness assumption is proposed. The attack below is specific to this new serialization, deriving a path lattice in place of the previous exterior subspace attack. Do not implement the unmasked splice variant.

Retain the full ORIGINAL relation R_x(w), its three independently sufficient OR grounds, real authenticated source admission, depth/work, ancestry, claim relevance, windows and exact safe endpoint. Abstractly take its bounded polynomial Boolean circuit, introduce a Boolean trace including w and all gate wires, and constrain local gate truth tables and output acceptance in a polynomial CNF using constant-size clauses for each bounded-fan-in gate. Every original witness has a satisfying trace, and every satisfying assignment contains an original witness by projection. This is the conventional gate-by-gate construction, not a claim the actual Core/source verifier has been compiled. Sequentially checking each clause gives a width-three layered deterministic branching program: state failed is absorbing, the other two states track whether the current clause is unsatisfied or satisfied; after the last literal of each clause, either reset to unsatisfied for the next clause or enter failed. The final nonfailed state accepts. Read occurrence bits (including repeats) in public fixed order. Each transition is a zero-one matrix with one 1 per row; it need not be invertible. A consistent accepting path is precisely a satisfying trace. A locally accepting but inconsistent path is not an original witness.

## Serialized construction

Let the branching program have L occurrence positions, public variable v(i) at each, width d=3, transition M[i,b] for b in {0,1}, public starting row s and accepting column t. Work in a prime field F_p with p at least 2^256 for the abstract key sampler (no security parameter validated). Choose K uniform in F_p^*, independent uniform invertible d by d matrices G_0,...,G_L, and for every used variable v and bit b sample nonzero scalars a[i,b] at all but its last occurrence, setting the last to the inverse of the preceding product. Thus product_{i:v(i)=v} a[i,b]=1 separately for each b. A variable with one occurrence has scalar 1. Define

    left = s G_0
    A[i,b] = a[i,b] G_{i-1}^{-1} M[i,b] G_i
    right = K G_L^{-1} t.

Publish left, both matrices at each occurrence, right, the exact public statement and context u, and E=sigma_cancel XOR XOF(pad||u||encode(K),len(sigma_cancel)), with public native verification data and exact fixed VK/message. u binds all specified protocol/chain IDs, claim/outpoint, burn/amount/recipient/reserve, authorization/replay, baseline/anchors, relevant height, fork/depth/work/window/deadline/reset, exact safe endpoint, capsule ID and the R225 slot-global or genuinely activation-bound native-message choice. An actual implementation needs canonical field encodings, lengths and domain separation. Build knows sigma but not w, takes polynomial time and has polynomial serialized output. Open maps an original witness to a satisfying trace, chooses that trace's bit at every occurrence, computes left times the ordered matrices times right, and unmasks E. The telescoping G factors leave

    Y(b)=K (s product_i M[i,b_i] t) product_i a[i,b_i].

For a consistent accepted trace this is exactly K, for EVERY such trace. For a rejecting path it is zero. For an inconsistent accepting path it is nonzero but can differ from K, so the old direct splice does not itself recover K. This is actual public arithmetic, not an ideal hidden evaluator. The hash only transports the fixed native signature, and security must come from the encoded source relation; a public Open if-check cannot restrict raw matrix evaluation.

## Full-public path-lattice recovery, including singular matrices

The attempted repair fails by a different polynomial attack. Write beta_i=a[i,1]/a[i,0]. For each variable, product_{i:v(i)=v} beta_i=1. Also product_i a[i,0]=1. Hence for every locally accepting path b, independently of global consistency,

    Y(b)=K product_i beta_i^{b_i}.

The attacker can compute Y(b) with public matrices and identify locally accepting paths with the public branching program, never needing to invert A[i,b], extract G_i, learn any beta_i individually, or solve a discrete log.

Build a layered directed multigraph of the public program states (including parallel bit edges), with a unique source and sink (append deterministic dummy edges of zero occurrence vector if needed). Remove vertices/edges not lying on an accepting path by forward and backward reachability. If graph empty there is no path-based attack; all TRUE instances have a live graph. For each live vertex v choose any explicit prefix path P_v from source to v and suffix S_v from v to sink. For each live edge e=(v,w), choose the complete path T_e=P_v + e + S_w, and for each live vertex choose U_v=P_v+S_v. These are all locally accepting paths. For any complete path T=e_1,...,e_l with internal vertices v_1,...,v_{l-1}, the following equality holds as an integer edge-incidence vector:

    incidence(T) = sum_{j=1}^l incidence(T_{e_j})
                   - sum_{j=1}^{l-1} incidence(U_{v_j}).

The prefix and suffix terms cancel at every internal vertex; source prefix and sink suffix are empty. The coefficients also sum to one. Thus the augmented occurrence vector (1,b_1,...,b_L) of every accepting path is an INTEGER combination of polynomially many explicitly selected accepting paths' augmented vectors, under the linear map summing the bit-1 edges at each layer. No enumeration of actual trace assignments or exponential path count is needed. This works for noninjective, singular transitions and does not use their determinants.

For each variable v also include the public vector C_v=(0, indicators of occurrence positions of v), corresponding to the known value 1 under the homomorphism phi(z)=K^{z_0} product_i beta_i^{z_i}. On any TRUE instance there exists a consistent accepting path with vector B=(1,b) where b is a sum of the variable indicator vectors for variables assigned one. Therefore e_0=(1,0,...,0) belongs to the integer span of the selected augmented path vectors and C_v. In polynomial time solve the corresponding modular linear system mod p-1 (e.g. polynomial-bit Smith normal form with linear congruences solved via gcd; no factoring p-1). If e_0 is in the integer span, a modular solution necessarily exists. If a modular solution exists, let c_j be the path coefficients; compute

    K = product_j Y(selected_path_j)^{c_j}.

The C_v terms evaluate to one. Fermat's identity justifies arithmetic mod p-1 for all nonzero scalars. Coefficients need not correspond to any consistent path and no original witness need be output. All exponents can be reduced to [0,p-2], so public recovery is classical PPT in L and log p. This is a key-recovery algorithm without adversary representation, internal state, or query log. It works on every TRUE instance of the abstract compiler, hence is not a secure hard-TRUE capsule on any source distribution where original witness finding is independently hard. The statement is not a proof of such hardness for an actual source distribution. On FALSE instances modular solvability may or may not hold. This is not a proof that all noncommutative encoders fail.

## Exact FALSE example and local check

CNF (x OR y) AND (x OR NOT y) AND (NOT x OR y) AND (NOT x OR NOT y) is unsatisfiable. Its locally accepting paths permit any choice in each clause independently except that clause's unique false assignment. For every occurrence i there exist two locally accepting paths differing only at i: set the other literal of its clause true, and choose accepted values in other clauses. Their public nonzero output ratio is beta_i. Thus for any locally accepting base path b, dividing Y(b) by the product of beta_i over its one bits recovers K. This is an explicit FALSE break of the capsule on a CNF input, not a claim that the original source-to-CNF compiler produces this precise formula. The universal TRUE attack does not rely on this example. The local deterministic V8 checker below exercised the singular transition serialization with random-looking reproducible gauges, per-variable masks and a nonzero key in the small prime field 101. The attack receives only public matrices/endpoints and public formula; the fixture enumerates 256 occurrence paths to choose ratios for clarity, not as the general polynomial algorithm. No hash/native/security benchmarking. The sampler is deterministic for reproduction and is not a secure RNG.

```js
function checker(){
const p=101,mod=x=>(x%p+p)%p,inv=x=>{for(let a=1;a<p;a++)if(mod(x*a)===1)return a;throw Error("zero inverse");};
let seed=37;const rnd=()=>{seed=(seed*48271)%2147483647;return seed%p;};
const id=()=>Array.from({length:3},(_,i)=>Array.from({length:3},(_,j)=>+(i===j)));
const mul=(a,b)=>a.map(r=>b[0].map((_,j)=>mod(r.reduce((s,x,k)=>s+x*b[k][j],0))));
const scale=(a,x)=>a.map(r=>r.map(y=>mod(x*y)));
function inverse(a){let z=a.map((r,i)=>[...r,...id()[i]]);for(let i=0;i<3;i++){let k=z.findIndex((r,j)=>j>=i&&r[i]);if(k<0)return null;[z[i],z[k]]=[z[k],z[i]];z[i]=z[i].map(x=>mod(x*inv(z[i][i])));for(let j=0;j<3;j++)if(j!==i){let t=z[j][i];z[j]=z[j].map((x,k)=>mod(x-t*z[i][k]));}}return z.map(r=>r.slice(3));}
function gauge(){for(;;){let a=id().map(r=>r.map(rnd)),b=inverse(a);if(b)return [a,b];}}
const signs=[[1,1],[1,0],[0,1],[0,0]], vars=[0,1,0,1,0,1,0,1], n=vars.length;
const transition=(i,b)=>{let lit=+(b===signs[i>>1][i%2]),last=i%2;let next=[0,last?(lit?1:0):(lit?2:1),last?1:2];return next.map(s=>[0,1,2].map(j=>+(s===j)));};
const masks=Array.from({length:n},()=>[0,0]);for(let v=0;v<2;v++)for(let b=0;b<2;b++){let pos=vars.flatMap((x,i)=>x===v?[i]:[]),prod=1;for(let i of pos.slice(0,-1)){masks[i][b]=1+rnd()%100;prod=mod(prod*masks[i][b]);}masks[pos.at(-1)][b]=inv(prod);}
const g=Array.from({length:n+1},gauge),K=1+rnd()%100;
const pub={left:mul([[0,1,0]],g[0][0]),right:scale(mul(g[n][1],[[0],[1],[0]]),K),M:vars.map((_,i)=>[0,1].map(b=>scale(mul(mul(g[i][1],transition(i,b)),g[i+1][0]),masks[i][b])))};
function attack(pub){const value=b=>mul(b.reduce((r,x,i)=>mul(r,pub.M[i][x]),pub.left),pub.right)[0][0];const accepted=[];for(let t=0;t<256;t++){let b=Array.from({length:n},(_,i)=>(t>>i)&1);if(signs.every((s,j)=>b[2*j]===s[0]||b[2*j+1]===s[1]))accepted.push(b);}const base=accepted[0], ratios=[];let recovered=value(base);for(let i=0;i<n;i++)if(base[i]){let a=accepted.find(b=>b[i]===0&&accepted.some(c=>c.every((x,j)=>x===(j===i?1:b[j]))));let c=a.map((x,j)=>j===i?1:x);let r=mod(value(c)*inv(value(a)));ratios.push([i,r]);recovered=mod(recovered*inv(r));}return {base,baseValue:value(base),ratios,recovered,consistent:[0,1,2,3].map(t=>value(vars.map(v=>(t>>v)&1)))};}
const out=attack(pub);if(out.recovered!==K||out.consistent.some(Boolean))throw Error("failed");return {K,masks,...out};
}
console.log(checker());
```

Actual tool output (same checker body, emitted by text(checker())): {"K":2,"masks":[[45,12],[63,86],[90,56],[62,27],[9,34],[87,69],[55,23],[54,60]],"base":[1,0,0,0,0,0,0,0],"baseValue":14,"ratios":[[0,7]],"recovered":2,"consistent":[0,0,0,0]}.

## Joint simulator and handoff

The scalar correction successfully changes the effect of a single inconsistent path, but the joint public capsule exposes multiple related path evaluations of a common key, and the integer path identity eliminates the unknown masks. Any simulator that replaces these correlations with unrelated random values fails the public recovery test on the illustrated FALSE formula. On hard-TRUE, a classical attacker recovers the key on the actual compiled formula without supplying an original witness. This is an exact recovery attack, not an arbitrary alternate-native-signature forgery theorem. Native checking data, malicious source coins, sibling capsules, auxiliary dependence and setup cannot repair a recovery algorithm already using the capsule itself. No QROM or concrete SHA proof. No malicious-secure N-of-N setup, pre-funding capsule correctness, source fixture, or genuine native endpoint implementation. No qualification.

The next mathematical operation would require nonmultiplicative joint path labels with full-prefix dependence or another real mechanism for global occurrence consistency, yet PPT serialized Build/Open with a common terminal for every accepted source trace. In particular any scalar homomorphism of the augmented path vectors admitting the above public evaluations and variable-consistency relations admits the same attack, regardless of the field size or singular matrices. Do not repeat this family with more gauges, determinant hiding, other scalar groups, more local clauses, or larger fixtures; and do not offer an ideal path PRF as an implemented repair. A different construction has to avoid the public path evaluation correlations or actually bind them to one genuine complete original trace without exponential tables, then jointly simulate the complete capsule and prove arbitrary QPT recovery/forgery reduction.

No ordinary PR progress comment. Path absent at exact start (404), PR head re-read unchanged immediately before unique-path append. Contents API lacks an expected-head argument; preserve concurrent work, compare commit to start and verify exact bytes.
