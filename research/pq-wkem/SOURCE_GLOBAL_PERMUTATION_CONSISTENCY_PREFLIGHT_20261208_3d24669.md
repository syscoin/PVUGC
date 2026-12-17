# Global read consistency in a public permutation program — 2026-12-08

NONQUALIFYING construction/repair preflight. No original-source WKEM or full-public QPT proof.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Start and prewrite rechecked head 3d24669228dcafa8a37a57c56e4ee4fd94b0b330. Read actual PR metadata, recent substantive discussion through R225, the exact-head SOURCE_FUSED_FSS_READ_MANY_PREFLIGHT_20261208_e20d610.md (blob 5c398e55ee39199e5afec0844fcecd8570508176), and SOURCE_MISSING_MPC_VIEW_PREFLIGHT_20261208_b863bca.md. Narrow commit searches for "permutation program", "orbit decomposition", "Barrington" returned no matches; not a claim of branch-wide novelty. New path absent at rechecked head (NOT_FOUND HTTP 404). No web, external literature, whole PR diff, new Core claims, source fixtures, or agents. Executed the bounded V8 checker below once; all other claims are static derivations.

Missing operation: witness-free classical-PPT serialized Build_inc(x,S), public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, same frozen safe native capability S; arbitrary QPT full-public FALSE/hard-TRUE recovery and accepted-native-forgery reduction.

Mathematical change from the R289 split-mask/read-many splice: enforce *exact global consistency* of ALL reads inside the final hidden target itself, via integer modular counters on the permutation action, rather than issuing locally valid labels or checking a public fingerprint after evaluation. Random whole-domain permutations hide both the target and the counter/verification partition at the syntactic level. A single relaxed path with inconsistent repeated reads cannot reach the target. The question is whether an arbitrary reader, not restricted to path evaluation, can still recover the exact final permutation. The proof and checker below demonstrate that it can, by recovering the hidden orbit decomposition and synthesizing the target outside the space of paths. This is a failure of the proposed full-public simulator, not a new source defect. Do not scale this candidate.

## 1. Concrete consistency-bound serializer

Grant a bounded canonical Boolean verifier R_x(w) for the entire ORIGINAL relation. One can extend the witness by its complete deterministic circuit trace, with local equations checked in a balanced conjunction. Then the trace consistency relation has a polynomial-size logarithmic-depth Boolean formula, and its satisfying assignments project to original witnesses; honest Open computes the trace from w. This is a representation argument, not an implementation of the actual source verifier.

Consider a public width-five permutation program V_i(b) (length L polynomial, each i reads fixed coordinate j(i) of the extended input), whose product on consistent reads is g, a fixed nonidentity 5-cycle, if that formula is true, and identity otherwise. The construction attempt grants such a program (the standard commutator construction for bounded-depth Boolean formulas); the counter attack does not require implementing its compiler or proving its size theorem. In particular the example below specifies its own complete four-row program. Permutations are finite explicit combinatorial tables, not a discrete-log or lattice hardness assumption.

Use composition (AB)(u)=A(B(u)). For each input coordinate j occurring r_j times, choose a prime p_j>max(5,r_j-1) and a p_j-point counter cycle. On its first occurrence add -(r_j-1)b, and on every subsequent occurrence add b, modulo p_j. For any selected edge sequence e=(b_1,...,b_L), the total rotation is

    c_j(e) = sum_{i>first(j), j(i)=j} b_i - (r_j-1)b_first(j) (mod p_j).

Since each bit is 0 or 1, the integer expression is in [-(r_j-1),r_j-1], strictly between -p_j and p_j. It is zero iff the later reads are all equal to the first read (including r_j=1). Thus every counter zero iff the full path is globally consistent. No reliance on collision resistance for this property; no independently selectable local labels.

Take m copies of the width-five program and one disjoint counter orbit per coordinate. On the N=5m+sum_j p_j point domain, define P_i(b) as the direct sum of the m copies of V_i(b), the rotation for j(i) at row i, and identity on other counters. Let G be the direct sum of m copies of g and identity on every counter. For each i sample independent uniform M_i in Sym(N), including i=0,L. Build serializes the two rows

    C_i(b)=M_{i-1}^{-1} P_i(b) M_i,

and wraps the safe capability S as

    T=M_0^{-1} G M_L,
    K=H_key(ctx,encode(T)),
    D=S XOR XOF_wrap(ctx,K,len(S)).

Serialize C, D and the public program/statement/context/native checking data; do not publish T or M_i. Randomness is ordinary classical local sampling; hash domains and encodings are separate. The program itself, not its secret masks, is public. With polynomial L,m,p_j (small primes suffice) all explicit permutations and products are polynomial size/time. No hidden evaluator is needed for honest Open: it computes the canonical trace, reads the corresponding b_i, multiplies the public C_i(b_i), hashes the result and unwraps D.

For any original witness, every read is consistent and R_x=1, so the product telescopes to T. This is the SAME precommitted capability for different witnesses. Conversely if a complete sequence of selected public rows produces T, multiply by M_0 and M_L^{-1}; all counter rotations must be zero and the verifier copy must produce g. Therefore that sequence projects to a consistent satisfying trace. In particular this exact construction removes the prior relaxed-path splice **within the sequential path model**, even for all FALSE instances. It does not prove that arbitrary readers can recover K only by multiplying one row at each index. The distinction matters.

## 2. Full-public attack: normalize, recover orbits, and assemble

Define Q_0=I, Q_i=C_1(0)...C_i(0), and the public relative generator

    A_i=Q_{i-1} C_i(1) Q_i^{-1}.

The analogous expression for bit 0 is identity. For every path e,

    C_1(b_1)...C_L(b_L)= (product_{i in increasing order with b_i=1} A_i) Q_L.

This telescopes in the other direction. Write B_i=P_1(0)...P_i(0). Direct substitution yields

    A_i=M_0^{-1} B_{i-1} P_i(1) P_i(0)^{-1} B_{i-1}^{-1} M_0.

Consequently the subgroup generated by A_i preserves the original disjoint blocks transported by the SINGLE unknown permutation M_0, regardless of all other independently sampled layer masks. An arbitrary reader computes its orbits on the N public points by ordinary graph reachability (for every point u and generator i, add edge u--A_i(u)). Complexity O(LN) given explicit arrays; inversion not even needed for undirected connectivity.

Every orbit originating in a verifier copy has size <=5. Every active counter orbit has size exactly p_j>5: at least one nonzero translation occurs if r_j>=2, and any nonzero translation generates a prime-length cycle. An r_j=1 counter is fixed pointwise. Thus the union U of orbits of size <=5 contains all verifier points and possibly trivial fixed counter points; all large orbits are counter points. No disclosure of the hidden partition or masks is needed.

Because the semantic V_i(b) is public and the verifier width is five, find a relaxed path e* with product g by dynamic programming over at most 5!=120 states per layer. Store predecessor paths and consider both row choices independently. If the original statement is true, a relaxed path necessarily exists even when the original certificate is computationally inaccessible. On some false formulas it also exists. This step does NOT enforce read consistency and does not claim to extract a witness.

Compute R*=product of the A_i for the selected one bits of e*. It is a permutation preserving every recovered orbit. Define the following public permutation by **pointwise** assembly:

    R_hat(u) = R*(u) if u in U, else u.
    T_hat = R_hat Q_L.

The baseline path all zero has every counter zero. On each verifier block the normalized product R* is the restriction of M_0^{-1} G B_L^{-1} M_0, since e* computes g and all m semantic verifier copies are identical. On each counter block the desired restriction of M_0^{-1} G B_L^{-1} M_0 is identity; on trivial fixed points R* also acts as identity. Therefore R_hat=M_0^{-1}G B_L^{-1}M_0 and, since Q_L=M_0^{-1}B_L M_L,

    T_hat = M_0^{-1}G M_L = T.

This recovers the exact hash input, hence K and S by one public hash and unwrap, without a complete original witness, hash collision/preimage search, or any representation supplied by an adversary. A classical attack already violates the arbitrary-QPT target. The number of identical parallel verifier copies, mask entropy, and hash output length do not repair it. The attack does not assert original evidence exists for a FALSE instance; the checker gives an explicit false Boolean example of the serializer, not an actual invalid bridge witness. For hard-TRUE it applies to every instance for which this public program and direct-sum encoding are used, independent of whether relaxed paths on false instances exist. The native wrap can contain any fixed safe message signature; no actual native signing or forgery experiment was performed.

## 3. Bounded exact regression (executed V8)

Take the formula z AND NOT z. Read z four times. Select a and a^{-1} at reads 1 and 3 when z=1, and b and b^{-1} at reads 2 and 4 when z=0, identity otherwise. Choose five-cycles a,b whose commutator is the five-cycle g. On any consistent path the product is identity. On relaxed path 1010 it is g, but the counter rotation is -2 mod 7. Two verifier copies plus one seven-point counter yield N=17. The checker uses fixed seeded noncryptographic shuffles merely for a reproducible masked fixture; the algebraic attack does not depend on their randomness. Exact executed code (only the output call uses the host's text interface):

```js
const I=n=>Array.from({length:n},(_,i)=>i), mul=(a,b)=>b.map(i=>a[i]), inv=a=>{let r=[];a.forEach((v,i)=>r[v]=i);return r}, eq=(a,b)=>a.every((v,i)=>v===b[i]), prod=(a,n)=>a.reduce(mul,I(n)), cycle=(n,c)=>{let r=I(n);c.forEach((v,i)=>r[v]=c[(i+1)%c.length]);return r};
const a=cycle(5,[0,1,2,3,4]);let b,g;
function* perms(a){if(!a.length){yield [];return}for(let i=0;i<a.length;i++)for(const p of perms(a.filter((_,j)=>j!==i)))yield [a[i],...p]}
const order=p=>{let q=I(p.length);for(let i=1;i<=120;i++){q=mul(q,p);if(eq(q,I(p.length)))return i}};
for(const t of perms(I(5))){const h=prod([a,t,inv(a),inv(t)],5);if(order(t)===5&&order(h)===5){b=t;g=h;break}}
const n=17,p=7,coeff=[-3,1,1,1],V=[[I(5),a],[b,I(5)],[I(5),inv(a)],[inv(b),I(5)]];
const lift=(v,k)=>I(n).map(i=>i<10?5*Math.floor(i/5)+v[i%5]:10+((i-10+k)%p+p)%p);
const P=V.map((row,i)=>row.map((v,z)=>lift(v,coeff[i]*z)));
let seed=391;const rand=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed};
const M=Array.from({length:5},()=>{let r=I(n);for(let j=n-1;j>0;j--){let k=rand()%(j+1);[r[j],r[k]]=[r[k],r[j]]}return r});
const C=P.map((row,i)=>row.map(v=>prod([inv(M[i]),v,M[i+1]],n)));
const T=prod([inv(M[0]),lift(g,0),M[4]],n);
let Q=[I(n)];for(const row of C)Q.push(mul(Q.at(-1),row[0]));
const D=C.map((row,i)=>prod([Q[i],row[1],inv(Q[i+1])],n));
let seen=new Set(),orbits=[];for(let i=0;i<n;i++)if(!seen.has(i)){let o=[i];seen.add(i);for(let j=0;j<o.length;j++)for(const d of D){let v=d[o[j]];if(!seen.has(v)){seen.add(v);o.push(v)}}orbits.push(o)}
let states=new Map([[I(5).join(","),{v:I(5),path:[]}]]);for(const row of V){let next=new Map();for(const {v,path} of states.values())for(let z=0;z<2;z++){const w=mul(v,row[z]);next.set(w.join(","),{v:w,path:[...path,z]})}states=next}
let path=states.get(g.join(",")).path;
let relaxed=prod(D.filter((_,i)=>path[i]),n),small=new Set(orbits.filter(o=>o.length<=5).flat()),forged=mul(relaxed.map((v,i)=>small.has(i)?v:i),Q.at(-1));
let count=0;for(let m=0;m<16;m++)if(eq(prod(C.map((row,i)=>row[(m>>i)&1]),n),T))count++;
text({a,b,g,orbit_sizes:orbits.map(x=>x.length).sort((x,y)=>x-y),relaxed_path:path,sequential_target_hits:count,arbitrary_public_target_recovered:eq(forged,T),target:T,recovered:forged})
```

Exact observed output:

```json
{"a":[1,2,3,4,0],"b":[1,3,0,4,2],"g":[4,3,0,2,1],"orbit_sizes":[5,5,7],"relaxed_path":[1,0,1,0],"sequential_target_hits":0,"arbitrary_public_target_recovered":true,"target":[0,3,6,11,5,10,9,16,15,14,2,13,7,12,1,8,4],"recovered":[0,3,6,11,5,10,9,16,15,14,2,13,7,12,1,8,4]}
```

The attack calculation reads only C and the public V; T is used only for the final comparison. The exhaustive check establishes that none of the 16 possible row sequences produces T in this fixture. It is not a source test, security parameter, native-signature test, or qualifying result.

## 4. Repair preflight: mix the components in a Cartesian action

A genuinely different invariant would be one public inseparable action where the global consistency check is not a separately writable orbit. Replacing the disjoint union by a Cartesian product of point sets (one coordinate per verifier copy/counter) does remove the obvious small-orbit classification. However the explicit point domain for that repair has size 5^m product_j p_j, exponential when m or the number of independently checked source coordinates grows linearly. An explicit table serializer fails the original classical PPT bound. A compact *factored* serializer leaves the projections public. The adversary can then synthesize each coordinate action, including the desired counter identity, exactly as above. A public efficiently invertible conjugating bijection (e.g. a keyed hash-based Feistel whose key and evaluation code are both public) does not hide these projections: conjugate back, assemble, and conjugate forward. Keeping the bijection key hidden while claiming that the public transition code computes its conjugated actions requires another actual compiler for those public actions; a private key with only a commitment is not a serialized evaluator. This rejects these concrete repairs, not all transitive actions or succinct permutations.

A next candidate must give explicit witness-free public hash evaluation for a nonfactorable coupled action, or leave the permutation family entirely, AND jointly show why arbitrary output synthesis cannot produce the same terminal capability without original evidence. Merely forcing consistency for all sequential paths, proving a group word constraint, or requiring an adversary to supply a word does not suffice. Do not continue by additional verifier replicas, random conjugations, larger prime counters, alternate coefficient bases, or more path fixtures. No independent hardness assumption about hiding the accepting product is justified here.

## 5. Security and endpoint handoff

No full-public simulator exists for the demonstrated serializer: exact target recovery violates it before quantum queries, arbitrary auxiliary dependence, sibling capsules, selective opening, native VK/message correlations or malicious source-coin retention need consideration. No QROM or concrete SHA security theorem; no generic impossibility claim. No original-source verifier, native signatures, malicious setup or all-party contribution mechanism constructed.

Preserve all three independent sufficient ORIGINAL grounds: relevant same-anchor strictly greater exact BTC cumulative work, finite authenticated missing/invalid burn authorization, qualified Syscoin history inconsistency/tag fault at actual LC depth. No greater SYS work, extra notary, common witness, independent puzzle, retained source secret, online issuer, lattice/DL foundation, new opcode or on-chain source verifier. R316 coverage-only correction and R225 explicit slot-global veto versus truly activation-bound native message remain. Preserve complete carrier/tag typing, claim/ancestry/replay/window/graph binding, one-honest erased N-of-N distinct from initiation/watchers, all frozen contributions opening on one original challenge, malicious setup/abort and pre-funding correctness/DA, network and censorship assumptions, arbitrary recovery and same-message accepted-native forgery. The synthetic consistency invariant is not the missing advance. No qualifying notification, ordinary PR comment, production change or deployment claim.
