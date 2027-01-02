# Crossed free-word consistency in a public masked branching program — construction/repair preflight

2026-12-21. Actual start: syscoin/PVUGC PR #1, open/draft/unmerged, same-repository branch research/pq-wkem-validation-20260918, head 53ca51a6b8d1c441115259475a844c686dd9a062. Read PR metadata, returned substantive discussion through R225, exact latest head filename, SEMANTIC_OVERWRITE_SAMPLER_PREFLIGHT_20261221_4da7128.md (blob 9ce11b3e645c7e14d3f37da2c15107bbd61caa79), DECOMPOSABLE_SOURCE_JOIN_PREFLIGHT_20261221_cc0272f.md, GRAPH_CONJUGACY_ROUTE_TRANSFER_PREFLIGHT_20261221_a331372.md, DUAL_MODE_COMMITMENT_RELEASE_PREFLIGHT_20261221_48f68b6.md and OR_TRANSCRIPT_CHALLENGE_TRANSFER_PREFLIGHT_20261221_2568c92.md at the exact start. Bounded commit-message searches for Barrington, branching program, lossy, trapdoor inversion, randomized reduction, commutator, noncommuting, free group, permutation program and group closure returned no matches; this is not a novelty determination. Target path checked absent (NOT_FOUND 404). No external lookup or new Core claim.

## Selection before implementation

The missing operation is a public serialized computation of the same Build-time secret from every qualifying ORIGINAL certificate, with cryptographic rather than software-only enforcement of all constraints. Keep the three original grounds and complete context. Attempt a globally checked noncommuting product of two-option rows, with consistency represented by exact free-word cancellation. Unlike the earlier graph traversal design, these are not edge transitions revealing vertex tokens. Unlike R327, there is no low-degree private-coefficient evaluator; unlike R289, there are no independently portable output shares. The intended mathematical change is to force consistency of all repeated occurrences as an exact group identity in a separate noncommutative word, simultaneously with the acceptance permutation. The candidate is ordinary explicit group computation, with no discrete-log hardness assumption. The important test is whether the publicly serialized rows can produce the target endpoint by algebraic operations outside the intended ordered sequence. If so, replace the independent consistency projections by a single noncommuting word and check that the repair still supports the original source relation without making witness search easy.

For the proposed compiler only, conditionally suppose the entire bounded verifier is expressed as a Boolean formula of logarithmic depth in polynomial size, using the actual ORIGINAL certificate and, if needed, a complete deterministic execution trace with all local constraints enforced and a public lift to the original certificate. A bounded fan-in formula of this depth can in principle be compiled to a constant-width permutation branching program by nested noncommuting products. No actual source compiler or proof of its bounds is supplied here. The diagnostics below use an explicitly specified program, not actual source histories. Every true witness must extend to a globally consistent accepting sequence. No independent challenge or retained source secret is substituted.

## A. A fully explicit public product encoding

Let the public program have L rows, with two semantic permutations p_{j,b} in S_5 for b in {0,1}. The j-th row queries a variable i(j), which may appear many times. On a consistent choice sequence, the product is a public target gamma for acceptance and the identity otherwise. Require gamma != identity.

For each variable i, number its occurrences 1,...,m_i. Let F_i be a free group with independent generators a_{i,k,b} for 1<=k<m_i and b in {0,1}. At occurrence k with selected b, emit a_{i,k-1,b}^{-1} if k>1, followed by a_{i,k,b} if k<m_i. Other factors emit identity. Across all occurrences in F_i the resulting word is

  a_{i,1,b_1} a_{i,1,b_2}^{-1} a_{i,2,b_2} a_{i,2,b_3}^{-1} ... a_{i,m_i-1,b_{m_i-1}} a_{i,m_i-1,b_{m_i}}^{-1}.

It freely reduces to identity iff all selected bits for i agree: within each distinct boundary-generator pair the two symbols cancel precisely on equality; letters belonging to different boundary k have distinct names and cannot cancel. Removing matching pairs cannot cause a mismatch at another boundary to cancel. Thus the full product in G=S_5 x product_i F_i equals T=(gamma,identity,...,identity) exactly when the actual ordered sequence is consistent and accepting. Both group multiplication and canonical word reduction are classical polynomial time for the lengths used here.

Build knows T but no future qualifying witness. Choose fresh masks M_0,...,M_L, each with uniform S_5 component and each free group component obtained by sampling a word of lambda symbols from that factor's signed generator alphabet (empty for trivial factors). Reduce each word. Publish two explicit masked group elements per row:

  B_{j,b}=M_{j-1}^{-1} g_{j,b} M_j,

where g contains the semantic permutation and the guard emissions. Form K=M_0^{-1} T M_L, and E=sigma XOR H_expand(ctx,canonical(K)). Use typed, length-delimited, domain-separated hash inputs with counter expansion and full original/native context; no concrete hash or QROM security assertion follows. Open computes the actual sequence from the ORIGINAL witness, multiplies its public row elements, and unmasks E. The masks telescope, so every qualifying sequence yields precisely K, irrespective of which original witness produced it. Serialized size is polynomial in L, total guard alphabet size, and lambda. This is an actual classical public group encoder at the program interface, not a private group evaluator. It does not implement the original source compiler or establish security.

## B. Public commutator recovery despite exact sequence consistency

The guard's correctness does not constrain arbitrary computation on the group elements. A concrete FALSE diagnostic uses four rows queried in order x,x,y,y. Pick noncommuting alpha,beta in S_5, for instance cycles (0 1 2) and (2 3 4). The semantic row permutations are alpha^x1, alpha^(-x2), beta^y1, beta^(-y2). Every globally consistent assignment gives identity, so for gamma=[alpha,beta] (defined as alpha beta alpha^{-1} beta^{-1}) no consistent assignment accepts. This is a valid false permutation program in the specified interface, not a claim that an unimplemented source compiler emits these exact rows.

Let P(s) be the ordered masked product for arbitrary sequence s, let P0=P(0,0,0,0), and let X=P(1,0,0,0) P0^{-1}, Y=P(0,0,1,0) P0^{-1}. The two differences have the following conjugated forms, with u=a_{x,1,1} a_{x,1,0}^{-1} and v=a_{y,1,1} a_{y,1,0}^{-1}:

  X=M_0^{-1}(alpha,u,1)M_0,
  Y=M_0^{-1}(beta,1,v)M_0.

Their guard components commute because they are in different direct factors, even though each factor separately is noncommutative. Hence

  [X,Y] P0 = M_0^{-1}(gamma,1,1)M_L = K.

The public computation recovers the exact mask input on FALSE, for every choice of masks, even though no consistent ordered sequence yields it. It is not a representation-volunteering extractor or an attack on the source consensus hash. It does not rely on the R327 coefficient representation or separately splicing garbled outputs. This is an explicit failure of the direct-factor consistency approach, at a stronger interface than merely checking consistency of the ordered choices. The full public simulator fails before any quantum hybrid, and native EUF cannot repair disclosure of the exact supplied sigma. This diagnostic is not a theorem against all masked group programs or the actual source compiler.

## C. Repair: one free-word consistency stack

Change the guard from the product of F_i to the free group on the UNION of their generator alphabets, using the same row-emission rule. Now the commutator u v u^{-1} v^{-1} is freely reduced and nonidentity because the alphabets are disjoint, so the attack above no longer obtains K. This change really removes the mathematical cancellation that caused B; changing hash placement or adding more independent factors would not. The explicit group serialization and endpoint decoder still work for any ordered sequence that meets both the guard and main target.

But the same row emissions no longer guarantee all-witness completeness. In an interleaved query order x,y,x,y, even equal selections for each variable produce a_x a_y a_x^{-1} a_y^{-1}, a nontrivial word. Reordering the semantic permutation factors to group occurrences is not valid in general because they do not commute. A compiler might instead choose an order with properly nested occurrences or other stack cancellations. We must determine if that can preserve a hard original witness relation, not simply test more permutations.

There is an exact polynomial witness-search algorithm for the repaired interface whenever the unmasked row descriptions are public and the main group has polynomial cardinality (in particular S_5), the guard is a SINGLE explicit free group, and row-word lengths and L are polynomial. Construct a finite acyclic automaton with states (j,p), where j is the processed row count and p is the accumulated permutation. For each row option, add a transition with the actual emitted word and updated p. Expand word-labeled edges into ordinary letter-labeled paths with fresh intermediate states per edge; empty words become epsilon edges. Start at (0,id) and accept at (L,gamma). The language of guard words freely reducing to identity is generated by

  S -> epsilon | S S | a S a^{-1} | a^{-1} S a

for every generator a. The grammar is exact: each production yields a word reducing to identity. Conversely, in any nonempty word reducing to identity, its first symbol is canceled with an inverse at some later position in a noncrossing reduction; the intervening word and the remaining suffix reduce to identity. Induction gives a derivation.

Compute a relation D on automaton states, initially containing (q,q) and all epsilon arcs. Saturate under (i,k),(k,j) -> (i,j), and under a-labeled i->u, (u,v) in D, inverse-labeled v->j -> (i,j), in either orientation. There are at most N^2 pairs and a polynomial number of candidate rule applications per iteration; retaining a backpointer for each first insertion yields a path whose word reduces to identity, whenever the start/end pair is reached. Soundness follows from the grammar productions, completeness by induction on a derivation including epsilon transitions. Backtracking yields a polynomial-length path in this acyclic layered automaton, ignoring zero-length reflexive paths. Its row choices are the witness. If the compiler guarantees that main-target plus empty guard implies global consistency and lifts to an ORIGINAL qualifying certificate, this finds an actual certificate in classical polynomial time on every true instance so compiled. Thus a compact *public* compiler for a single-stack repair would destroy any original hard-TRUE distribution it successfully compiles. This does not assert a general hardness of the original relation, rule out all noncommuting encodings, or prove a complexity separation. A hidden compiler whose unmasked row descriptions are unavailable is a different problem; no such compiler is constructed here.

## D. Next genuine construction target

The remaining operation in this direction is an explicit *coupled* group/product decoder that (i) allows all interleaved occurrence-consistency constraints in the actual original verifier, (ii) does not give an efficient single-stack witness finder from public semantic rows, and (iii) does not permit independent consistency factors to be canceled by publicly multiplying arbitrary masked products. Multiple overlapping word constraints may escape the single-stack algorithm, but merely placing them in a direct product does not give (iii); if a candidate has commuting supports for independently localized acceptance changes, B applies again. Conversely, hiding semantic rows by assuming a secret evaluator or a witness-conditioned representation is not a construction. Do not assume a new group hardness primitive in place of hash security. Any surviving source-specific construction must implement the full original compiler, its joint public simulator, and arbitrary-QPT recovery/accepted-native-forgery reduction, with retained source coins, checking information, related capsules, malicious setup and selective openings. No generic NP WE claim.

## Exact executed finite diagnostic

The following self-contained JavaScript checker was executed in the available V8 tool in this run. It checks the explicit false program and two concrete repair identities, using fixed masks solely for reproducibility; the proofs above apply to arbitrary masks. It does not test real hashes, source rules, native signatures or QPT security, and the polynomial grammar algorithm was derived symbolically, not run. No parameter sweep or independent agent.

```js
function check(){
 const id=[0,1,2,3,4],a=[1,2,0,3,4],b=[0,1,3,4,2];
 const pm=(p,q)=>q.map(i=>p[i]),pi=p=>id.map(i=>p.indexOf(i));
 const red=w=>{const t=[];for(const x of w){if(t.length&&t[t.length-1]===-x)t.pop();else t.push(x)}return t};
 const wi=w=>w.slice().reverse().map(x=>-x);
 const mul=(p,q)=>[pm(p[0],q[0]),red([...p[1],...q[1]]),red([...p[2],...q[2]])];
 const inv=p=>[pi(p[0]),wi(p[1]),wi(p[2])];
 const one=[id,[],[]],prod=xs=>xs.reduce(mul,one);
 const comm=(p,q)=>prod([p,q,inv(p),inv(q)]);
 const eq=(p,q)=>JSON.stringify(p)===JSON.stringify(q);
 const ok=(x,msg)=>{if(!x)throw Error(msg)};
 const A=[a,[1],[]],B=[b,[],[3]];
 const gamma=comm(A,B)[0],target=[gamma,[],[]];
 ok(!eq(gamma,id),"nonidentity target");
 const G=[0,1,2,3].map((i)=>[0,1].map(t=>i===0?[t?a:id,[t+1],[]]:i===1?[t?pi(a):id,[-t-1],[]]:i===2?[t?b:id,[],[t+3]]:[t?pi(b):id,[],[-t-3]]));
 const M=[[a,[2,-1],[3,4]], [b,[1,2],[4]], [id,[-2],[3,-4]], [pi(a),[1,-2],[4,3]], [pi(b),[2,1],[-3]]];
 const T=G.map((row,i)=>row.map(g=>prod([inv(M[i]),g,M[i+1]])));
 const P=s=>prod(s.map((t,i)=>T[i][t]));
 for(const x of [0,1])for(const y of [0,1])ok(eq(prod([G[0][x],G[1][x],G[2][y],G[3][y]]),one),"consistent input");
 const p0=P([0,0,0,0]),dx=mul(P([1,0,0,0]),inv(p0)),dy=mul(P([0,0,1,0]),inv(p0));
 const k=mul(comm(dx,dy),p0),real=prod([inv(M[0]),target,M[4]]);
 ok(eq(k,real),"public endpoint recovered");
 const x=[2,-1],y=[4,-3],w=red([...x,...y,...wi(x),...wi(y)]);
 ok(w.length>0,"single free group commutator must not cancel");
 const crossed=red([1,3,-1,-3]);ok(crossed.length>0,"crossing legal equalities");
 return {gamma,recovered_endpoint:k,paired_consistent_outputs:"all identity",merged_guard_commutator:w,crossed_consistent_guard:crossed};
}
console.log(JSON.stringify(check()));
```

Captured return value:
```json
{
  "gamma": [
    3,
    1,
    0,
    2,
    4
  ],
  "recovered_endpoint": [
    [
      3,
      0,
      4,
      2,
      1
    ],
    [
      1,
      1
    ],
    [
      -4,
      -3,
      -3
    ]
  ],
  "paired_consistent_outputs": "all identity",
  "merged_guard_commutator": [
    2,
    -1,
    4,
    -3,
    1,
    -2,
    3,
    -4
  ],
  "crossed_consistent_guard": [
    1,
    3,
    -1,
    -3
  ]
}
```

No original-source-dependent release, full-public security, actual source compiler, native signing or qualifying advance obtained. R316 maturity correction, all three OR grounds, claim/source relevance, R225 native endpoint scope and one-honest N-of-N boundary unchanged. No ordinary PR comment. The normalized head commit read did not expose parent/tree; preservation is an additive create-only contents operation with a pre-write head check, readback and commit comparison, not an asserted expected-head lease.
