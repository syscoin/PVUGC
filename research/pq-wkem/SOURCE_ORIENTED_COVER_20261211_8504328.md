# Source-selected oriented-volume release with conflict-conditioned cycles — 2026-12-11

Research only; no qualifying missing-advance result. No ordinary PR comment.

## Selection and provenance

Start 85043282e60fdc4527875c15dae98ef258ba1111, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read actual PR metadata, substantive issue comments through R225, exact head note SOURCE_TWO_RAIL_CONTEXT_LIFT_20261211_ff35416.md (blob 8d68909ac4ae63ddf5a615f859539c2a95ae37b9) and SOURCE_GLOBAL_MATCHING_TRANSPORT_20261210_1362d02.md at this head. Scoped commit searches for determinant, exterior, exact cover, triangular and transcript returned no matches; this is not exhaustive novelty verification. New path checked absent (404) at start. No web, agents, new Core source claims or consensus tests.

Missing operation: a public, serialized evaluator of the SAME secret from different ORIGINAL source witnesses, with a full-public simulator/extractor. Mathematical change from the last dual-residual rail attack: use a single family of oriented local subspaces, with global exterior volume invariant under source-selected simultaneous row assembly; no paired locally conjugate fragments, shared planted rail model, monotone forced correspondence, hidden low-degree additive evaluator, or public per-occurrence output labels. Determinants are nonlinear in the published entries. Test public algebraic normalization before claiming secrecy. Field arithmetic is used only as an encoding, NOT an assumed hardness foundation.

## 1. Candidate equations and classical algorithms

Conditionally take a polynomial witness-preserving reduction of the COMPLETE bounded original verifier R_x to exact cover by triples (X3C): public indexed vertices 0..n-1, n divisible by 3, public triples E, an actual original witness w maps to a set I of disjoint triples covering all vertices, and any such I maps back to an ORIGINAL certificate. This uses the standard NP reduction conceptually; no source compiler was implemented or verified here. All three original independently sufficient challenge grounds, authentication, claim relevance, LC qualification, burn/refutation, BTC work and windows must be inside the reduction, not an external honest precheck. No witness-dependent canonicalization is required.

Fix a field F_p, with p large enough for the target security parameter (e.g. the fixed prime 2^521-1 for a research instantiation; field size alone is NOT a security claim). Build samples A uniformly in GL(n,p) by rejection, K=det A in F_p^*. Write a_v for its row indexed by v. For each triple e with its indices in increasing public label order, form three rows r_{e,v}=a_v + sum_j N_{e,v,j} a_j, v in e. Choose independent invertible 3x3 U_e of determinant one (e.g. uniformly sample GL and rescale the first row by inverse determinant). Publish B_e = U_e times the ordered matrix of the three r rows. No hidden evaluator. Publish x, E, fixed-length canonical field encodings of all B_e, capsule and native context including exact cancel message/VK, and M = sigma_cancel XOR Expand(H("oriented-cover-release", canonical_context, K)). The pad expansion is length-specific and domain-separated; do not include M in the context used to derive its own pad. No independent algebraic hardness assumption is made. Build uses polynomial field arithmetic and a polynomial number of bytes O(|E| n log p), not an enumerated witness table. Practical size at the ORIGINAL circuit scale is not established.

Public Open on a genuine w computes I, stacks B_e for e in I in public triple index order, and computes the sign s of the permutation of the concatenated vertex labels relative to 0..n-1. Then K'=s det(stack). If every selected global matrix T_I=Id+N_I (rows in vertex order) has determinant one, the stack is obtained from T_I A by row permutation and block diagonal U_e, so K'=det A exactly. Unmask M. Every w may supply a different cover and stack, but obtains the same K and exact native capability. There is no source-independent post-evaluation if-check counted as security. A malicious evaluator can compute anything on these public matrices; that is the core security test.

## 2. Rejected common-flag version: explicit public false-instance recovery

First take N_{e,v,j} supported strictly on earlier vertices in a common public total order, so T_I is unit triangular on any cover. Within-triple det-one mixing conceals individual row names but not the oriented subspace. In particular, choose the order by decreasing size of vertex incidence sets P_v={e:v in e}, grouping identical incidence sets and using public ties. This choice places strict supersets earlier. It permits a direct public attack even when triangular noise varies independently for every occurrence.

Let V_e=rowspan(B_e). In the unknown A basis, each vector of V_e has its largest nonzero pivot label in e (with respect to the chosen total order), since the pre-mixing rows have distinct leading coordinates. Let F be the already recovered flag for the earlier incidence groups, initially zero. For the next group G of vertices sharing P, compute

  Q = intersection over e in P of (F + V_e).

All earlier coordinates are in Q; all rows a_v for v in G are in Q because each such edge contains the whole group, and after quotienting by earlier coordinates its within-group triangular rows span that group. Conversely any nonzero vector of Q/F has largest remaining pivot label in every e of P. Such a vertex has incidence containing P, so either it was earlier (strict superset), or belongs to G (same incidence). Thus Q=F+span{a_v:v in G}. Recover a public ordered flag basis B, selecting arbitrary complements at each step and assigning its new rows to labels in G in public order. The coordinates of A in B are block lower triangular in the group order. This proof also works with private arbitrary within-triple det-one mixing, because it uses row spans and oriented minors.

For each e let d_e=det((B_e B^{-1})[:,e]), the minor in canonical vertex label order. Since every triple contains entire incidence groups and pre-mixing rows add only earlier coordinates, d_e=product of the determinant of the corresponding diagonal group blocks of A B^{-1}. Within-group row additions have determinant one; the local U_e also has determinant one. Suppose public integer coefficients c_e satisfy sum_{e containing v} c_e=1 for every vertex. Compute

  K = det(B) * product_e d_e^{c_e}.

All d_e are nonzero. Each diagonal group factor occurs to total exponent one, so the expression recovers det(A), without an exact cover. Standard integer linear system solving (e.g. Smith normal form) finds such a signed solution when one exists, with polynomial bit complexity; for the explicit regression below the coefficients are directly supplied by the incidence equations. Negative exponents use field inverses, no discrete logs. On every true instance an integer solution exists since a cover gives one. Thus this public-order family fails hard-TRUE, and it fails FALSE on the following explicit X3C instance (not claimed to be an actual Core compiler output):

  e0=(0,1,2), e1=(2,3,4), e2=(0,4,5), e3=(0,2,4).
  c=(1,1,1,-1).

There is no disjoint pair of triples, hence no exact cover. The signed incidence is exactly (1,1,1,1,1,1). The checker uses only the public row blocks for its attack, plus the public c, and recovers exact K. It does not evaluate an original witness or invert a hash. This is a complete false-instance attack on this specified public-flag X3C encoder. Do not infer that the same algorithm handles arbitrary hidden orders or nontriangular encoders. Hiding the global order alone was not promoted as a repair: a correlated public flag can still be guessed or inferred in some instances, and there is no joint security proof.

## 3. Different mathematical repair: cycles forbidden only by a consistent cover

Remove the common global triangular premise itself, rather than resampling its order. Build selects disjoint vertex pairs (u,v), then for each pair two edge sets P_uv and P_vu. Each e in P_uv contains u but not v; each f in P_vu contains v but not u. Require every e in P_uv to intersect every f in P_vu (explicit polynomial public combinatorial condition on the chosen sets). Build can find a pair of eligible intersecting edges by finite enumeration, or choose more by checking the condition; if none exists, that pair has no bidirectional mask. For e in P_uv set N_{e,u,v} to an independently sampled nonzero field value, and for f in P_vu independently sample N_{f,v,u}. All other noise entries zero. The choices and coefficients need not be published; the public row matrices and original triple labels are sufficient to Open. These choices are made without a witness. Different pairs act on disjoint coordinate sets.

For any actual cover I, the corresponding two directions cannot both occur for any pair: their responsible triples intersect, so I cannot include both. Therefore T_I decomposes after a simultaneous row/column permutation into singleton and 2x2 blocks, each either identity or a unipotent shear. Each block has determinant one. The exact every-cover equality from section 1 holds, even though the UNION of local row-coefficient maps has genuine directed 2-cycles. This is a different invariant: triangularity is enforced on the selected cover by the conflict relation, not by one global row order. It does not rely on the earlier local polarity action or source-controlled order of monotone forced assignments.

For a simple explicit control, take the complete set of triples on six vertices, noisy e=(0,2,3) with r_{e,0}=a_0+7a_1, and noisy f=(1,2,4) with r_{f,1}=a_1+13a_0 in F_101. The two edges intersect at 2; no exact cover selects both. All ten covers recover the same determinant. For clean e'=(0,4,5), the public row spaces V_e and V_e' have intersection zero despite the two edges sharing vertex 0: in the A basis one contains a_0+7a_1 and a_2,a_3, the other a_0,a_4,a_5. Thus the common-coordinate-space incidence-intersection argument fails literally. The support-sorted flag attack from section 2 stops at its first expected dimension increment. This is a control that the mathematical premise changed, not evidence of hard-instance security (the control itself has easy covers).

Important limitations: this construction has block-local cycles of size at most two; it may still permit efficient normalization by exploiting clean edges, pair-block structure, oriented volume identities, or different selections for different components. A public row-space solver may find another representation or recover K without any cover. No extraction theorem excludes these, and no false-instance distribution result is proved for the cycle version. If a graph has no eligible pairs the variant degenerates to unmasked common-coordinate subspaces, so the rejected attack must be retained as a regression. Merely adding many independent pair channels, repeating the construction with more field elements, or combining independent marginal hiding results would not establish joint source-dependent security. Do not claim the failure of one public resolver is security.

## 4. Joint simulator and endpoint obligations — still missing

The exact remaining security operation is a reduction for arbitrary QPT recovery of the orientation volume from the full serialized algebraic view, not a promise of hard X3C or independent algebraic hardness. In a QROM pad proof, the source-dependent special input to the hash is (canonical_context, det A). Hiding that point from an unauthorized QPT adversary, even when given all related matrices, native checking data, malicious source coins and sibling/opened capsules, would be a necessary step to justify a programmed-pad hybrid. Public deterministic recovery of det A bypasses SHA regardless of output length. The field distributions do not by themselves imply any hash assumption, no joint simulator is implemented, and no QROM programming theorem or native accepted-forgery reduction is claimed. In particular, ordinary hardness of finding an exact cover would not imply hardness of finding this scalar from the extra correlated matrices.

A constructive next step would need a nonlocal generator of selection-conditioned directed dependencies (cycles excluded by actual source consistency, not just local pair conflicts), together with an extraction/simulation argument on the FULL public distribution that rules out finding the global invariant via incompatible selections or unrelated linear algebra. If the argument merely assumes a hard residual algebra problem or an ideal witness-dependent evaluator, reject it. Do not repeat the common-support flag or independent pair fixture at higher dimensions. The new cyclic repair only establishes algebraic correctness at a conditional reduction interface and avoids one exact attack premise. It does NOT close the missing original-source-dependent secure release.

No source verifier or consensus test, signature generation, SHA pad test, malicious setup, native binding or deployment executed. Source statements above are conditional on a witness-preserving reduction, not newly verified Core facts. Preserve corrected R316 and R225, all three challenge grounds, safe native message/activation binding, one-honest offline N-of-N with useful completeness and pre-funding checks, same exact native capability, arbitrary FALSE/hard-TRUE recovery and accepted-forgery, QPT auxiliary/source-retention/multi-capsule/selective openings, network assumptions, and no online release. No qualifying result; no notification.

## 5. Exact bounded checker and observed output

Executed the following JS checker in the available tool runtime twice (the second execution is the one generating this record); deterministic small field and seed for reproducibility, not cryptographic random sampling. It tests oriented determinant recovery on the specified false control and the new conflict-cycle control. It is not a source compiler or native signature implementation. All assertions passed on both runs.

```javascript
function checker(){
  const p=101, n=6;
  let seed=20261211;
  const mod=x=>((x%p)+p)%p;
  const rand=()=>{seed=(1664525*seed+1013904223)>>>0;return seed%p};
  const pow=(a,b)=>{let r=1;for(;b;b=Math.floor(b/2),a=mod(a*a))if(b%2)r=mod(r*a);return r};
  const inv=a=>{if(!mod(a))throw Error("zero inverse");return pow(mod(a),p-2)};
  const add=(a,b,c)=>a.map((x,i)=>mod(x+c*b[i]));
  const unit=(i,d)=>Array.from({length:d},(_,j)=>+(i===j));
  function rref(rows,d){
    let a=rows.map(r=>r.slice()), piv=[],k=0;
    for(let j=0;j<d&&k<a.length;j++){
      let t=a.findIndex((r,i)=>i>=k&&r[j]!==0);if(t<0)continue;
      [a[k],a[t]]=[a[t],a[k]];a[k]=a[k].map(x=>mod(x*inv(a[k][j])));
      for(let i=0;i<a.length;i++)if(i!==k&&a[i][j])a[i]=add(a[i],a[k],-a[i][j]);
      piv.push(j);k++;
    }
    return {rows:a.slice(0,k),piv};
  }
  const basis=rows=>rref(rows,n).rows;
  function nullspace(rows){
    const {rows:a,piv}=rref(rows,n);
    return Array.from({length:n},(_,i)=>i).filter(i=>!piv.includes(i)).map(i=>{
      let r=unit(i,n);piv.forEach((j,k)=>r[j]=mod(-a[k][i]));return r;
    });
  }
  const intersection=(a,b)=>nullspace([...nullspace(a),...nullspace(b)]);
  function det(rows){
    const d=rows.length;let a=rows.map(r=>r.slice()),v=1;
    for(let j=0;j<d;j++){
      let i=a.findIndex((r,k)=>k>=j&&r[j]!==0);if(i<0)return 0;
      if(i!==j){[a[i],a[j]]=[a[j],a[i]];v=mod(-v)}
      v=mod(v*a[j][j]);let z=inv(a[j][j]);
      for(let k=j+1;k<d;k++)a[k]=add(a[k],a[j],-mod(a[k][j]*z));
    }return v;
  }
  function matrix(){
    let a;do{a=Array.from({length:n},()=>Array.from({length:n},rand))}while(!det(a));return a;
  }
  function coordinates(rows,b){
    const z=rref(b.map((r,i)=>[...r,...unit(i,n)]),n).rows.map(r=>r.slice(n));
    return rows.map(r=>unit(0,n).map((_,j)=>mod(r.reduce((s,x,i)=>s+x*z[i][j],0))));
  }
  function groups(E){
    const g=new Map();
    for(let i=0;i<n;i++){
      const S=E.flatMap((e,j)=>e.includes(i)?[j]:[]),k=S.join(",");
      if(!g.has(k))g.set(k,{S,V:[]});g.get(k).V.push(i);
    }
    return [...g.values()].sort((a,b)=>b.S.length-a.S.length||a.V[0]-b.V[0]);
  }
  function build(E,A,noise){
    return E.map((e,k)=>{
      let rows=e.map(v=>noise(k,v).reduce((r,[j,c])=>add(r,A[j],c),A[v].slice()));
      for(let z=0;z<9;z++){const i=z%3,j=(z+1)%3;rows[i]=add(rows[i],rows[j],rand())}
      return rows;
    });
  }
  function covers(E){
    let out=[];
    for(let i=0;i<E.length;i++)for(let j=i+1;j<E.length;j++)if(new Set([...E[i],...E[j]]).size===n)out.push([i,j]);
    return out;
  }
  function open(E,C,I){
    const v=I.flatMap(i=>E[i]);if(v.length!==n||new Set(v).size!==n)throw Error("not cover");
    let parity=0;for(let i=0;i<n;i++)for(let j=i+1;j<n;j++)parity^=+(v[i]>v[j]);
    return mod((parity?-1:1)*det(I.flatMap(i=>C[i])));
  }
  function flagAttack(E,C,coef){
    let F=[],B=[],byLabel=Array(n);
    for(const {S,V} of groups(E)){
      if(!S.length)return null;
      let Q=S.map(j=>basis([...F,...C[j]])).reduce(intersection);
      if(Q.length!==F.length+V.length)return null;
      let newRows=[];
      for(const r of Q)if(basis([...B,r]).length>B.length){B.push(r);newRows.push(r)}
      if(newRows.length!==V.length)return null;
      V.forEach((v,k)=>byLabel[v]=newRows[k]);F=Q;
    }
    let val=det(byLabel),minors=E.map((e,k)=>det(coordinates(C[k],byLabel).map(r=>e.map(i=>r[i]))));
    if(minors.includes(0))return null;
    for(let i=0;i<E.length;i++)val=mod(val*pow(coef[i]<0?inv(minors[i]):minors[i],Math.abs(coef[i])));
    return {val,minors};
  }
  const E0=[[0,1,2],[2,3,4],[0,4,5],[0,2,4]], c=[1,1,1,-1];
  const A0=matrix(),order=groups(E0).flatMap(g=>g.V);
  const C0=build(E0,A0,(_,v)=>order.slice(0,order.indexOf(v)).map(j=>[j,rand()]));
  const incidence=Array.from({length:n},(_,v)=>E0.reduce((s,e,k)=>s+c[k]*+(e.includes(v)),0));
  const attacked=flagAttack(E0,C0,c);
  if(covers(E0).length||incidence.some(x=>x!==1)||attacked?.val!==det(A0))throw Error("false control");
  let E1=[];for(let i=0;i<n;i++)for(let j=i+1;j<n;j++)for(let k=j+1;k<n;k++)E1.push([i,j,k]);
  const e=E1.findIndex(x=>x.join()==="0,2,3"),f=E1.findIndex(x=>x.join()==="1,2,4");
  const A1=matrix(),C1=build(E1,A1,(k,v)=>k===e&&v===0?[[1,7]]:k===f&&v===1?[[0,13]]:[]);
  const I=covers(E1),vals=I.map(i=>open(E1,C1,i));
  if(!vals.length||vals.some(x=>x!==det(A1)))throw Error("conflict-cycle correctness");
  const clean=E1.findIndex(x=>x.join()==="0,4,5");
  const inter=intersection(C1[e],C1[clean]).length;
  if(inter!==0)throw Error("old common-line invariant survived");
  const coef=E1.map((_,i)=>+I[0].includes(i));
  const old=flagAttack(E1,C1,coef);
  if(old!==null)throw Error("specific old flag resolver unexpectedly worked");
  return {field:p,n,false_case:{edges:E0,signed_incidence:c,coverage:incidence,exact_covers:covers(E0),det:det(A0),public_recovery:attacked},conflict_cycle:{edges:E1,noise_edges:[E1[e],E1[f]],noise_coefficients:[7,13],det:det(A1),all_cover_determinants:vals,shared_label_intersection_dimension:inter,old_support_order_resolver:old}};
}
console.log(JSON.stringify(checker(), null, 2));
```

Observed output:

```json
{
  "field": 101,
  "n": 6,
  "false_case": {
    "edges": [
      [
        0,
        1,
        2
      ],
      [
        2,
        3,
        4
      ],
      [
        0,
        4,
        5
      ],
      [
        0,
        2,
        4
      ]
    ],
    "signed_incidence": [
      1,
      1,
      1,
      -1
    ],
    "coverage": [
      1,
      1,
      1,
      1,
      1,
      1
    ],
    "exact_covers": [],
    "det": 56,
    "public_recovery": {
      "val": 56,
      "minors": [
        94,
        51,
        37,
        39
      ]
    }
  },
  "conflict_cycle": {
    "edges": [
      [
        0,
        1,
        2
      ],
      [
        0,
        1,
        3
      ],
      [
        0,
        1,
        4
      ],
      [
        0,
        1,
        5
      ],
      [
        0,
        2,
        3
      ],
      [
        0,
        2,
        4
      ],
      [
        0,
        2,
        5
      ],
      [
        0,
        3,
        4
      ],
      [
        0,
        3,
        5
      ],
      [
        0,
        4,
        5
      ],
      [
        1,
        2,
        3
      ],
      [
        1,
        2,
        4
      ],
      [
        1,
        2,
        5
      ],
      [
        1,
        3,
        4
      ],
      [
        1,
        3,
        5
      ],
      [
        1,
        4,
        5
      ],
      [
        2,
        3,
        4
      ],
      [
        2,
        3,
        5
      ],
      [
        2,
        4,
        5
      ],
      [
        3,
        4,
        5
      ]
    ],
    "noise_edges": [
      [
        0,
        2,
        3
      ],
      [
        1,
        2,
        4
      ]
    ],
    "noise_coefficients": [
      7,
      13
    ],
    "det": 66,
    "all_cover_determinants": [
      66,
      66,
      66,
      66,
      66,
      66,
      66,
      66,
      66,
      66
    ],
    "shared_label_intersection_dimension": 0,
    "old_support_order_resolver": null
  }
}
```

Preservation: one fresh text note only, via the branch contents create action because the available metadata does not expose a base tree SHA for an expected-head tree transaction. Recheck PR head immediately before create; no ordinary PR comment. Verify actual returned commit, comparison to start, and exact fetched note bytes/blob separately.
