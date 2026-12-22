# Hidden triangular flag with high-degree conditional affine fibers — original-source release construction/repair preflight

2026-12-21. Actual start syscoin/PVUGC PR #1, open/draft/unmerged, same-repository branch research/pq-wkem-validation-20260918, head 0f1f1e940f3cde98e41f1996582d0437bfcb7ef2, tree 9eb4c6f2776b6a8315b72674141710c81e5db9bf. Read PR metadata, returned substantive discussion through R225, exact head file FUSED_LOCAL_CHART_RELEASE_PREFLIGHT_20261221_e645ef9.md (blob 496b052e87bd295d30182a6f369698f713be54f5), IRREVERSIBLE_TRANSFORMATION_RELEASE_PREFLIGHT_20261221_8738254.md (0bb997d5f12ab9e47edf72549874332545f2c11b), JOINT_NONLINEAR_STATE_RELEASE_PREFLIGHT_20261221_021584e.md (85ce5421c0bfa1876a8abe7689d1ecfa9d2f9391), SEMANTIC_OVERWRITE_SAMPLER_PREFLIGHT_20261221_4da7128.md (9ce11b3e645c7e14d3f37da2c15107bbd61caa79), and ONE_WAY_SESSION_REKEY_PREFLIGHT_20261221_ed9a9c7.md at that exact head. Bounded commit-message searches for term rewriting, rewrite system, confluence, normal form and punctured code returned no matches; these are not a novelty determination. No external research, new Core claim, production change or automation change.

## Selection before implementation

Missing operation: an actual serialized public evaluator that gives the SAME precommitted safe native cancellation capability for EVERY qualifying ORIGINAL certificate, with all three independently sufficient grounds and all authentic source, maturity, claim and endpoint checks cryptographically inside release. It must not rely on a secret evaluator or separately supplied accepting flags. The latest locally fused reversible circuit failed because inverting the suffix after the last nonbijective local gate exposed a bounded-locality chart. Simply appending a public hash, adding independently erased garbage, or hiding a copy of the same invertible chart behind padding leaves that attack intact; these variants were rejected before implementation.

Here the mathematical change is an ordinary Boolean DAG (not a sequence of locally reversible state gates) for a globally mixed triangular state encoding with high-degree control functions and input-dependent dense affine fiber transformations. The hidden outer affine maps mix all coordinates across both blocks; the public interface has neither a marked coordinate partition nor a prescribed invertible state suffix. The high-degree controls use k independent affine forms with truth tables of size 2^k, k=O(log(m+lambda)) unbounded as dimensions grow, not a full-state ANF coefficient list. In particular the previous fixed-degree vanishing-space learning bound with monomial count m^D cannot be assumed polynomial here. This is a different succinct state interface, not another R327 low-degree additive private-coefficient evaluator or a label transport/rekey. Syntax may leak additional structure; the following exact black-box attack does not require it. The goal was to see whether a hidden flag of nonlinear affine fibers could provide the missing jointly simulated public correlation.

Use the conditional compilation interface to the complete original deterministic bounded verifier: nonempty CNF clauses on a global certificate and its deterministic trace, with gate equivalences and asserted accepting output. Each qualifying original witness lifts, and every satisfying assignment projects to a qualifying original certificate if the complete verifier is faithfully compiled. Preserve all original typed three-ground OR, authenticated history/coverage/depth and exact claim/native context. No actual BTC/SYS verifier/compiler was implemented or newly audited in this run. No narrowing of the original relation is claimed. The diagnostic uses synthetic clauses only. Empty clauses can be replaced by two contradictory unit clauses.

## A. Actual serialized repair at the conditional clause interface

Let F have m nonempty clauses and n global variables. Write semantic state s=(s_U,s_V) of p+q=m bits, initially zero. A(j,b) sets to one precisely the clause coordinates hit by variable j at value b and leaves all others unchanged. All constraints see the same chosen global bit. A(n,z_n)...A(1,z_1)(0)=1^m iff z satisfies F.

For each layer i choose secret invertible affine L_i on p bits and G_i on all m bits, and invertible linear B_i on q bits. Divide V internally into left/right blocks. Choose matrix-valued F_i(u) and vector t_i(u) whose individual entries are Boolean functions of k independent affine forms of u. Each function is represented by its 2^k truth table; choose table parity odd for degree k in those forms. Define the involutory linear shear at fixed u,

    S_i(u)(v_L,v_R)=(v_L,v_R XOR F_i(u)v_L).

Define the whole nonlinear encoding:

    u=L_i(s_U)
    v=B_i S_i(u) s_V XOR t_i(u)
    M_i(s)=G_i(u,v).

M_i is a bijection: invert G_i, recover s_U via L_i^{-1}, and recover s_V via S_i(u) B_i^{-1}(v XOR t_i(u)). Even with the same u, the v-fiber map can vary densely between distinct u values. The outer G_i hides the split in encoded coordinates. There is no need to publish a separate inverse, but constructing the ordinary circuit certainly does not establish that its syntax is hiding.

Build publishes P(j,b)=M_j A(j,b) M_(j-1)^{-1} as a DAG of ordinary XOR, AND, constant and 3-input multiplexer tables. Compute each high-degree control with the indicated affine forms and a multiplexer tree. Use independent XOR encodings on internal wires: a gate f with incoming encoding vector a and outgoing bit c becomes f'(x)=f(x XOR a) XOR c. Input and final output encoding bits are zero relative to the external already-encoded state. Publish topological order, wire identifiers and transformed local tables, not the separate mask factors or the U/V split. Randomize topological order; wire numbering or syntax could reveal additional information, which the attack below ignores. These are irreversible ordinary gates with fanout, not an invertible state sequence. Build is polynomial for k<=c log_2(m+lambda): each table has polynomial length, all matrix operations and the number of gates are polynomial. The theoretical algorithm uses ordinary bit arrays and uniform independent coins; the bounded checker uses small integers, deterministic fixture coins and diagnostic-only exhaustive inverse/mask checks.

Build computes K=M_n(1^m), publishes M_0(0) and E=sigma_cancel XOR H_expand(full_ctx,K). Use typed length-delimited expansion including capsule ID, original claim/source/chain/window/replay/maturity and exact safe native message/VK bindings. The fixture implements SHA-256 on a synthetic context and a 32-byte synthetic payload, not a native signature or the complete production context. Opening follows the actual complete lifted witness bits through the public rows and unmasks E. Masks telescope; every qualifying witness gives precisely K. The code's ability to evaluate arbitrary encoded states is part of the full public view, not an honest-path restriction. Neither a full joint simulator nor malicious-setup proof follows from correctness.

## B. New adaptive quotient-and-fiber recovery, with no known flag or invertible suffix

Write Q(j,b) for P(j,b) followed by every later zero-choice row. This is publicly evaluable on every m-bit state, and exactly equals M_n A_I M_(j-1)^{-1}, where I is the union of clause hit coordinates of j,b and subsequent zero choices. The attacker need not know I. Every image contains K. The union of I over all j,b contains every clause coordinate by nonemptiness. Conjugation by the mask bijections preserves the constant fiber size 2^|I| of the semantic overwrite A_I.

Important degree bound: although the composed public DAG may be large, the function Q telescopes. In the initial inverse encoding, u is affine in the full arbitrary input x, and the inverse shear of B^{-1}(v XOR t(u)) has degree at most 2k+1. The semantic overwrite is affine. In the final encoding, the new u is affine in x and the final shear multiplies by degree-k functions of that u. Thus each coordinate of Q has degree at most D=3k+1 (a conservative bound), not k raised to the number of rows. D=O(log(m+lambda)). There is no need to enumerate all degree-D monomials.

For all maps Q and all x,a,b in F2^m define the vector second difference

    Delta_Q(x,a,b)=Q(x) XOR Q(x XOR a) XOR Q(x XOR b) XOR Q(x XOR a XOR b).

Let W be their joint linear span. Let V_final be the linear direction of the hidden final v-fiber (image under the linear part of G_n of 0^p times F2^q). The true final u-projection is affine as a function of x for every Q, so W is contained in V_final. Equality is NOT necessary.

Learn W by sampling independent uniform triples for every Q. For each linear functional ell not annihilating W, some map has a nonzero Boolean polynomial ell.Delta_Q of degree <=D on the 3m sampled bits (linear substitutions preserve the degree bound). Any nonzero multilinear polynomial of degree d over F2 has relative support >=2^-d: induct on a variable in a highest-degree monomial; a nonzero derivative of degree d-1 forces a nonzero original value for at least one of the two choices. Constants are immediate. Hence T=ceil(2^D*((m+lambda)*ln(2)+ln(2n)+1)) independent triples per map suffice. If the sampled span misses W, some ell annihilates the sampled span but not W; union over <=2^m functionals bounds this failure probability by 2^-lambda. Keep only a linear basis as samples arrive. T is polynomial because D is logarithmic. This is a classical public-input recovery argument, not a quantum extraction assumption.

Take pi to be the linear quotient map with rows any basis of W^perp. Every pi Q is exactly affine: its second differences vanish, and the identity at x=0 gives additivity after subtracting the constant. Recover each affine map using its values at zero and the m standard basis vectors. Intersect their affine images by Gaussian elimination to obtain the quotient affine subspace Z. K projects into Z. The hidden true final u-projection factors through pi up to an affine constant, because its linear part annihilates W. On each individual image Q its semantic U coordinates fixed by I_U are one. Intersection over all Q forces every U coordinate to one. Consequently EVERY quotient value in Z forces the correct final U, even if Z has positive dimension and W is strictly smaller than V_final. No recovery of G_n, L_n, the U/V split, or the secret control functions is necessary.

For each Q compute the affine input set

    X_Q={x : pi Q(x) is in Z}.

It is nonempty (K is in Q's image) and efficiently described by pulling back affine equations for Z through pi Q. Any x in X_Q has final semantic U=1^p. Its image is exactly

    Y_Q={ M_n(1^p,v) : v_i=1 for i in I_V, pi M_n(1^p,v) in Z }.

Both directions follow from the overwrite image and the definition of X_Q. At fixed semantic U, M_n is affine and injective in v, so Y_Q is an affine subspace. Uniform x in X_Q gives uniform y in Y_Q: all y in Q's original image have exactly 2^|I| preimages, and X_Q is defined solely by an image restriction. This uniformity is exact, including when W is proper or the quotient intersection is positive-dimensional.

Sample X_Q uniformly by solving its affine equations and taking random coefficients of a nullspace basis. Recover the affine span of Q(x). With T2=m+lambda+ceil(log_2(2n))+2 samples per map, failure probability to span all Y_Q is at most 2^(-lambda) jointly: a missing span lies in a proper affine hyperplane of Y_Q, there are at most 2^(m+1) such hyperplanes per map, and each independent uniform sample lies in any one with probability 1/2. Compute all these affine equations and intersect Y_Q. The intersection is exactly {K}, since all U and all V clause coordinates are forced to one by coverage; the extra quotient restriction keeps K. Solve for K, then compute the real published pad and recover the exact supplied payload.

This algorithm uses only arbitrary-input public row evaluations and ordinary linear algebra; no public invertible suffix, local-chart projection, mask factors, representation volunteered by an adversary, source proof or internal secret state is needed. Overall failure probability <=2^(1-lambda) under fresh attack sampling for any masks of the specified form; choose lambda+1 in the bounds if desired. It works on FALSE and hard-TRUE without a SHA or native-signature break. It does not prove a general impossibility of hash-only witness encryption, and it does not identify a defect in the original source relation. The full public view already fails at the exact-payload recovery condition even before auxiliary/native and sibling correlations are added.

## C. Selection handoff

Reject the hidden-flag/log-degree conditional-affine family, including secret coordinate mixes, rearranged ordinary DAG gates, additional layers of the same two-block shear, or swapping the output hash. Such changes preserve the exact black-box attack when the final encoding has the stated affine fibers and the telescoped Q degree remains O(log(m+lambda)). The new recovery is not merely the old monomial/low-rank attack: it learns a vector derivative span, takes a quotient, and conditions by affine preimages before solving the second fiber. The sample complexity is exponential in D, NOT m^D.

A distinct successor would have to break at least one of the structural facts used jointly here: the existence of a common hidden affine quotient of all Q that fixes the final U, the affine nature of the remaining fiber at that U, or the efficiently learnable joint difference span. Merely raising the degree while preserving an exposed decoder is not a construction. A meaningful fully nontriangular successor needs actual polynomial serialization and a full-public simulator, not an unimplemented nonlocal secret gate. No candidate for that successor, full original-source release, malicious setup, QPT hard-TRUE extraction, accepted native forgery reduction or multi-capsule composition is supplied here. No changes to R316 maturity correction, R225 endpoint scope, the three original grounds or the separate one-honest N-of-N preauthorization boundary. No qualifying notification or ordinary PR comment.

## D. Executed diagnostic and provenance

The self-contained JavaScript below is the executed checker function, with a console output wrapper for reproduction in a standard JS runtime. Executed twice in the V8 tool and twice again for preservation with identical output. Deterministic xorshift coins are diagnostic-only. The code checks the SHA-256 abc vector, serializes ordinary masked Boolean DAGs, tests ordered correctness on every assignment of one fixed FALSE and one fixed TRUE formula, then recovers the exact synthetic payload from the public serialized view alone. The fixture caches exhaustive maps and checks sampled derivative and conditional image spans against exact finite ones; that exhaustive cache is NOT part of the general polynomial attack. The fixture uses a 128-triple and 64-image sample budget per map rather than the loose general union bound. No general compiler for the original source, real native signature, QPT simulation, parameter sweep, external search or independent agent was run. No publication receipt is a research advance.

```javascript
const checker = () => {
  const assert=(p,msg)=>{if(!p)throw Error(msg)};
  let seed=0x3bf97a21;
  const rnd=()=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return seed>>>0};
  const mask=d=>(1<<d)-1;
  const dot=(a,b)=>{let x=a&b,r=0;while(x){x&=x-1;r^=1}return r};
  const vec=(rows,x)=>rows.reduce((v,r,i)=>v|(dot(r,x)<<i),0);
  const solve=(eqs,d)=>{
    const a=eqs.map(r=>r.slice()),piv=[];let r=0;
    for(let c=0;c<d;c++){
      const i=a.findIndex((e,i)=>i>=r&&((e[0]>>c)&1));
      if(i<0)continue;
      [a[r],a[i]]=[a[i],a[r]];
      for(let j=0;j<a.length;j++)if(j!==r&&((a[j][0]>>c)&1)){a[j][0]^=a[r][0];a[j][1]^=a[r][1]}
      piv.push(c);r++;
    }
    if(a.some(e=>e[0]===0&&e[1]))return null;
    const base=piv.reduce((v,c,i)=>v|(a[i][1]<<c),0),dirs=[];
    for(let f=0;f<d;f++)if(!piv.includes(f)){
      let v=1<<f;for(let i=0;i<piv.length;i++)if((a[i][0]>>f)&1)v|=1<<piv[i];dirs.push(v)
    }
    return {base,dirs};
  };
  const annih=(dirs,d)=>solve(dirs.map(v=>[v,0]),d).dirs;
  const constraints=(base,dirs,d)=>annih(dirs,d).map(v=>[v,dot(v,base)]);
  const rank=(vs,d)=>d-annih(vs,d).length;
  const spanEq=(a,b,d)=>rank(a,d)===rank(b,d)&&rank(a.concat(b),d)===rank(a,d);
  const sample=A=>A.dirs.reduce((x,v)=>x^((rnd()&1)?v:0),A.base);
  const lin=(d,shift)=>{
    const rows=Array.from({length:d},(_,i)=>1<<i);
    for(let i=0;i<16*d;i++){let a=rnd()%d,b=rnd()%d;if(a!==b)rows[a]^=rows[b]}
    const inverse=Array.from({length:d},(_,i)=>solve(rows.map((r,j)=>[r,+(j===i)]),d).base);
    const invRows=Array.from({length:d},(_,i)=>inverse.reduce((r,v,j)=>r|(((v>>i)&1)<<j),0));
    const t=shift?rnd()&mask(d):0;
    for(let x=0;x<(1<<d);x++)assert(vec(invRows,vec(rows,x))===x,"fixture linear inverse");
    return {rows,t,inv:{rows:invRows,t:vec(invRows,t)}};
  };
  const func=(p,k)=>{
    const forms=[];while(forms.length<k){const z=rnd()&mask(p);if(rank(forms.concat(z),p)>forms.length)forms.push(z)}
    const table=Array.from({length:1<<k},()=>rnd()&1);
    if(!table.reduce((a,b)=>a^b,0))table[0]^=1;
    return {forms,t:rnd()&mask(k),table};
  };
  const funVal=(f,u)=>f.table[vec(f.forms,u)^f.t];
  const mkMask=(p,q,k)=>({L:lin(p,true),B:lin(q,false),G:lin(p+q,true),
    F:Array.from({length:q-(q>>1)},()=>Array.from({length:q>>1},()=>func(p,k))),
    t:Array.from({length:q},()=>func(p,k))});
  const enc=(M,s,p,q)=>{
    const u=vec(M.L.rows,s&mask(p))^M.L.t;
    let v=s>>>p;
    for(let r=0;r<M.F.length;r++)for(let l=0;l<M.F[r].length;l++)
      v^=(funVal(M.F[r][l],u)*((v>>l)&1))<<(r+(q>>1));
    v=vec(M.B.rows,v)^M.t.reduce((a,f,i)=>a|(funVal(f,u)<<i),0);
    return vec(M.G.rows,u|(v<<p))^M.G.t;
  };
  const circuit=(d)=>{
    const gates=[];let next=d;
    const gate=(ins,tab)=>{const id=next++;gates.push({id,ins:ins.slice(),tab:tab.slice()});return id};
    const bit=b=>gate([],[b]);
    const xor=(a,b)=>gate([a,b],[0,1,1,0]);
    const and=(a,b)=>gate([a,b],[0,0,0,1]);
    const mux=(s,a,b)=>gate([s,a,b],Array.from({length:8},(_,i)=>(i&1)?(i>>2)&1:(i>>1)&1));
    const aff=(A,x)=>A.rows.map((r,i)=>x.reduce((v,w,j)=>(r>>j)&1?xor(v,w):v,bit((A.t>>i)&1)));
    const fval=(f,u)=>{
      const a=aff({rows:f.forms,t:f.t},u);let t=f.table.map(bit);
      for(const s of a){const z=[];for(let j=0;j<t.length;j+=2)z.push(mux(s,t[j],t[j+1]));t=z}
      return t[0];
    };
    const shear=(M,u,v)=>{
      const z=v.slice(),l=M.F[0].length;
      for(let r=0;r<M.F.length;r++)for(let i=0;i<l;i++)
        z[l+r]=xor(z[l+r],and(fval(M.F[r][i],u),v[i]));
      return z;
    };
    const serialize=outs=>{
      const out=outs.map(w=>gate([w],[0,1])),outSet=new Set(out),masks=Array(d).fill(0);
      const g=gates.map(({id,ins,tab})=>{
        let p=0;ins.forEach((w,i)=>p|=masks[w]<<i);
        const q=outSet.has(id)?0:rnd()&1;masks[id]=q;
        return {id,ins,tab:tab.map((_,x)=>tab[x^p]^q)};
      });
      // Random topological ordering, no semantic-stage markers in the serialized row.
      const ready=new Set(Array.from({length:d},(_,i)=>i)),todo=g.slice(),ordered=[];
      while(todo.length){
        const candidates=[];for(let i=0;i<todo.length;i++)if(todo[i].ins.every(w=>ready.has(w)))candidates.push(i);
        assert(candidates.length,"DAG");const i=candidates[rnd()%candidates.length],v=todo.splice(i,1)[0];
        ordered.push(v);ready.add(v.id);
      }
      return {d,out,gates:ordered};
    };
    return {bit,xor,aff,fval,shear,serialize};
  };
  const evalRow=(R,x)=>{
    const a=[];for(let i=0;i<R.d;i++)a[i]=(x>>i)&1;
    for(const g of R.gates){let idx=0;for(let i=0;i<g.ins.length;i++)idx|=a[g.ins[i]]<<i;a[g.id]=g.tab[idx]}
    return R.out.reduce((v,w,i)=>v|(a[w]<<i),0);
  };
  const makeRow=(A,B,h,p,q)=>{
    const d=p+q,C=circuit(d),x=Array.from({length:d},(_,i)=>i);
    const decoded=C.aff(A.G.inv,x),u=decoded.slice(0,p),v=decoded.slice(p);
    const su=C.aff(A.L.inv,u),sv=C.shear(A,u,C.aff(A.B.inv,v.map((w,i)=>C.xor(w,C.fval(A.t[i],u)))));
    const z=su.concat(sv).map((w,i)=>(h>>i)&1?C.bit(1):w);
    const U=C.aff(B.L,z.slice(0,p));
    const V=C.aff(B.B,C.shear(B,U,z.slice(p))).map((w,i)=>C.xor(w,C.fval(B.t[i],U)));
    return C.serialize(C.aff(B.G,U.concat(V)));
  };
  // SHA-256 implementation for the synthetic 32-byte payload KDF.
  const sha256=bytes=>{
    const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const rot=(x,n)=>(x>>>n)|(x<<(32-n)), b=bytes.slice(),len=bytes.length*8;
    b.push(128);while(b.length%64!==56)b.push(0);b.push(0,0,0,0,(len>>>24)&255,(len>>>16)&255,(len>>>8)&255,len&255);
    for(let j=0;j<b.length;j+=64){
      const w=[];for(let i=0;i<16;i++){const z=j+4*i;w[i]=(b[z]<<24)|(b[z+1]<<16)|(b[z+2]<<8)|b[z+3]}
      for(let i=16;i<64;i++){const a=w[i-15],z=w[i-2];w[i]=(w[i-16]+(rot(a,7)^rot(a,18)^(a>>>3))+w[i-7]+(rot(z,17)^rot(z,19)^(z>>>10)))|0}
      let [a,c,d,e,f,g,h,i]=H;
      for(let t=0;t<64;t++){
        const t1=(i+(rot(f,6)^rot(f,11)^rot(f,25))+((f&g)^(~f&h))+K[t]+w[t])|0;
        const t2=((rot(a,2)^rot(a,13)^rot(a,22))+((a&c)^(a&d)^(c&d)))|0;
        [a,c,d,e,f,g,h,i]=[(t1+t2)|0,a,c,d,(e+t1)|0,f,g,h];
      }
      H=H.map((v,i0)=>(v+[a,c,d,e,f,g,h,i][i0])|0);
    }
    return H.flatMap(v=>[(v>>>24)&255,(v>>>16)&255,(v>>>8)&255,v&255]);
  };
  const hex=b=>b.map(x=>x.toString(16).padStart(2,"0")).join("");
  const ascii=s=>Array.from(s,c=>c.charCodeAt(0));
  const be4=x=>[(x>>>24)&255,(x>>>16)&255,(x>>>8)&255,x&255];
  assert(hex(sha256(ascii("abc")))==="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA fixture vector");
  const pad=(ctx,m,key)=>sha256(ascii("WKEM-TRIANGULAR-DAG-v1").concat(be4(ctx.length),ascii(ctx),be4(m),be4(key),be4(0)));
  const xorBytes=(a,b)=>a.map((x,i)=>x^b[i]);
  const hit=(F,j,b)=>F.reduce((v,c,i)=>v|(c.includes(b?j+1:-j-1)?1<<i:0),0);
  const degree=(values,m)=>{
    const a=values.slice();for(let i=0;i<m;i++)for(let x=0;x<a.length;x++)if(x&(1<<i))a[x]^=a[x^(1<<i)];
    return a.reduce((d,v,i)=>v?Math.max(d,i.toString(2).replace(/0/g,"").length):d,0);
  };
  const build=(F,p,k,ctx,payload)=>{
    const m=F.length,q=m-p,n=Math.max(...F.flat().map(Math.abs)),M=Array.from({length:n+1},()=>mkMask(p,q,k));
    const rows=Array.from({length:n},(_,j)=>[0,1].map(b=>makeRow(M[j],M[j+1],hit(F,j,b),p,q)));
    const key=enc(M[n],mask(m),p,q),initial=enc(M[0],0,p,q);
    const C=JSON.parse(JSON.stringify({m,n,rows,initial,ctx,E:xorBytes(payload,pad(ctx,m,key))}));
    const vals=Array.from({length:1<<m},(_,s)=>enc(M[n],s,p,q));
    assert(new Set(vals).size===1<<m,"fixture mask bijection");
    // All M and masks are diagnostic-only; public recovery sees only C.
    return {C,key,degree:degree(vals,m)};
  };
  const open=(C,w)=>{
    let x=C.initial;for(let j=0;j<C.n;j++)x=evalRow(C.rows[j][(w>>j)&1],x);
    return xorBytes(C.E,pad(C.ctx,C.m,x));
  };
  const recover=C=>{
    const {m,n}=C,N=1<<m;
    // Exhaustive tables are finite-fixture caches, not the general attack.
    const maps=C.rows.map(row=>row.map(R=>Array.from({length:N},(_,x)=>evalRow(R,x))));
    const Q=[];
    for(let j=0;j<n;j++)for(let b=0;b<2;b++){
      let a=maps[j][b].slice();for(let z=j+1;z<n;z++)a=a.map(x=>maps[z][0][x]);Q.push(a);
    }
    const W=[],exact=[];
    for(const f of Q){
      const base=f[0],cols=Array.from({length:m},(_,i)=>f[1<<i]^base);
      for(let x=0;x<N;x++)exact.push(f[x]^cols.reduce((v,c,i)=>v^(((x>>i)&1)?c:0),base));
      // Bounded sample for this finite fixture; general sample count in derivation.
      for(let t=0;t<128;t++){const x=rnd()&mask(m),a=rnd()&mask(m),b=rnd()&mask(m);W.push(f[x]^f[x^a]^f[x^b]^f[x^a^b])}
    }
    assert(spanEq(W,exact,m),"sampled derivative span equals exact fixture span");
    const normal=annih(W,m),pi=x=>vec(normal,x),r=normal.length;
    const affine=Q.map(f=>{
      const base=pi(f[0]),cols=Array.from({length:m},(_,i)=>pi(f[1<<i])^base);
      for(let x=0;x<N;x++)assert(pi(f[x])===cols.reduce((v,c,i)=>v^(((x>>i)&1)?c:0),base),"quotient affine on all fixture inputs");
      return {base,cols};
    });
    const S=solve(affine.flatMap(A=>constraints(A.base,A.cols,r)),r);
    assert(S,"quotient image intersection");
    const Scon=constraints(S.base,S.dirs,r),all=[];
    for(let i=0;i<Q.length;i++){
      const A=affine[i],f=Q[i],E=solve(Scon.map(([z,t])=>[
        A.cols.reduce((v,c,j)=>v|(dot(z,c)<<j),0),t^dot(z,A.base)]),m);
      assert(E,"conditional affine input set");
      const ys=Array.from({length:64},()=>f[sample(E)]),base=ys[0],dirs=ys.map(y=>y^base);
      const Econs=constraints(E.base,E.dirs,m);
      const actual=Array.from({length:N},(_,x)=>x).filter(x=>Econs.every(([z,t])=>dot(z,x)===t)).map(x=>f[x]);
      assert(actual.length&&spanEq(dirs,actual.map(y=>y^base),m),"sampled conditional image span");
      assert(new Set(actual).size===1<<rank(dirs,m),"conditional image exactly affine in fixture");
      all.push(...constraints(base,dirs,m));
    }
    const T=solve(all,m);assert(T&&T.dirs.length===0,"unique target");
    return {key:T.base,signature:hex(xorBytes(C.E,pad(C.ctx,m,T.base))),derivativeRank:rank(W,m),quotientDimension:r,quotientIntersectionDimension:S.dirs.length};
  };
  const F=[[1],[-1],[2,3],[-2,3],[4,-3],[-4,2],[1,-3],[2,-4],[-2,-3],[3,4]];
  const G=[[1],[1],[2,3],[-2,3],[4,-3],[-4,2],[1,-3],[2,-4],[2,-3],[3,4]];
  const payload=Array.from({length:32},(_,i)=>i);
  return [F,G].map((f,idx)=>{
    const {C,key,degree}=build(f,5,4,"synthetic relation "+idx,payload);
    const good=[];for(let w=0;w<1<<C.n;w++){
      const ok=f.every(c=>c.some(l=>((w>>(Math.abs(l)-1))&1)===+(l>0)));
      if(ok)good.push(w);
      assert((hex(open(C,w))===hex(payload))===ok,"all fixture witnesses");
    }
    assert((good.length>0)===(idx===1),"fixture truth");
    const R=recover(C);assert(R.key===key&&R.signature===hex(payload),"public exact payload recovery");
    return {fixture:idx===0?"FALSE":"TRUE",m:C.m,n:C.n,maskDegree:degree,accepting:good,
      publicDAGGates:C.rows.flat().reduce((v,r)=>v+r.gates.length,0),expectedKey:key,...R};
  });
};
const out=checker(), out2=checker();
if(JSON.stringify(out)!==JSON.stringify(out2))throw Error('nonreproducible');
console.log(JSON.stringify(out));
```

Captured output (JSON):

```json
[{"fixture":"FALSE","m":10,"n":4,"maskDegree":5,"accepting":[],"publicDAGGates":9860,"expectedKey":552,"key":552,"signature":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","derivativeRank":5,"quotientDimension":5,"quotientIntersectionDimension":0},{"fixture":"TRUE","m":10,"n":4,"maskDegree":5,"accepting":[15],"publicDAGGates":9874,"expectedKey":641,"key":641,"signature":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","derivativeRank":5,"quotientDimension":5,"quotientIntersectionDimension":0}]
```
