# High-degree locally fused joint-state transitions — original-source release construction/repair preflight

2026-12-21. Actual start syscoin/PVUGC PR #1, open/draft/unmerged, same-repository branch research/pq-wkem-validation-20260918, e645ef91af5544cedd21a494cca2a6ec54e43767. Read PR metadata, returned substantive comments through R225, exact latest head filename and JOINT_NONLINEAR_STATE_RELEASE_PREFLIGHT_20261221_021584e.md (blob 85ce5421c0bfa1876a8abe7689d1ecfa9d2f9391), IRREVERSIBLE_TRANSFORMATION_RELEASE_PREFLIGHT_20261221_8738254.md, SEMANTIC_OVERWRITE_SAMPLER_PREFLIGHT_20261221_4da7128.md, CROSSED_FREE_WORD_RELEASE_PREFLIGHT_20261221_53ca51a.md, ONE_WAY_SESSION_REKEY_PREFLIGHT_20261221_ed9a9c7.md, DECOMPOSABLE_SOURCE_JOIN_PREFLIGHT_20261221_cc0272f.md and DUAL_MODE_COMMITMENT_RELEASE_PREFLIGHT_20261221_48f68b6.md at the actual start. Bounded commit-message searches for matrix pencil, Schur complement, resolvent, rank drop, singular system returned no matches; those other proposals were rejected before implementation, and these searches are not a novelty determination. No external research, new Core claims or production changes.

## Selection before implementation

The missing operation is a classical-PPT serialized public evaluation that returns the SAME Build-time frozen native capability on EVERY qualifying complete ORIGINAL certificate, with all three grounds, source authentication, relevance and claim/native context inside the release condition. The immediately preceding joint-state scheme had fixed-degree ANF masks and leaked the exact target through polynomial learning of vanishing spaces. Merely increasing the fixed degree, adding hash wrappers, or publishing a decoder is not a repair.

Here the concrete mathematical change is a high-degree joint permutation represented succinctly by a long sequence of constant-locality reversible gates. Every internal wire mask is independent per row/gate, and the actual irreversible semantic overwrite is fused with its adjacent private nonlinear block permutation, rather than publishing private M_j or inverse M_j as an unmasked circuit. This avoids the explicit low-degree ANF expansion requirement: the total Boolean degree can grow with state dimension, while the gate table representation stays polynomial. The previous degree-based sample bound on the *final* encoded state does not apply unchanged. It is necessary to check whether the fused public syntax itself nevertheless supplies an attack chart. This is not another low-degree private-coefficient evaluator, alternative basis, split-mask adapter, group-hardness assumption or speed optimization. Reject additional local-fusion variants if the exposed-chart attack below applies.

Conditionally compile the complete bounded original deterministic verifier into a nonempty-clause conjunction F on global witness/trace variables. A deterministic lift of every qualifying ORIGINAL certificate satisfies F, and any satisfying assignment projects to a qualifying certificate, by local gate equivalences and the asserted output. All original authentication and relevance, LC coverage/depth and three independent OR grounds must be enforced by that same verifier. No actual BTC/SYS source compiler is constructed/tested in this iteration; the following is a release-layer attempt at that conditional interface. Contradictory unit clauses can encode an empty clause; unused trailing variables may be omitted.

## A. Serialized high-degree candidate

Use m-bit semantic joint state s (one satisfied bit per clause), initially 0. For global variable j and choice b, A(j,b)(s)=s OR hit(j,b), where hit has bit i set exactly when the choice satisfies a literal of clause i. The full ordered sequence yields 1^m iff the assignment satisfies F.

For constant k, partition the semantic wires at each j independently into blocks of size at most k. Choose independent random bijections on each block, composing to T_j. Choose a secret polynomial-length reversible circuit S_j consisting of random k-local reversible gates (e.g. arbitrary three-bit permutations on chosen triples); choose a secret m-bit XOR translation B_j. Let M_j(s)=B_j XOR S_j(T_j(s)). Build uses the exact transition P(j,b)=M_j o A(j,b) o M_(j-1)^(-1).

To serialize without publishing the raw factors, create the sequence:
  inverse(S_(j-1) o T_(j-1)) ;
  fused blocks T_j|_W o (x -> x OR hit|_W), one per block W ;
  S_j .
The fused blocks are explicit 2^|W|-entry tables. Choose fresh local XOR wire encodings at every active-gate output and conjugate each local table t to u -> t(u XOR p) XOR q, with p the current incoming wire encoding and q the fresh outgoing encoding. Preserve inactive wire encodings. At the end restore the chosen external mask B_j by public one-bit remapping tables. Neither p nor q nor the separate raw local factors are serialized. A table is invertible exactly when its underlying local map is. The inverse of a serialized bijective table is constructible directly from that table.

Build publishes the row circuits, initial M_0(0), and E=sigma_cancel XOR H_expand(ctx,K), K=M_n(1^m). The hash expansion is typed and length-delimited with full required claim/source/native binding and capsule ID; the diagnostic below uses a synthetic context instead. Opening computes the actual complete original lift and runs the ordered selected row circuits, then unmasks. Since the internal wire encodings telescope, for every qualifying trace the final state is exactly K. No optional honest-code acceptance check is used to recover the pad. With k constant and polynomial circuit length, actual serialized Build/Open at this interface are classical PPT; their output maps may have degree growing with m. The supplied signature is not generated by this release layer. Correctness is not a security proof.

## B. Public syntax exposes a low-complexity chart even for high-degree final states

Pick a last-variable row (n,b) that hits at least one clause, possible since n is the largest occurring variable. Identify its LAST nonbijective local table, directly from the public serialized table entries. Every later table is bijective, including the deep mixing circuit with all internal wire encodings. Define U to be the composition of this public suffix, and compute U^(-1) by reversing its local tables. Neither the hidden raw decoder nor its masks are needed.

For every semantic s (not just the selected row's image), U^(-1)(M_n(s))=C(s), where C consists of the prefix of T_n's disjoint block permutations, followed by the cut's wire translations. Proof: the suffix contains the remaining disjoint T_n blocks (all necessarily unfaulted/identity overwrite, since we cut after the last nonbijective table), then S_n and the final translations. Cancel the latter factors and the unprocessed disjoint blocks; internal wire translations telescope back to the cut mask. Thus C is a product of unknown bijections each on at most k semantic wires. This identity extends to arbitrary s since the suffix is invertible on the entire encoded state space. It is not necessary that s be reachable along the selected row.

For each j,b evaluate a public map Q(j,b) by starting at a uniform arbitrary encoded input to row (j,b), applying that row, applying all subsequent rows with choice zero, then applying U^(-1). Since M_(j-1) is a permutation, the result is distributed exactly as C of a uniform subcube whose fixed-to-one coordinate set I(j,b) is the union of the hits of j,b and later zero choices. Every Q image contains C(1^m). The union of the I(j,b) covers all semantic clause coordinates.

The new extraction algorithm uses local projection SUPPORTS, not low-degree coefficients or a supplied representation. For every nonempty wire subset J of size <=k (enumerate all), intersect the projected image supports of every Q(j,b) on J. Every intersection contains the corresponding projection of the target C(1^m). For any true block W of C, the projection of each image equals C_W of the allowed subcube of W. Bijection implies that their intersection is C_W of the intersection of those subcubes. By coverage the latter consists of 1^W alone. Consequently every true block has a singleton support intersection. The attacker need not know the partition: every singleton found on any subset is necessarily correct; collectively the true blocks cover every wire. Assemble the resulting complete C(1^m), and evaluate public U to recover exact K and the actual pad.

Uniform sampling makes the general algorithm polynomial without enumerating the joint domain. A projection of <=k coordinates depends on at most k^2 semantic bits because C is blockwise local. Each projected support value therefore has probability >=2^(-k^2) under each uniform subcube. For N=sum_{r=1}^k binom(m,r) and T=ceil(2^(k^2)*(ln(2*n*N*2^k)+lambda ln 2)) independent samples per Q, union bound over all maps, subsets and possible projection values gives probability <=2^(-lambda) that any actual support element is missed. A missing support point is the only source of error. All public evaluations and inverses take polynomial time for fixed k; T is polynomial in m,n,lambda, independent of the actual high Boolean degree of S_n. This attack works on FALSE and hard-TRUE instances, and recovers the exact frozen payload without a hash or native-signature break. It requires no witness, representation, inverse of a nonbijective map, source oracle, leaked private coin, or internal adversary state. The high-degree repair fails despite fusing overwrite with private nonlinear tables.

## C. Precise handoff

A meaningful successor would have to avoid every publicly invertible suffix that exposes a chart of bounded-locality semantic coordinates, not merely conceal which raw gates implement M_n or extend S_n. One direction is to distribute semantic overwrites through a coupled long network so that the post-last-nonbijective chart is itself high-degree and genuinely nonlocal without revealing reversible completions or a semantic decoder. This is not a construction: commuting/fusing disjoint local blocks leaves the displayed attack intact; merely expanding the fused nonlocal table can be exponential. Before implementing such a successor, identify a polynomial serialization and prove that a public arbitrary-input evaluator or reversible completion cannot extract the target, jointly with the source witness lift and simulator. No independent security assumption for this missing operation is supplied.

No full original-source encoder, QPT security proof, malicious setup or auxiliary/sibling-capsule composition. No correction to R316 maturity or R225 endpoint scope, no change to the three grounds or separate one-honest N-of-N trust boundary. No qualifying notification or ordinary PR comment.

## D. Exact executed diagnostic

CPython standard library script below, run twice with identical output. Deterministic Random seeds are fixture coins only, not secure setup. The diagnostic-only retained truth table and exhaustive public support census are restricted to nine bits to measure degree and check the identity; the general Build omits the secret_for_check line and returns only the public serialized capsule, and the general attack uses the sample bound above. The fixtures are synthetic clauses and a 32-byte synthetic payload, not actual native signatures or source evidence. No QPT computation or independent agent invoked. This is a finite diagnostic for the construction and attack, not a parameter sweep or a cryptographic theorem about SHA.

Local script SHA256: 0b2777779cdcbd77088bf3912191f0c477846dd9ffb5f59bee71f812065ebd5b.
Local captured output SHA256 (including newline): 493e97b6a31c99cf98f941fe2792941de5dd57e5cea07e2b2484f07f74fc1fcc.

```python
import hashlib, itertools, json, random

KLOCAL = 3

def project(x, wires):
    return sum(((x >> i) & 1) << p for p, i in enumerate(wires))

def insert(x, wires, v):
    for p, i in enumerate(wires):
        x = (x & ~(1 << i)) | (((v >> p) & 1) << i)
    return x

def run(gates, x):
    for wires, table in gates:
        x = insert(x, wires, table[project(x, wires)])
    return x

def inverse(gates):
    out = []
    for wires, tab in reversed(gates):
        inv = [0] * len(tab)
        assert len(set(tab)) == len(tab)
        for x, y in enumerate(tab):
            inv[y] = x
        out.append((wires, inv))
    return out

def random_gate(wires, rng):
    t = list(range(1 << len(wires)))
    rng.shuffle(t)
    return (list(wires), t)

def partition_gates(m, rng):
    w = list(range(m))
    rng.shuffle(w)
    return [random_gate(w[i:i+KLOCAL], rng) for i in range(0,m,KLOCAL)]

def pad(ctx, v, m, size):
    # Fixture-specific, not an implementation of the original claim context.
    data = b'FUSED_CHART_v1' + len(ctx).to_bytes(4,'big') + ctx + m.to_bytes(4,'big') + v.to_bytes((m+7)//8,'big')
    return b''.join(hashlib.sha256(data+i.to_bytes(4,'big')).digest() for i in range((size+31)//32))[:size]

def xor(a,b): return bytes(x^y for x,y in zip(a,b))

def hide_wires(raw, start_mask, end_mask, m, rng):
    cur = start_mask
    out=[]
    for wires, tab in raw:
        p = project(cur,wires)
        q = rng.randrange(len(tab))
        out.append((wires,[tab[x^p]^q for x in range(len(tab))]))
        cur = insert(cur,wires,q)
    # The last wire masks are restored to the chosen external encoding.
    for i in range(m):
        d = ((cur^end_mask)>>i)&1
        out.append(([i],[d,1^d]))
    return out

def build(F, ctx, sigma, rng):
    m = len(F)
    assert m and all(F)
    n = max(abs(l) for c in F for l in c)
    local = [partition_gates(m,rng) for _ in range(n+1)]
    deep = [ [random_gate(rng.sample(range(m),min(KLOCAL,m)),rng) for _ in range(7*m)] for _ in range(n+1)]
    masks = [rng.randrange(1<<m) for _ in range(n+1)]
    enc = lambda j,x: run(deep[j],run(local[j],x)) ^ masks[j]
    rows=[]
    for j in range(n):
        layer=[]
        for b in (0,1):
            lit = j+1 if b else -(j+1)
            hit = sum((lit in c)<<i for i,c in enumerate(F))
            fused = [(w,[tab[x|project(hit,w)] for x in range(len(tab))]) for w,tab in local[j+1]]
            raw = inverse(local[j]+deep[j]) + fused + deep[j+1]
            layer.append(hide_wires(raw,masks[j],masks[j+1],m,rng))
        rows.append(layer)
    key = enc(n,(1<<m)-1)
    public = dict(m=m,n=n,initial=enc(0,0),rows=rows,ctx=ctx.hex(),E=xor(sigma,pad(ctx,key,m,len(sigma))).hex())
    # Retained only for the diagnostic oracle, not published by Build.
    secret_for_check = (key,[enc(n,x) for x in range(1<<m)])
    return json.loads(json.dumps(public)),secret_for_check

def open_capsule(C,w):
    y=C['initial']
    for j,b in enumerate(w): y=run(C['rows'][j][b],y)
    e=bytes.fromhex(C['E'])
    return xor(e,pad(bytes.fromhex(C['ctx']),y,C['m'],len(e)))

def degree(values,m):
    a=values[:]
    for i in range(m):
        for x in range(1<<m):
            if x & (1<<i): a[x]^=a[x^(1<<i)]
    return max((x.bit_count() for x,v in enumerate(a) if v),default=0)

def recover(C):
    # Exact finite fixture support census. General attack uses uniform samples.
    m,n=C['m'],C['n']
    rows=C['rows']
    last = next(g for g in rows[-1] if any(len(set(t)) != len(t) for _,t in g))
    cut = max(i for i,(_,t) in enumerate(last) if len(set(t)) != len(t))
    suffix=last[cut+1:]
    chart=inverse(suffix)
    # Precompute finite public maps only for fixture speed, not for general PPT attack.
    maps=[[[run(g,x) for x in range(1<<m)] for g in row] for row in rows]
    chart_map=[run(chart,x) for x in range(1<<m)]
    subsets=[J for k in range(1,min(KLOCAL,m)+1) for J in itertools.combinations(range(m),k)]
    intersects=[set(range(1<<len(J))) for J in subsets]
    for j in range(n):
        for b in (0,1):
            image=set(maps[j][b])
            for k in range(j+1,n): image={maps[k][0][x] for x in image}
            image={chart_map[x] for x in image}
            for i,J in enumerate(subsets): intersects[i]&={project(x,J) for x in image}
    recovered,cover=0,0
    for J,S in zip(subsets,intersects):
        assert S
        if len(S)!=1: continue
        v=next(iter(S))
        for p,i in enumerate(J):
            bit=(v>>p)&1
            if cover&(1<<i): assert bit==((recovered>>i)&1)
            recovered |= bit<<i
            cover |= 1<<i
    assert cover==(1<<m)-1
    key=run(suffix,recovered)
    e=bytes.fromhex(C['E'])
    return key,xor(e,pad(bytes.fromhex(C['ctx']),key,m,len(e))),len(suffix),cut

def test():
    F=[[1],[-1],[2,3],[-2,3],[4,-3],[-4,2],[1,-3],[2,-4],[-2,-3]]
    payload=bytes(range(32))
    C,(key,values)=build(F,b'synthetic false clause fixture',payload,random.Random(7393))
    assert not any(all(any(w[abs(l)-1]==int(l>0) for l in c) for c in F) for w in itertools.product((0,1),repeat=C['n']))
    k,s,len_suffix,cut=recover(C)
    assert k==key and s==payload
    # A satisfiable counterpart validates complete ordered correctness (all accepting w).
    G=[[1],[1],[2,3],[-2,3],[4,-3],[-4,2],[1,-3],[2,-4],[2,-3]]
    D,(dk,_)=build(G,b'synthetic true clause fixture',payload,random.Random(7394))
    good=[]
    for w in itertools.product((0,1),repeat=D['n']):
        accept=all(any(w[abs(l)-1]==int(l>0) for l in c) for c in G)
        if accept:
            good.append(w)
            assert open_capsule(D,w)==payload
    assert good
    q,t,_,_=recover(D)
    assert q==dk and t==payload
    print(json.dumps({'m':C['m'],'n':C['n'],'final_mask_degree':degree(values,C['m']),'false_fixture_key':key,'recovered_key':k,'false_payload_recovered':s.hex(),'last_nonbijective_index':cut,'public_suffix_gates':len_suffix,'true_accepting_assignments':good,'true_payload_recovered':t.hex()},sort_keys=True))

if __name__=='__main__': test()
```

Captured output:
```json
{"false_fixture_key": 325, "false_payload_recovered": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "final_mask_degree": 8, "last_nonbijective_index": 68, "m": 9, "n": 4, "public_suffix_gates": 72, "recovered_key": 325, "true_accepting_assignments": [[1, 1, 1, 1]], "true_payload_recovered": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}
```

No qualifying constructive advance. Create-only research preservation after head and absent-path checks; no atomic expected-head lease for this contents action. Commit/readback verification is separate from research progress.
