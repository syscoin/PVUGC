# Pairwise whole-witness mask release preflight — 2026-12-04

NONQUALIFYING. No practical secure ORIGINAL-source release or QPT security theorem. This is a construction/repair attempt with a concrete FALSE counterexample, not an advance in release security.

## Selection / provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start and prewrite reread e619cc0dcfb7df27b4918808718a0b8e927dcbea. Read PR metadata, five latest returned substantive comments through R225, head HAMILTONIAN_PATH_PRODUCT_RELEASE_PREFLIGHT_20261204.md (blob 79654dffe090908d5b50df4ef1c2edc3166594ea), and exact-version READ_ONCE_SOURCE_CUT, CROSS_WITNESS_TRANSCRIPT and PUBLIC_PAIR_SEED_FRONTIER preflights. Narrow commit searches for Shamir, polynomial share, per-witness, key homomorphic, MPC-in-the-head and R289 returned no matches; this is not a novelty determination. Exact destination lookup returned NOT_FOUND/404. No web, external literature, Core reads, new source consensus claims or agents.

Missing operation remains witness-independent classical-PPT Build(x,S), serialized public Open(C,w)=S for every qualifying ORIGINAL certificate, with source authentication inside recovery itself. S is the same frozen safe native cancel capability. V_x must retain the three independently sufficient OR branches, actual source authentication and relevance, contextual rules, maturity, burn, claim, native and replay/window binding. No assumption that a real source verifier is already compiled into the diagnostic below.

The mathematical change from R289's local label splice and the head's commuting path products is to attach cancelling **whole-witness-indexed** random masks to pairs of independently satisfied constraints, and make one secret-bearing offset depend on all incident pair constraints. No reusable garbled wire label or private low-degree evaluator is needed. The central idea was to make mismatched witness states produce different masks even at different constraints. The closest split-mask concern must be evaluated at the level of all exposed seeds AND offsets, not only honest Open.

## Attempt and repair

An initial construction uses a shared binary prefix tree. Split S into m uniform XOR shares a_i (last fixes XOR). At each edge p->pb derive m masks r_i from a common parent seed, with XOR_i r_i=0. Define a_i(pb)=a_i(p) xor r_i and child seed via domain-separated H. Give party i the seed and offset at every node of a prefix cover for its allowed certificates. A common full witness lets all parties descend and cancel. However an unrestricted party's root seed also allows deriving all parties' edge masks, and any descendant share can be translated back to the root. In a FALSE example with party 1 unrestricted, party 2 requiring first bit 0 and party 3 requiring first bit 1, the root seed and two disjoint cover keys directly recover all three root shares. This is the familiar reversible-frame issue; reject without implementing that version.

Repair: separate mask seeds by unordered pair of constraints instead of one shared seed. A nonincident party no longer has a common ancestor seed for the pair. Let each constraint i have variable scope I_i; graph G has a vertex per constraint, and edges at least between constraints that share variables. For each e=ij define U_e=I_i union I_j. Let N_i be the union of I_i and all neighboring scopes. A party table row is an assignment p to N_i satisfying predicate i. For each e publish only the seed for its corresponding q=p|U_e, not an unrestricted root. Different pair scopes can have different variable orders (thus no need to enumerate a common chronological whole-witness prefix). Use independent secret k_e per edge and domain-separated hashes

    M_e(q)=H("offset",ctx,e,k_e,q)
    K_e(q)=H("seed",ctx,e,k_e,q).

For each valid local row p publish the offset and incident seeds

    A_i(p)=a_i xor XOR_{e incident i} M_e(p|U_e)
    C_i(p)=(A_i(p),{K_e(p|U_e)}_e).

Build can enumerate these local states in time polynomial for constant domain, bounded constraint width and bounded degree. A complete original w would select one row per i and evaluate

    B_i(w)=A_i(w|N_i) xor XOR_{e incident i} H("leaf",ctx,e,K_e(w|U_e),w)
    Open(C,w)=XOR_i B_i(w)=S.

All edges cancel on the same witness. The exact same capability is obtained for every valid witness, not one fixed canonical proof. A full original verifier could only be used if a witness-preserving constraint compilation (including all internal-wire consistency, authentication, claim scope and three OR grounds) was available, and this carrier was secure. No such compilation attempted after the following preflight failure. Complete graph of constraint pairs makes N_i typically contain all variables, restoring exponential Build; sparse dependency graph is the explicit attempted repair, not a claimed independent cryptographic assumption.

## Full-view attack on the actual serialized offsets

A public adversary can select MORE THAN ONE row from each party. It needs only odd selected count at each party and even total selected count for each (e,q) across the two endpoints. Then XOR of exposed A_i(p) gives S, without needing any leaf seed or whole-witness hash, and without any global satisfying witness. This is not just the original two-witness local splice: the concrete selection below is a many-row parity marginal that survives pair-specific seed separation and whole-witness rekeying. But the basic linear cancellation is familiar, so reject the carrier rather than enlarging parameter fixtures or proposing another coefficient basis.

Take a triangle-free d-regular graph (d>=2) with vertex constraints and one variable x_e in Z/3Z on each edge, orient edges arbitrarily. At each vertex i require signed sum of incident variables equal charge b_i modulo 3. Choose charges with sum b_i=1 mod3. The relation is FALSE since every global edge term cancels in the sum of all vertex equations. G is precisely the overlap graph of these local constraints.

For each party i select all rows on N_i satisfying the equations at i AND all its neighbors. Since the graph is triangle-free, the neighbors' remaining incident edge-variable sets are disjoint from one another and from the central incident variables (except the fixed central edge to each neighbor). Hence there are 3^(d-1) choices at i, and 3^(d-2) free choices at each neighbor once the central variables are fixed. Count per party is 3^((d-1)+d(d-2)), odd. For each adjacent i,j, restrict to U_ij: any assignment satisfying both i,j equations has exactly 3^((d-1)(d-2)) extensions to the chosen rows of party i; other assignments have zero. The same multiplicity holds from party j. Thus every edge-mask multiplicity in the combined selection is even. All a_i appear odd times, so the public XOR returns S exactly for all coins. No hash break, representation supplied by the attacker, secret evaluator, native forgery or computational assumption is used. A certificate of FALSE is the sum of charges, not a failed verifier test. Triangle-free degree 3 K3,3 gives 243 selected rows per party and 18 combined occurrences for each used edge pad.

This is a counterexample to the general constraint carrier, not a claim about a particular compiled real Bitcoin/Syscoin statement. In particular it does not prove impossibility of a scoped source compiler. It explains why pairwise witness-salted masks and local consistency are insufficient as a general foundation; the secret-bearing offsets are exposed before the whole-witness salt is applied. Making that salt the ONLY path to the offset would require the missing source-dependent release operation, not a post-hoc check.

## Executed diagnostics

Two bounded local CPython scripts were actually executed, stdlib only; no timing or security parameters claimed. First, a diagnostic on 3-colorability of K4/K5 tested whether a parity combination existed for that exact local-state construction; neither yielded one. This finite negative search is not a security result. Exact script SHA256 58ce789dbd855063834985fdd265fb42671a625307bc220a53efd0500a1c38a3:

```python
from itertools import combinations,product
# party = graph coloring constraint (u,v), party state = assignment to union of variables of all neighboring constraints.
# Edge between parties sharing variable. Each pad keyed by assignment to union of the two clauses' variables.
def solve(n, colors, pairs):
    E=[(i,j) for i,j in combinations(range(len(pairs)),2) if set(pairs[i])&set(pairs[j])]
    N=[sorted(set(pairs[i]).union(*(set(pairs[j]) for j in range(len(pairs)) if (min(i,j),max(i,j)) in E))) for i in range(len(pairs))]
    # Columns: one selected offset from party i, local assignment satisfying its clause.
    # Rows: one party parity (odd), each distinct edge-pad parity (even).
    rows={}; columns=[]; basis={}
    def row(k):
        if k not in rows:rows[k]=len(rows)
        return rows[k]
    target=sum(1<<row(('party',i)) for i in range(len(pairs)))
    for i,(u,v) in enumerate(pairs):
        for a in product(range(colors),repeat=len(N[i])):
            w=dict(zip(N[i],a))
            if w[u]==w[v]:continue
            x=1<<row(('party',i))
            for j in range(len(pairs)):
                e=(min(i,j),max(i,j))
                if e not in E:continue
                p=tuple(w[k] for k in sorted(set(pairs[i])|set(pairs[j])))
                x^=1<<row(('edge',e,p))
            z=1<<len(columns);columns.append((i,a))
            while x:
                k=x.bit_length()-1
                if k not in basis: basis[k]=(x,z);break
                y,b=basis[k];x^=y;z^=b
    x=target;z=0
    while x:
        k=x.bit_length()-1
        if k not in basis:return None,len(columns),len(rows)
        y,b=basis[k];x^=y;z^=b
    selected=[columns[i] for i in range(len(columns)) if z>>i&1]
    return selected,len(columns),len(rows)
for n in [4,5]:
    P=list(combinations(range(n),2))
    s,c,r=solve(n,3,P)
    print(n,'3 colors',c,r,'selected',None if s is None else len(s))
    if s is not None:
        print(s)
        break
```

Output (exit 0):
```text
4 3 colors 324 294 selected None
5 3 colors 1620 730 selected None
```

Second, explicit synthetic Build/Open and public attack for K3,3 modular flow. Fixed test seeds, payload and toy context (not real native signature or full production context); domain separated length-encoded hash inputs. The attack uses only public offsets and local predicates. Exhaustive TRUE witness check and FALSE enumeration are functional diagnostics, not a security proof. Exact script SHA256 a7802c8d4d773f580c8c2314cf09548a65311b72701093f227117fee4cbd100e:

```python
from itertools import product
from hashlib import sha256
from collections import Counter
V=tuple(range(6)); E=tuple(product(range(3),range(3,6)))
I={i:tuple(e for e in E if i in e) for i in V}
N={i:tuple(e for e in E if any(j in e for j in (i,)+tuple(v for edge in I[i] for v in edge if v!=i))) for i in V}
U={e:tuple(f for f in E if f in I[e[0]] or f in I[e[1]]) for e in E}
def H(*p):return sha256(b''.join(len(x).to_bytes(4,'big')+x for x in p)).digest()
def X(*xs):return bytes(__import__('functools').reduce(int.__xor__,c,0) for c in zip(*xs)) if xs else bytes(32)
def sat(i,w,b):return sum((1 if e[0]==i else -1)*w[e] for e in I[i])%3==b[i]
def proj(w,es):return bytes(w[e] for e in es)
S=bytes(range(32)); root=[H(b'test share',bytes([i])) for i in V[:-1]];root.append(X(S,*root))
keys={e:H(b'test edge',bytes(e)) for e in E}
def build(b):
    table={}
    for i in V:
        for p in product(range(3),repeat=len(N[i])):
            w=dict(zip(N[i],p))
            if not sat(i,w,b):continue
            seeds=[]; masks=[]
            for e in I[i]:
                q=proj(w,U[e]);seeds.append(H(b'seed',keys[e],q));masks.append(H(b'offset',keys[e],q))
            table[i,bytes(p)]=(X(root[i],*masks),tuple(seeds))
    return table
def open_(T,w):
    full=proj(w,E); values=[]
    for i in V:
        a,ks=T[i,proj(w,N[i])]
        values.append(X(a,*(H(b'leaf',k,full) for k in ks)))
    return X(*values)
for b in [(0,)*6,(1,0,0,0,0,0)]:
    T=build(b)
    count=0
    for p in product(range(3),repeat=len(E)):
        w=dict(zip(E,p))
        if all(sat(i,w,b) for i in V):
            assert open_(T,w)==S;count+=1
    print('charge sum',sum(b)%3,'valid witnesses',count,'public rows',len(T))
    if sum(b)%3:
        chosen=[]; mult=Counter();party=Counter()
        for (i,p),(a,ks) in T.items():
            w=dict(zip(N[i],p));neighbors={j for e in I[i] for j in e}
            if not all(sat(j,w,b) for j in neighbors):continue
            chosen.append(a);party[i]+=1
            for e in I[i]:mult[e,proj(w,U[e])]+=1
        assert all(party[i]%2==1 for i in V)
        assert all(v%2==0 for v in mult.values())
        recovered=X(*chosen);assert recovered==S
        print('selected per party',sorted(party.items()),'pad multiplicities',sorted(set(mult.values())))
        print('recovered',recovered.hex())
```

Output (exit 0):
```text
charge sum 0 valid witnesses 81 public rows 39366
charge sum 1 valid witnesses 0 public rows 39366
selected per party [(0, 243), (1, 243), (2, 243), (3, 243), (4, 243), (5, 243)] pad multiplicities [18]
recovered 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Handoff

Reject both the common-tree reversible offset and the sparse pairwise whole-witness mask repair. Do not expand the finite graph search or switch field/hash placement. Next candidate must actually prevent arbitrary access to secret-bearing offsets across independently selected local states, not only bind honest Open to the full witness. Need explicit witness-independent PPT generation of that correlation and its joint public simulator, without ideal SourceOpen or exponential global states. The known local/affine closure family remains rejected. A proof that a particular prefix-cover or graph has no parity recovery is not full-public security. No QPT proof, concrete SHA/QROM reduction, hard-TRUE extraction, malicious setup, native forgery argument, sibling/auxiliary/source-coin simulation, or deployment claim. Preserve R316 as stale-reference/coverage regression only, R225 explicit endpoint choice, and unchanged original three-way challenge policy. No ordinary PR comment. Single new note only; contents-create has no expected-head lease, no overwrite/force push. Nonqualifying under the notification gate.
