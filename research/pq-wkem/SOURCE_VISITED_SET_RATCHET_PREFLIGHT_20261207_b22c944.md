# Source-bound visited-set hash ratchet preflight — 2026-12-07

NONQUALIFYING research. No native cancellation signature, practical secure Build/Open, QPT theorem or bridge advance. Preserve only, no ordinary PR comment.

## Selection and scope

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start and rechecked SHA b22c9442e63a3cb3645b9b18bbb2e23b1177b028. Exact head note SOURCE_DUAL_RAIL_SPAN_PREFLIGHT_20261207_cc38525.md blob 5050224ba9e226537a032103a918f7442311f3ce read. Recent substantive comments through R225 consulted. Narrow commit-message searches for Fiat-Shamir, MPC-in-head and commitment returned no matches; that does not establish novelty, particularly as search may index only default branch. The PR metadata connector supplies an oversized diff; one inspection inadvertently emitted the oversized payload, which was not used for a historical sweep. Destination at exact rechecked head returned NOT_FOUND HTTP 404. No external web/literature, no Core claims, no agents.

Missing operation: statement-only classical PPT Build before unknown future original evidence; public Open with every qualifying original certificate yields the same precommitted safe native capability, with joint full-public FALSE and arbitrary hard-TRUE recovery/accepted-forgery security. Retain full claim-bound source verifier, its three independently sufficient OR grounds, authentication/relevance and maturity. For this iteration consider a standard polynomial certificate-preserving reduction of the complete bounded verifier circuit to directed Hamiltonian cycle. This reduction is a design choice; the checker below does not implement the actual source compiler or validate any real source history. No easier graph predicate may replace original evidence.

Mathematical change from R289 and the preceding dual-rail representation: replace reusable local rail labels with a single anchored hash ratchet, then make each state depend on the ENTIRE visited vertex set and the endpoint, and the final state a fixed anchor with the full set. This is intended to prevent mixing distinct partial paths that have different visited sets, rather than adding new linear-span padding or additive private coefficients. The initial reusable-state variant has a direct reachability attack, so it is rejected algebraically; the actual compact repair uses source-state-dependent nonlinear hash transport with an exact base transition. It is tested only for correctness of the defining equation, not scaled. The full-state table is an explanatory comparison, not a permitted practical construction.

## 1. Why vertex-only state does not enforce a global Hamiltonian certificate

For directed graph G=(V,E), n>=2, split a fixed vertex v0 into s (all old outgoing arcs) and t (all old incoming arcs), with all other vertices retained. The old graph has a directed Hamiltonian cycle iff the split graph has a Hamiltonian path s to t. Add fresh a,h,b and the edges t->a->h->b->s. Add arcs h->v and v->h for every split-graph vertex v (not a,b). Call this graph G*. It is strongly connected for ANY G. In any Hamiltonian cycle a has unique outgoing arc to h, and b has unique incoming arc from h, forcing a->h->b. Thus no added hub arc to/from a split-graph vertex can appear in that cycle; a has only incoming from t, and b only outgoing to s. Removing the forced path and merging s,t recovers a Hamiltonian cycle in G. Conversely every old cycle extends to one in G*. The transformation is polynomial, preserves witnesses, and makes reachability trivial even on FALSE.

Candidate (rejected before any scaling): independent uniform lambda-bit vertex seeds r_v, public r_h, and for each arc (u,v), public C_uv = r_v XOR H_edge(ctx,u,v,r_u). Publish E = sigma_cancel XOR XOF(ctx, ordered concatenation of all r_v), with fixed order and full context. An original witness could be mapped to a Hamiltonian cycle starting at h, derive every seed on the path, and recover the same sigma.

But a classical attacker runs a breadth-first search from h and applies the exact same edge transition separately to each discovered vertex. Inductively it obtains the actual r_v for every vertex, since the seeds are shared across all incoming edges. It computes the exact same payload pad. On G* this works even if FALSE, for every choice of seeds and every hash function. Given a correct original-to-graph reduction, this break would apply to its entire image, not just an arbitrary graph outside that image. No original witness or hash/native break is needed. Nonlinearity of the hash, longer seeds, random graph labels and domain separation cannot repair this variant.

## 2. Actual compact visited-set repair and its missing transport identity

For the repaired design, let S contain the visited vertices and let u be the current endpoint. Choose fresh independent uniform secret r_v. Use lambda-bit state

 L(v,S) = H_state(ctx,v,canonical_bitset(S),r_v).

Publish ONLY L(h,{h}) as initial state, never r_h. A normal transition u->v is allowed only when v is not in S; closing h is allowed only at S=V. The final desired state is L(h,V) and the payload is E=sigma_cancel XOR XOF(ctx,L(h,V)). All qualifying Hamiltonian certificates share this terminal state, while the state depends on the entire visited set, not just the last vertex. This changes the actual correction requirement, not merely the security argument.

The exact table entry would be

 D_uv(S) = L(v,S union {v}) XOR H_pad(ctx,u,v,S,L(u,S)).

Public Open starts at the published initial state, uses the actual certificate path and evaluates the edge correction XOR H_pad on its current state. The above equation gives the next state by induction and the same final payload. The public table of all valid state transitions is exponential in vertex count, so is not an acceptable Build. Do not count it as a surviving hash-only construction or infer QPT security from its path semantics.

Compact candidate, explicitly serialized: for each arc store just one correction B_uv = D_uv(S0_uv), with S0_uv={h,u} except arcs closing h, for which S0_uv=V. Store graph, domain-separated context, initial state, E, all B_uv; public transport is

 T_uv(S) = B_uv if S=S0_uv,
           H_transport(ctx,u,v,S,B_uv) otherwise.

Open performs the above transition using T instead of D, enforcing distinct vertices along the given cycle. This is classical PPT, no hidden evaluator and no external source secret. It is also incorrect. At the first non-base transition of a fixed valid path, conditional on all state and pad hashes (and hence the B values), in the independent-domain ideal random oracle model the transport output is an independent uniform lambda-bit value. It equals the required D with probability exactly 2^-lambda. Thus the correct-state invariant already fails there with overwhelming probability. Later accidental correction is not ruled out by this local probability alone; the executed concrete SHA-256 fixture also fails at the terminal state. This is not a proof of concrete SHA behaving as a random oracle.

The checked TRUE fixture traverses the forced hub path h->b->s, then a non-base edge from s; indeed S contains b as well as h and s, unlike its base set. The compact candidate cannot even be used on that honest certificate. The correction is not made available by the public hash action. Publishing r_v to let the public evaluator generate the exact D instead destroys confidentiality: it reveals L(h,V) directly. Keeping r_v secret while evaluating that exact equation is the missing serialized operation, not an implemented SourceOpen. Public path validity checks after the secret is exposed do not fix this.

The independent-domain argument is about this specific public transport sampler and correctness, not an impossibility for every nonlinear visited-set encoding. It makes no arbitrary-QPT extraction claim. Even a successful compact exact evaluator would need a full-public simulator, with coherent/joint attacks, malicious source and setup auxiliary correlations, related capsules and native key/message binding. The fact that two different sets yield different states is not sufficient; arbitrary access to the compact table representation and to malformed transitions must be simulated. If the next candidate only hides state labels while leaving a public raw recovery path, reject without another fixture sweep.

## 3. Exact bounded local checker and captured output

Executed with local CPython and standard library hashlib SHA-256. The 3-vertex graph census checks the forced-hub transformation and the vertex-only recovery on all loop-free directed graphs of that size, then a single valid path checks the compact repair. This is a bounded algebra/functional regression, not QPT evidence or an implementation of the original source verifier. Fixed seeds are fixture-only; the actual symbolic Build requires independent uniform seeds. The fixture uses 4-byte sets/integers; the general algorithm requires an unambiguous variable-length canonical bitset and typed domain separation. The short mock payload is truncated to its length by XOR; a real capability requires an exact-length XOF and native binding. Initial execution stopped at first bad transition; reran after changing the checker to continue to the terminal state. Final local checker SHA256 abc79e5a036a07dd7680b9e3a2c3efa18b87255828d496977cbb771eb67b6b27.

```python
from hashlib import sha256
from itertools import permutations, product
from collections import deque

# Fixed, unambiguous typed encoding for this bounded checker only.
def H(domain,*parts):
    h=sha256(); h.update(len(domain).to_bytes(4,'big'));h.update(domain)
    for p in parts:
        if isinstance(p,int): p=p.to_bytes(4,'big')
        h.update(len(p).to_bytes(4,'big'));h.update(p)
    return h.digest()
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def bits(S): return sum(1<<v for v in S)
ctx=b'local-source-compiler-preflight-v1'

def strongify(n,E):
    # split old vertex 0 into s=0,t=n; old vertices 1..n-1 unchanged
    s,t,a,h,b=0,n,n+1,n+2,n+3
    P={(s if u==0 else u,t if v==0 else v) for u,v in E}
    P|={(t,a),(a,h),(h,b),(b,s)}
    for v in range(n+1): P|={(v,h),(h,v)}
    return n+4,P,h

def has_cycle(n,E):
    return any(all((p[i],p[(i+1)%n]) in E for i in range(n))
               for rest in permutations(range(1,n)) for p in [(0,)+rest])

def closure(n,E,h):
    r={v:H(b'fixture-seed',v) for v in range(n)}
    C={(u,v):xor(r[v],H(b'edge-pad',ctx,u,v,r[u])) for u,v in E}
    p=b'fixed native capability mock' # not an actual native signature
    mask=H(b'payload',ctx,b''.join(r[v] for v in range(n)))
    ct=xor(p,mask)
    got={h:r[h]};q=deque([h])
    while q:
        u=q.popleft()
        for a,v in sorted(E):
            if a==u and v not in got:
                got[v]=xor(C[u,v],H(b'edge-pad',ctx,u,v,got[u]));q.append(v)
    assert got==r
    return xor(ct,H(b'payload',ctx,b''.join(got[v] for v in range(n))))==p

def transport(n,E,h,cycle):
    V=set(range(n));r={v:H(b'fixture-ratchet-seed',v) for v in V}
    def label(v,S): return H(b'state',ctx,v,bits(S),r[v])
    def pad(u,v,S,L): return H(b'ratchet-pad',ctx,u,v,bits(S),L)
    def base(u,v): return V if v==h else {h,u}
    def exact(u,v,S): return xor(label(v,S|{v}),pad(u,v,S,label(u,S)))
    B={(u,v):exact(u,v,base(u,v)) for u,v in E}
    def table(u,v,S):
        return B[u,v] if S==base(u,v) else H(b'transport',ctx,u,v,bits(S),B[u,v])
    S={h};L=label(h,S);fail=None
    for u,v in zip(cycle,cycle[1:]):
        L=xor(table(u,v,S),pad(u,v,S,L));S=S|{v}
        if L!=label(v,S) and fail is None: fail=(u,v,sorted(S))
    return fail, L==label(h,V)

if __name__=='__main__':
    arcs=[(u,v) for u in range(3) for v in range(3) if u!=v]
    for sel in product((0,1),repeat=len(arcs)):
        E={e for e,b in zip(arcs,sel) if b};N,P,h=strongify(3,E)
        assert has_cycle(3,E)==has_cycle(N,P)
        assert closure(N,P,h)
    E={(0,1),(1,0),(0,2),(2,0)};N,P,h=strongify(3,E)
    assert not has_cycle(3,E) and not has_cycle(N,P)
    print('strongified FALSE graph: original/converted Hamilton cycle absent; public reachability recovers payload =',closure(N,P,h))
    E={(0,1),(1,2),(2,0)};N,P,h=strongify(3,E)
    cycle=[h,6,0,1,2,3,4,h] # h=5, b=6, t=3, a=4
    assert all((u,v) in P for u,v in zip(cycle,cycle[1:]))
    print('valid converted cycle:',cycle)
    bad,terminal=transport(N,P,h,cycle)
    print('first incorrect compact transported state (u,v,visited after step):',bad)
    print('terminal state equals precommitted release key =',terminal)
```

Captured final output:

```text
strongified FALSE graph: original/converted Hamilton cycle absent; public reachability recovers payload = True
valid converted cycle: [5, 6, 0, 1, 2, 3, 4, 5]
first incorrect compact transported state (u,v,visited after step): (0, 1, [0, 1, 5, 6])
terminal state equals precommitted release key = False
```

## 4. Handoff and unchanged scope

Avoid another graph closure, visited-set enumeration, basis change, or hash-salt sweep. The actual gap in this direction is the compact source-dependent correction D_uv(S), jointly with its simulator, not proving Hamiltonian path semantics again. A different non-black-box use of the original source hash circuit would need to supply a new exact correction/evaluation equation and an independently justified full-public reduction; an assumption that simply promises the visited-set release is circular.

The original source verifier, exact greater cumulative BTC work, authenticated finite burn refutation, qualified incompatible SYS histories/tag fault at LC depth, tag/maturity/relevance, claim and replay bindings, and all independent OR branches remain unchanged. No consensus/deployment claim. R316 is only a coverage regression. R225 slot-global veto or activation-bound native message choice remains mandatory. Neither candidate solves malicious setup, useful completeness, pre-funding capsule correctness/DA, one-honest N-of-N graph binding/erasure, single original challenge opening all contributions, sibling and auxiliary input correlations, QPT security or native same-message forgery. All large source evidence stays off chain; no new opcode, online issuer, fake proof of work, retained source secret, lattice or group hardness assumption. No qualifying advance.
