# Global Hamiltonian path product release preflight — 2026-12-04

NONQUALIFYING. A new compact path-product carrier and explicit public recovery attack, not a secure ORIGINAL release, generic impossibility result, or optimization.

## Provenance and anti-spinning selection

Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, starting and prewrite reread head 8c16fc34d2c7b9a0ea2cdf46ca00335fcb7986b0. Read PR metadata, latest five returned substantive comments through R225, the head READ_ONCE_SOURCE_CUT_RELEASE_PREFLIGHT_20261204.md (blob 3525bd48d0b5ad359ed9c09c6d862921ce5c6271), CROSS_WITNESS_TRANSCRIPT_RELEASE_PREFLIGHT_20261204.md at 0290612dc2f57a9a09edb97aaf582ea1453aa3d8 and PUBLIC_PAIR_SEED_FRONTIER_RELEASE_PREFLIGHT_20261204.md at 6d0603d0302a2105703f5673edb0a0613cb5e4ad. Narrow commit searches for Hamiltonian, cycle cover, exterior algebra, path product, function secret sharing and distributed point returned no matches; this does not establish novelty. Unique destination returned NOT_FOUND/404 at the reread head. No Core inspection, new source consensus claim, web research or agents.

Missing operation: witness-independent classical PPT Build(ctx,x,S), with public Open(C,w)=S for every qualifying ORIGINAL certificate w and the same fixed safe native cancel capability S. R289's local label splice and the head's exponential chronological source cut motivate a genuinely different carrier: a polynomial public reduction of the entire original verifier to directed Hamiltonian path, where global single-visit coverage is enforced by a path product rather than reusable circuit wire labels or a secret evaluator. Need a witness-preserving reduction, not merely a decision equivalence: each original w maps to an s-to-t Hamiltonian path, each such path decodes to a real original certificate. A standard circuit-SAT-to-Hamiltonian-path reduction could supply the combinatorial interface; no actual original verifier implementation or reduction is claimed here. The verifier must retain all three independently sufficient OR grounds and all source authentication, relevance, maturity, work, burn, context, native message and replay/window bindings. The carrier below is rejected before implementing that expensive source reduction.

Only public finite matrix arithmetic and a domain-separated hash mask are used; no discrete-log assumption, lattice, group hardness, or independent cryptographic foundation is asserted. The intended advance is a global, compact, non-spliceable source-conditioned normalization that needs neither an enumerated read-once state graph nor a source-dependent oracle. Its critical security gap is whether a non-Hamiltonian collection of paths can recover the same product. Analyze that exact property before considering optimization.

## Candidate: explicit compact carrier

Let G=(V,E,s,t), distinct fixed endpoints, be the witness-preserving graph for the full source predicate. Choose invertible matrices P_v and invertible pairwise commuting matrices A_v, v != s, over a finite field (e.g. diagonal matrices in a chosen basis). These are classical private setup coins, not source secrets. For every public directed edge publish

    M_uv = P_u^(-1) A_v P_v.

Edges into s may simply be removed; edges out of t likewise. Choose a canonical encoding of all matrix entries and ctx, including full source/claim/native/chain/deadline/replay/capsule binding. Define

    K = P_s^(-1) (product over all v != s of A_v) P_t,
    C = (G, {M_uv}, S xor Expand(H("payload",ctx,K))).

On input original w, obtain its directed Hamiltonian path s=v_0,...,v_n=t. Multiply the corresponding public matrices in path order. Intermediate P_v factors cancel, and commutation gives exactly K on every valid path. Unmask S. Setup is polynomial in graph size and matrix dimension; it needs no future w, private state after Build, or even the existence of any valid path. This is a concrete algebraic Build/Open design conditional on the combinatorial reduction, not a secure construction. Unlike an honest-code-only path verifier, the intended release factor was to be the secret top product itself. Test arbitrary public arithmetic, not just valid Open.

## Exact recovery from a matching and public walks

Construct a bipartite graph with left vertices V minus t and right vertices V minus s. A directed edge u->v gives a matching edge u_L--v_R. Every s-t Hamiltonian path gives a perfect matching. Such a matching is efficiently obtainable without a Hamiltonian path oracle. Any matching decomposes into a single directed s-t path Q and disjoint directed cycles covering all remaining vertices: all internal vertices have one selected predecessor and one selected successor, s has no predecessor and t has no successor. A matching need not itself be a Hamiltonian certificate.

For scalar weights, multiplying all selected M_uv gives K immediately because every potential occurs once with opposite exponent except endpoints. Disconnected cycle components do not help secrecy.

For matrices, the same attack survives hidden random local gauges on every graph whose underlying undirected graph is connected. In particular all TRUE Hamiltonian instances satisfy this connectivity condition. For a selected cycle Z based at v, its public product is

    L_Z = P_v^(-1) D_Z P_v,
    D_Z = product of A_j over vertices of Z.

Find any undirected walk W from s to v in the original graph, not necessarily in the matching. Use M_uv in the forward direction and its efficiently computed inverse in the backward direction. Its product is

    T_W = P_s^(-1) D_W P_v,

where D_W is a product of A_j and inverses. All D factors commute. Transporting L_Z using public operations yields

    T_W L_Z T_W^(-1) = P_s^(-1) D_Z P_s.

Multiply one transported cycle factor for every cycle on the left of the public path product M_Q=P_s^(-1)D_Q P_t. The result is K, including each v != s exactly once. There is no supplied Hamiltonian witness, extraction of a private representation, discrete logarithm, collision or hash inversion. Only matching, undirected path finding, matrix multiplication/inversion and normal public payload unmasking. This attack works on every TRUE graph in the candidate and on every connected FALSE graph admitting such a cover. No claim that a particular actual compiled FALSE source instance has such a cover. For hard-TRUE sources the attack computes the payload on the promise of TRUE irrespective of original witness search; a recovery-to-ORIGINAL reduction for this attack would itself provide an efficient original search algorithm on those hard instances. Ordinary hash security cannot justify this recovery.

The defect is not a low-degree private coefficient evaluator. It is the cancellation of all local gauges on an efficiently obtainable cycle cover, together with commutation required for the common endpoint. A generic source reduction does not repair it.

## Attempted repair: noncommuting factors with block-order identities

To avoid the exact all-factors-commute attack while retaining common products, use noncommuting factors whose order differences across valid paths cancel by specific block identities. The smallest useful diagnostic is three vertices a,b,c with A,B,C such that B C = D, A D = D A, but A B != B A. Build can choose A,D diagonal and B arbitrary invertible, then C=B^(-1)D. Both valid path orders abc and bca yield A D, although individual factors do not commute. Add endpoint factor T, which can be arbitrary since t is always last. The graph in the executed checker has exactly those two Hamiltonian paths; it also admits path s-a-t and cycle b-c-b. With W equal to edge s-b, public transport of this cycle gives P_s^(-1) B C P_s even without general commutation. Multiplying the path product gives P_s^(-1) B C A T P_t, equal to K by the very block identity that supplies completeness. Removing the edges needed for both Hamiltonian paths leaves a connected FALSE graph with the same cover and same successful recovery. Thus merely introducing noncommutativity with local block identities does not repair this concrete carrier. This is not a theorem that all noncommutative path encodings fail.

One could try general noncommuting order-sensitive products whose equality is due to global witness-dependent relations, not local block identities. The next missing mathematical operation is a witness-independent PPT sampler of edge data and K such that every Hamiltonian path gives K, but no arbitrary public walk products, transported cycles, word identities or direct inspection yield K without an original path or a justified independent hash break. It must compute K without already possessing a path. Adding a post-product path validity check, assuming a hard group problem, using a private normalization evaluator, or masking the known cover product with a hash does not meet this requirement.

An exterior-algebra repeat-killing factor e_v would make any repeated vertex wedge zero. However a full explicit exterior algebra on n generators has dimension 2^n; representing monomials succinctly as public vertex subsets allows an attacker to assemble the complete top subset and multiply coefficient factors outside the purported path evaluator. Merely appending that public subset check to the matrix product above leaves the demonstrated direct recovery untouched. No separate exterior-algebra fixture or packing optimization was run. A hidden succinct non-reusable algebra would need its own explicit public representation, correctness and joint simulator; do not assume it.

## Exact executed local diagnostic

Python 3, standard library, one bounded local execution. The matrices are deliberately tiny for identity checking, not security parameters. The actual attack function uses only published edge matrices; private P and factors are used by the builder to compute the reference K. S is a synthetic 32-byte payload, not a native signature. Script SHA-256: 467b4d28141eb3a19440e59b0ac412849632ed977ae79eeeff5941d066620e4f. Exact script:

```python
from itertools import permutations
from hashlib import sha256
q=101
I=(1,0,0,1)
def mul(a,b):
    x,y,z,w=a; r,s,t,u=b
    return ((x*r+y*t)%q,(x*s+y*u)%q,(z*r+w*t)%q,(z*s+w*u)%q)
def prod(*xs):
    r=I
    for x in xs: r=mul(r,x)
    return r
def inv(a):
    x,y,z,w=a; k=pow((x*w-y*z)%q,-1,q)
    return (w*k%q,-y*k%q,-z*k%q,x*k%q)
P={'s':(1,2,3,4),'a':(2,1,1,1),'b':(1,3,2,1),'c':(3,2,1,1),'t':(2,3,1,2)}
E={('s','a'),('a','b'),('b','c'),('c','t'),('s','b'),('c','a'),('a','t'),('c','b')}
F={('s','a'),('a','t'),('s','b'),('b','c'),('c','b')}
A=(2,0,0,3); B=(1,1,0,1); D=(5,0,0,7)
C=prod(inv(B),D); T=(1,0,1,1)
S=bytes(range(32))
ctx=b'toy-path-product-v1'
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def pad(k): return sha256(ctx+bytes(k)).digest()
def paths(edges):
    out=[]
    for m in permutations('abc'):
        p=('s',)+m+('t',)
        if all(e in edges for e in zip(p,p[1:])): out.append(p)
    return out
def experiment(name,edges,a,b,c,t):
    factors={'a':a,'b':b,'c':c,'t':t}
    M={(u,v):prod(inv(P[u]),factors[v],P[v]) for u,v in edges}
    K=prod(inv(P['s']),a,b,c,t,P['t'])
    ciphertext=xor(S,pad(K))
    ps=paths(edges)
    for p in ps:
        assert prod(*(M[e] for e in zip(p,p[1:])))==K
    # Public attack: path s-a-t and disjoint cycle b-c-b.
    # No private gauges, private factors, or Hamiltonian certificate used.
    W=M['s','b']; L=prod(M['b','c'],M['c','b'])
    recovered=prod(W,L,inv(W),M['s','a'],M['a','t'])
    assert recovered==K
    assert xor(ciphertext,pad(recovered))==S
    print(name,'paths='+str([''.join(p) for p in ps]),'AB=BA?',mul(a,b)==mul(b,a),'K='+str(K),'recovered='+str(recovered),'payload='+xor(ciphertext,pad(recovered)).hex())
experiment('commuting / TRUE',E,A,(5,0,0,7),(11,0,0,13),(17,0,0,19))
experiment('block-commuting / TRUE',E,A,B,C,T)
experiment('block-commuting / FALSE',F,A,B,C,T)
assert not paths(F)
```

Captured stdout (exit 0):

```text
commuting / TRUE paths=['sabct', 'sbcat'] AB=BA? True K=(30, 63, 37, 97) recovered=(30, 63, 37, 97) payload=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
block-commuting / TRUE paths=['sabct', 'sbcat'] AB=BA? False K=(23, 45, 49, 43) recovered=(23, 45, 49, 43) payload=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
block-commuting / FALSE paths=[] AB=BA? False K=(23, 45, 49, 43) recovered=(23, 45, 49, 43) payload=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Handoff

Reject the commuting gauge carrier and the tested block-commuting repair. Do not widen the fixture, change field size, add dimensions, use another commuting basis, or hash the same publicly recoverable path product. Before any subsequent noncommuting carrier implementation, specify the actual global all-valid-path normalization and why the matching/transport attack does not apply. A simulator must cover arbitrary public algebraic inspection and coherent attacks, not only words presented by honest Open. No original source-dependent secure compiler, original certificate extraction reduction, concrete SHA/QROM theorem, native same-message forgery argument, malicious pre-funding setup, joint sibling/auxiliary/source-coin simulation or deployment claim obtained. Retain R316 only as stale-reference/coverage regression, and R225 explicit slot-global veto versus activation-specific native binding. No changes to original challenge policy. No ordinary PR comment. Single new research note; contents create has no expected-head lease, no overwrite/force push. This negative construction does not meet the notification gate.
