# Witness-assisted hidden-mode classifier via randomized clique projection — 2026-12-11

NONQUALIFYING construction/repair iteration. Actual PR #1 metadata: syscoin/PVUGC open, draft, unmerged; branch research/pq-wkem-validation-20260918; start c26d646172d74234395a95b78208b5358224c773. Read recent substantive PR discussion through R225 and exact head SOURCE_FIXED_TRANSCRIPT_NORMALIZATION_20261211_d468460.md (blob 1b10dd2a1cadca65574b275b01d2ff5800e65f7c), plus its immediate predecessor SOURCE_EXACT_JOIN_PREFIX_DELEGATION_20261211_2226588.md at d468460f7f044c6467aeef8c2abd79941c08a97c. No web, external literature, other repos, Core source changes/claims, production changes, native signature test or agents.

## Selection: public mode sampling, not fixed transcript normalization

Missing original-source operation: given the complete original statement x, construct a pair of public samplable distributions with a hidden bit b such that every qualifying original witness can classify the sample, without possessing a common witness, pad preimage, or normalized proof transcript. Build can sample knowing b, not w. If a single-bit classifier were jointly computationally hiding and possession-sound against QPT for the original relation, one could try a hybrid across independent samples encoding a random KEM key; this is not assumed or proved.

The explicit mathematical change from the immediately preceding fixed-transcript normalization is to let each witness select its own distinct clique, using existence of that clique in exactly one of two randomly relabeled public graphs as the bit classifier. There are no exposed secret wire labels, private coefficient evaluations, low-degree syndrome, prefix seed, or fixed common transcript to splice or interpolate. Test whether the complete public projection key itself reveals the hidden mode; in particular, avoid relying on raw vertex/edge counts for security. This is a foundation attempt rather than a packing/coding optimization.

Conditionally compile the unchanged bounded original verifier to CNF with a polynomial forward witness extension and inverse witness extraction (standard circuit-to-CNF via gate constraints); the actual BTC/SYS verifier, all OR branches and source binding were NOT instantiated. This layer's syntactic attack is independent of the compiler. Prepend two copies of a fresh positive unit clause (z), pinning z=true; this preserves the set of projected original witnesses and guarantees at least one compatible edge between the first two clause groups. For clarity the checker below uses small formulas directly, with the nonempty-edge condition asserted. This is NOT a replacement source relation for the bridge.

## Explicit attempted Build/Open

For a formula with m>=2 clauses, make one graph vertex per literal occurrence. Put an undirected edge between occurrences in different clauses iff they are not contradictory literals. Call this graph G and its core vertex set V. For any satisfying assignment, select one satisfied literal per clause, obtaining a transversal m-clique. Conversely such a clique yields a consistent partial assignment extendable to satisfy the CNF, hence (conditional on the compiler) an original witness.

Let D be all compatible edges between clause groups 0 and 1, d=|D|>0. Make a decoy G' by deleting exactly D. No transversal clique can occur in the decoy. Add 2d dummy vertices to both graphs; add a disjoint dummy matching of size d only to G'. The graphs now have identical vertex and edge counts. This padding does NOT make degree statistics or graph distributions indistinguishable and is not claimed to do so.

For bit b, independently uniformly relabel both padded graphs by permutations. Put the relabeled genuine graph at index b and the decoy at index 1-b. Include in each graph the projection from original core occurrence indices to its relabeled vertex indices. Repeat independently for each bit of random k; publish a canonical serialization of all graph pairs, their projections, context and E=sigma_cancel XOR KDF(ctx,k). The context must cover original statement, native VK/message and capsule ID; fixture context is synthetic only. Build is polynomial in bounded verifier size and key length, with secure randomness in the mathematical proposal. The executable uses deterministic fixture randomness for reproducibility, not a cryptographic RNG.

Open(w) computes the satisfying assignment extension, selects a satisfied literal occurrence per clause and projects that specific tuple into both graphs in each pair. Exactly one projected tuple is a clique because the genuine graph preserves every compatibility edge and the decoy lacks all edges between groups 0 and 1. Read its graph index as the bit of k. Recover the same fixed sigma_cancel from every qualifying original witness. The graphs and projections are actual public data, no evaluator oracle. The checker uses a 32-byte synthetic payload and one SHA256 expansion block.

## Full-public distinguisher and failed repair

The public projection maps do not merely let honest witnesses evaluate their own cliques. They let *any* adversary compute the induced core adjacency matrix in each graph by looking up every pair of occurrence indices. The original core graph G is publicly computable from the statement/compiler, regardless of whether an original witness is known. Exactly one induced matrix equals G; the other lacks D. This gives b with certainty on true AND false instances. In particular it does not require obtaining labels from an inconsistent evaluation, learning any secret hash key, finding any clique, or solving any hash problem. All setup coins are independent of witnesses; the attack is deterministic after serialization and still holds with auxiliary/native correlations and siblings. For uniform bit messages the classifier distinguishes the two mode distributions perfectly. The actual payload recovery is direct, not an honest Open bypass involving only a cosmetic predicate check. This is a new attempted carrier's failure, not a correction to a previously claimed secure construction.

Repair: publish only an occurrence projection program rather than the full maps. If it computes an occurrence's relabeling independently of the rest of the witness (e.g., public seeded permutation, or public hash-derived occurrence index), raw evaluation on every occurrence reconstructs the same matrix. An honest if-check for satisfiability before executing the projection does not protect embedded maps/keys. Reject these variants analytically, without scaling fixtures.

Try instead global witness-dependent relabelings: for each w, use a separately labeled copy of the graph selected by H(ctx,w), so no two witnesses have to agree on a projection. If copy maps and adjacency are produced from public seeds, an attacker can evaluate all occurrence indices in any chosen copy and compare the induced matrix again. If only selected entries are publicly available, the needed operation is now a compressed projection key that reveals those entries *only as a consequence of possession of the same genuine original certificate*, not a freely queryable map for a given copy. Explicitly constructing independent copies for all candidate w is exponential in witness length; it also does not give secure projection just by omitting the maps. A public graph automorphism does not help: precomposing a public map with an automorphism preserves the entire induced adjacency equality test. A hidden witness-dependent permutation whose program reveals only a valid clique is not supplied by hash commitments or public permutation sampling. No such projection compiler is constructed here.

Next precise equation: sample C_b from x and b only, with public evaluator A(C_b,w)=b for each original w, while arbitrary full-public QPT access (including evaluation on invalid inputs and inspection of all projection material) cannot classify without extracting qualifying ORIGINAL evidence or an independent justified hash/native break. In this attempted family the mode classifier on the complete public projection must be eliminated, not hidden by extra padding. Do not repeat public-map graph relabeling, per-occurrence public projections or implicit public-seed graph copies. The classifier formulation avoids a common transcript but does not itself instantiate a primitive or independent assumption. Need a real construction, not a promise of a hidden projection key. Also the bitwise hybrid/exact recovery and accepted native forgery obligations would still need proof with all correlations, even if a mode primitive were found.

No qualifying release or advance. No actual BTC/SYS evidence verification, QPT theorem, malicious setup, native endpoint or full composition established. R316 and R225 corrections unchanged. Exact checker below was run once via container Python. No ordinary PR comment. Head reread unchanged immediately before preservation and unique path returned 404. Contents create lacks expected-head CAS; use a nonoverwriting unique path and verify returned commit/content/parent when available.

## Executed checker

SHA256 of exact Python file: 0786d8e0bb7d0f54c84d5e808de61e8b6f98a03aa44554b963c2d1ee5f1b5392.

~~~python
import hashlib, json, random
from itertools import combinations, product

def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def h(tag,*parts):
    return hashlib.sha256(tag+b'\0'+b''.join(len(p).to_bytes(4,'big')+p for p in parts)).digest()
def edges_for(cnf):
    vertices=[(i,j,l) for i,c in enumerate(cnf) for j,l in enumerate(c)]
    E={(u,v) for u,v in combinations(range(len(vertices)),2)
       if vertices[u][0]!=vertices[v][0] and vertices[u][2]!=-vertices[v][2]}
    return vertices,E

def pair(cnf,bit,rng):
    V,E=edges_for(cnf); n=len(V)
    deleted={e for e in E if {V[e[0]][0],V[e[1]][0]}=={0,1}}
    assert deleted
    # A disjoint dummy matching exactly compensates the removed edges.
    N=n+2*len(deleted)
    fake=(E-deleted)|{(n+2*j,n+2*j+1) for j in range(len(deleted))}
    def project(es):
        p=list(range(N)); rng.shuffle(p)
        return {'N':N,'edges':sorted(tuple(sorted((p[u],p[v]))) for u,v in es), 'projection':p[:n]}
    out=[None,None];out[bit]=project(E);out[1-bit]=project(fake)
    return out

def build(cnf,sigma,ctx,rng):
    k=bytes(rng.randrange(256) for _ in range(32))
    bits=[(byte>>j)&1 for byte in k for j in range(8)]
    # Fixed 32-byte synthetic payload, not a native signature.
    return json.dumps({'ctx':ctx.hex(),'pairs':[pair(cnf,b,rng) for b in bits],
                       'payload':xor(sigma,h(b'payload',ctx,k)).hex()},separators=(',',':')).encode()

def recover_bits(c,decode):
    bits=[decode(p) for p in c['pairs']]
    assert all(b in (0,1) for b in bits)
    k=bytes(sum(bits[i+j]<<j for j in range(8)) for i in range(0,len(bits),8))
    return xor(bytes.fromhex(c['payload']),h(b'payload',bytes.fromhex(c['ctx']),k))

def opening(cnf,w,serialized):
    V,_=edges_for(cnf)
    chosen=[]
    for i,clause in enumerate(cnf):
        hits=[j for j,l in enumerate(clause) if w[abs(l)-1]==(l>0)]
        if not hits: return None
        chosen.append(next(u for u,(ci,j,_) in enumerate(V) if ci==i and j==hits[0]))
    def decode(pair):
        ok=[]
        for b,g in enumerate(pair):
            es=set(map(tuple,g['edges'])); p=g['projection']
            if all(tuple(sorted((p[u],p[v]))) in es for u,v in combinations(chosen,2)): ok.append(b)
        assert len(ok)==1
        return ok[0]
    return recover_bits(json.loads(serialized),decode)

def attack(cnf,serialized):
    V,E=edges_for(cnf)
    def decode(pair):
        assert len(pair[0]['edges'])==len(pair[1]['edges'])
        assert pair[0]['N']==pair[1]['N']
        ok=[]
        for b,g in enumerate(pair):
            es=set(map(tuple,g['edges'])); p=g['projection']
            core={(u,v) for u,v in combinations(range(len(V)),2) if tuple(sorted((p[u],p[v]))) in es}
            if core==E: ok.append(b)
        assert len(ok)==1
        return ok[0]
    return recover_bits(json.loads(serialized),decode)

if __name__=='__main__':
    rng=random.Random(20261211)
    true=((1,2),(-1,2),(1,-2))
    false=((1,),(1,2),(-1,))
    ctx=b'abstract-cnf-hidden-mode-v1'; sigma=h(b'fixture',b'fixed-payload')
    c=build(true,sigma,ctx,rng); d=build(false,sigma,ctx,rng)
    tw=[w for w in product([False,True],repeat=2) if opening(true,w,c) is not None]
    assert tw
    assert all(opening(true,w,c)==sigma for w in tw)
    assert all(opening(false,w,d) is None for w in product([False,True],repeat=2))
    assert attack(true,c)==sigma and attack(false,d)==sigma
    # Separate formula with more than one satisfying assignment verifies every-witness output.
    multi=((1,2),(1,2),(-1,-2)); e=build(multi,sigma,ctx,rng)
    mw=[w for w in product([False,True],repeat=2) if opening(multi,w,e) is not None]
    assert len(mw)==2 and all(opening(multi,w,e)==sigma for w in mw)
    assert attack(multi,e)==sigma
    print('true qualifying assignments:',len(tw))
    print('multi qualifying assignments:',len(mw))
    print('same payload for every qualifying assignment: True')
    print('false honest Open rejects every assignment: True')
    print('public projection attack recovers payload on true and false: True')
    print('equal vertex/edge counts per graph pair: True')
    print('scope: synthetic CNF, deterministic fixture, no actual source or native signature/QPT theorem')
~~~

Captured output:

~~~
true qualifying assignments: 1
multi qualifying assignments: 2
same payload for every qualifying assignment: True
false honest Open rejects every assignment: True
public projection attack recovers payload on true and false: True
equal vertex/edge counts per graph pair: True
scope: synthetic CNF, deterministic fixture, no actual source or native signature/QPT theorem
~~~
