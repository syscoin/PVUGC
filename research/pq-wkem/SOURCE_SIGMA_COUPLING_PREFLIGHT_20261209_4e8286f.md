# Fixed-transcript special-soundness coupling preflight — 2026-12-09

Nonqualifying research iteration. Not an ORIGINAL WKEM, not a security claim. No ordinary PR comment.

## Continuity and candidate selection

Actual PR #1 syscoin/PVUGC open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 4e8286f29456bb730d4e174260b9ca6af5bc8170. Read metadata, recent substantive comments (R225 endpoint correction retained), exact head note SOURCE_FUSED_PROJECTOR_PREFLIGHT_20261209_14524f1.md blob 15050da01ab05b2d1272137c9e63779612f3405f. Narrow commit searches for prefix, special soundness, Hamiltonian, MPC-in-head returned no hits; not a historical novelty claim. No web, whole PR diff, agents or new Core source claims. Before writing, re-read the same PR head; this unique append-only path returned NOT_FOUND/404. The contents API has no expected-head option; use a new file, not a replacement.

Missing original-source operation: any qualifying authenticated ORIGINAL certificate w must produce a second, publicly extractable transcript that releases the SAME hidden cancellation capability, bound to the original relation and fixed native message. Setup cannot know future w. The closest attacks are R289 independent split-mask splicing and the preceding projector complementary-cut splice, which modify independently accessible intermediate representations. Mathematical change: replace independently reusable wire states with a fixed hash-committed global first message and special-soundness extraction from complementary challenge transcripts. A whole transcript must verify against the same first message before it can be used. No coefficient tuning, rank expansion, source-pad changes or projector compression. The exact issue to test is whether publicly obtainable original-witness responses force extraction of the *secret branch*, not merely extraction of an ORIGINAL witness from the branch the opener already knows. This is a different candidate (not a claimed repair of the earlier constructions).

## Explicit candidate

Consider a hash-commitment Hamiltonicity proof as a concrete special-soundness interface. General NP relations may be compiled to Hamiltonicity via a witness-preserving reduction; no actual BTC/SYS circuit reduction is asserted or implemented. For graph G on n vertices, choose permutation p and independent 256-bit salts r_ij. Commit to every permuted adjacency cell, c_ij=H(domain, branch, i,j, G[p^-1(i),p^-1(j)], r_ij). Use canonical fixed-length serialization, domain separation and independent randomness; the checker uses n=4 and deterministic toy randomness, not cryptographic sampling. Challenge 0 response is p and all salts, verifying the entire permuted graph. Challenge 1 response is a Hamiltonian cycle in permuted coordinates and salts for its n directed edges, verifying every edge is 1. Both accepted for the same first message imply an original graph cycle via p^-1 unless some commitment opens inconsistently. This is an ordinary classical algebraic extractor given *two transcripts*, not quantum extraction from an arbitrary adversary.

Let A be the original challenge relation (all three OR grounds inside A); B be an auxiliary relation H(ctx,K)=y whose witness K is intended to encode the exact frozen cancel capability (or a key unmasking it). A graph reduction for B would need an efficient decoder from a B cycle to K. If K is a mask key, C also carries E=signature XOR KDF(ctx,K) and a native verification key/message. For the candidate the only proposed secret release is extraction of B's witness; no raw secret is published and no honest-code validity if-check guards it.

Construct the usual XOR challenge composition: first message (c_A,c_B), response (e_A,z_A,e_B,z_B), requiring both branch verifiers accept and e_A XOR e_B=e. Build knows K, does not know w. It can create A's first message as an honestly permuted public graph and produce challenge 0 without knowing an A cycle. It creates B's first message using its known witness, produces challenge 1 and erases B's full opening. Publish these transcripts as the capsule with global challenge e=1. A's full opening is public; hence any ORIGINAL w mapped to an A cycle can compute a valid A challenge-1 response using the already-published A salts and permutation, without setup or a private evaluator. This part is classical PPT, serialized, and covers multiple different A witnesses at the same commitment. In particular, binding does not force all A witnesses to coincide because the selective opening is of public graph cells, not a commitment to a particular witness.

Open attempts to produce a global challenge e'=0 and extract K from the two globally accepted transcripts. It can certainly produce (e_A'=1,z_A',e_B'=1,z_B) from w by reusing B's existing response. But special soundness extracts only an A cycle. It does NOT extract B's witness. XOR challenge composition guarantees at least one branch changes, not that a specified branch changes. A valid response for the opposite global challenge is therefore insufficient to release K. This is a completeness failure of the proposed extraction gate, not a break of Hamiltonicity proof soundness or a successful original capsule. No extraction of an arbitrary quantum adversary has been used.

## Coupling repair evaluated

Require the second transcript to flip both branch challenges, rather than XOR parity; use a global ordered challenge pair (0,1) -> (1,0). Now extraction from B would yield K. However B's challenge-0 response requires its original permutation and openings of every cell. A challenge-1 response exposes none of the missing B openings. In the concrete hash construction the B commitments contain independent salts; the response A1 has no mathematical dependence on them. The proposed public Open cannot produce those openings. Publishing B0 repairs correctness only by enabling everyone (without an ORIGINAL witness) to extract B's secret witness from B0 and B1. Publishing B0 encrypted under a source-dependent pad just restates the missing WKEM. Copying A's salts is not a valid opening of B's independent domain-separated commitments.

A possible genuine coupling would need an explicit public algorithm L(C,w) producing B0 or enough information for a B-specific extractor, even for different qualified w, while its entire serialized distribution is simulatable without the B secret on FALSE and computationally restricted on hard-TRUE. To avoid merely reverting to R289, the coupling must bind the entire A transcript and source context, not share a handful of independent openings or reusable partial labels. Making B salts public deterministic functions of the A graph or of its public commitment does not work: those salts are then available without the witness. Making salts deterministic functions of a selected witness at setup does not work for every future witness and is unavailable to Build. A commitment to one canonical A cycle also loses every-witness completeness. Requiring a proof that A1 is valid before decrypting B0 only specifies a public verifier and an unimplemented release gate. These repairs were rejected at preflight, not implemented as larger fixtures.

Exact next missing equation in this approach: generate (c_A,z_A0,c_B,z_B1,aux) before future w such that L(C,w) yields z_B0, V_B(c_B,0,z_B0)=1 for every ORIGINAL w, and arbitrary recovery of K or accepted native forgery yields actual qualifying ORIGINAL evidence or an independent justified break. The hash commitments above provide no such cross-branch correlation. Do not assume that special soundness of an OR proof is a witness-switching or witness-transfer primitive. Do not try another challenge count or commitment hash without an explicit mechanism for L. No complete joint simulator, QPT reduction or malicious-setup analysis follows. This is a rejected candidate, not an impossibility theorem for other source-dependent release mechanisms.

## Actual executed checker

Local CPython standard library, seed 20261209. Exact script SHA256 5c5af79adc130fbdc7bf61123c9d4b89a7292b61d1174dc718f2a2158694ea65, Git blob c6c3b29d16a00a62f183ff21b9091acbc83c6f91. It instantiates both graph transcript branches, serializes the public capsule, verifies both distinct A-witness responses with the same B response, and checks that cross-copy does not repair the missing B openings. Graph B is only a synthetic consistency example, not a hiding test or a native-signature reduction. In particular, its four-vertex cycle is readily searchable and is not a cryptographic secret. Save the following fenced body with final LF as sigma_or.py; run python sigma_or.py.

```python
import hashlib, json, random
R=random.Random(20261209)

def commit(branch,i,j,bit,salt):
    return hashlib.sha256(b'OR-HAM-v1\x00'+bytes([branch,i,j,bit])+salt).hexdigest()

def build(g,branch):
    n=len(g); p=list(range(n)); R.shuffle(p)
    bits=[[g[p.index(i)][p.index(j)] for j in range(n)] for i in range(n)]
    salts=[[R.randbytes(32) for j in range(n)] for i in range(n)]
    c=[[commit(branch,i,j,bits[i][j],salts[i][j]) for j in range(n)] for i in range(n)]
    return c,{'p':p,'salts':[[s.hex() for s in row] for row in salts]}

def response1(zero,w):
    p=zero['p']; cycle=[p[i] for i in w]; n=len(p)
    return {'cycle':cycle,'salts':[zero['salts'][cycle[i]][cycle[(i+1)%n]] for i in range(n)]}

def verify(g,branch,c,e,r):
    n=len(g)
    if e==0:
        p=r['p']; s=r['salts']
        return sorted(p)==list(range(n)) and all(c[p[i]][p[j]]==commit(branch,p[i],p[j],g[i][j],bytes.fromhex(s[p[i]][p[j]])) for i in range(n) for j in range(n))
    cyc=r['cycle']; s=r['salts']
    return sorted(cyc)==list(range(n)) and len(s)==n and all(c[cyc[i]][cyc[(i+1)%n]]==commit(branch,cyc[i],cyc[(i+1)%n],1,bytes.fromhex(s[i])) for i in range(n))

def extract(zero,one):
    return [zero['p'].index(i) for i in one['cycle']]

def graph(n,edges):
    return [[int((i,j) in edges) for j in range(n)] for i in range(n)]

def cycle_edges(w):
    return {(v,w[(i+1)%len(w)]) for i,v in enumerate(w)}

# Synthetic original relation: any directed Hamiltonian cycle in A.
wa0=[0,1,2,3]; wa1=[0,2,1,3]; wb=[0,3,2,1]
a=graph(4,cycle_edges(wa0)|cycle_edges(wa1))
b=graph(4,cycle_edges(wb))
ca,a0=build(a,0); cb,b0=build(b,1)
b1=response1(b0,wb)
# Public capsule: A challenge-0 opening and B challenge-1 opening.
C=json.loads(json.dumps({'ca':ca,'cb':cb,'a0':a0,'b1':b1,'global':1}))
assert verify(a,0,C['ca'],0,C['a0']) and verify(b,1,C['cb'],1,C['b1'])
for w in (wa0,wa1):
    a1=response1(C['a0'],w)
    assert verify(a,0,C['ca'],1,a1) and verify(b,1,C['cb'],1,C['b1'])
    assert 1^1==0 and 0^1==C['global']
    assert extract(C['a0'],a1)==w
    print('opposite global challenge=0; branch challenges=(1,1); extracted A='+str(w))
# B challenge-0 needs all 16 salts; public B1 opens only 4 distinct cells.
cyc=C['b1']['cycle']; opened=cycle_edges(cyc)
missing={(i,j) for i in range(4) for j in range(4)}-opened
assert len(missing)==12
# Attempt cross-copy of A challenge-0 opening to B fails.
assert not verify(b,1,C['cb'],0,C['a0'])
assert verify(b,1,C['cb'],0,b0)
assert extract(b0,C['b1'])==wb
print('B full opening not supplied; unopened B cells='+str(len(missing))+'; cross-copy rejected')
print('PASS transcript structure only; no original evidence, native signature, or QPT security tested')
```

Actual output:
```text
opposite global challenge=0; branch challenges=(1,1); extracted A=[0, 1, 2, 3]
opposite global challenge=0; branch challenges=(1,1); extracted A=[0, 2, 1, 3]
B full opening not supplied; unopened B cells=12; cross-copy rejected
PASS transcript structure only; no original evidence, native signature, or QPT security tested
```

Original relation, all three challenge branches, claim binding, active contextual source rules, R316 coverage correction, R225 endpoint scope and network/maturity assumptions unchanged. No native signature was generated. No notification or PR comment. No qualifying advance.
