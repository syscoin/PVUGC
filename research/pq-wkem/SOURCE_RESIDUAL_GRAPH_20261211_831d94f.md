# Residual-language state graph attempt — 2026-12-11

Research only; no qualifying missing advance. Start 831d94fa689b9bfc82b1ff23cd9dbbc1e818fb6a, PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments through R225, and exact head note SOURCE_NONLOCAL_CYCLE_20261211_bc1ebfb.md (blob 16c92e457f2b93251f46096f65a29cb4d04ecd17). No web, agents, new Core claims, or consensus tests. The previous determinant candidate is not continued.

## Selection before implementation

Missing operation: future original source evidence must drive public secret-capability evaluation without permitting incompatible partial witnesses to be spliced. Change from R289: merge paths only if their complete remaining acceptance languages are identical, not if selected local gate values or masks coincide. This replaces local garbling by an authenticated whole-state transition graph. In an exact deterministic residual graph a path composed of any available edges still spells a valid witness. Test whether a compact graph and hash-only serialized transition capsule can be obtained without a separate source evaluator. No claim that this is a new general garbling primitive.

For a fixed statement x, bounded canonical witness bitstring length L (including padding rules), let S_x be all accepted original witness encodings. At layer j, state of prefix p is its residual language R(p)={z : p||z in S_x}. Omit empty states; merge iff R(p)=R(q). A transition on bit a to R(pa) is well-defined because R(pa)={z: a||z in R(p)}. Choose independent random lambda-bit K[j,v] at Build, publish K[0,v0], and for each edge (j,v,a,u) publish u and K[j+1,u] XOR H(context,domain,j,v,a,u,K[j,v]). Publish terminal ciphertext sigma_cancel XOR Expand(H(context,terminal,K[L,accept])). Full public graph and context are serialized. Open traverses edges selected by the supplied original bits, decrypting sequentially; all accepting paths end at the same key. No intermediate private evaluator. Terminal states cannot be entered by splicing edges from different residual classes without either satisfying the entire remaining language or using a different key. This is only a correctness/semantic-path claim, not a proof against arbitrary capsule recovery. Empty-language handling would need a disconnected terminal with independent hidden key and appropriate setup semantics.

## Actual construction limit and attempted compression

The exact graph requires enumerating accepting paths or constructing residual classes and successors by another algorithm. Worse, any explicit polynomial graph in which all transition bit labels are public and all reachable edges are unconditional has a polynomial-time path search. Backtracking from an accepting state recovers the bits of an actual original witness in polynomial time, for every nonempty graph. This is not an unauthorized recovery attack (it supplies a witness); it is a failure of the desired classical-PPT Build on hard-TRUE statements unless the original source search is already easy. It may not be repaired by just encrypting destinations under K[j,v], since the starting key is public and all reachable keys can be recovered by exploration.

Concrete attempt at compactness: minimize a digest-link verifier by *exact* residual language rather than merely storing all transcript prefixes. On the source-shaped constraint h=trunc_b SHA256(domain||header), reading header then h, the residual at their boundary is the singleton containing h. Exactly the number of distinct outputs among all candidate headers is the minimum width for this order. The checker below computes and minimizes the entire graph, serializes its hash-locked edges and terminal mask, opens for all accepted inputs and independently constructs a valid input from public edges. It demonstrates actual whole-path equality and also the growth of the frontier, not an original Bitcoin certificate or QPT security. These are small synthetic controls, not estimates of real Syscoin valid header distributions. For a uniformly random b-to-b function the expected boundary width is 2^b (1-(1-2^-b)^(2^b)), asymptotically about 0.632*2^b; this is an expectation for that model, not a SHA theorem. A fixed 256-bit intermediate digest cannot be addressed by enumerating its entire space in practical Build. No all-variable-order width claim: interleaving or sharing subcircuits may change width. The read-once bit order used here is only one candidate.

Potential repair rejected before further implementation: retain polynomial states with symbolic edges labeled by a whole original header satisfying a contextual hash predicate instead of bits. For each such edge the needed new operation is a serialized key translation T such that T(K_v,header,C_edge)=K_u for every authentic admissible header, and no arbitrary public algorithm given reachable K_v and C_edge can recover K_u without an admissible original edge witness or an independent break. Encrypting K_u using K_v and public edge metadata removes this condition entirely. Indexing a GGM seed cover by hash outputs or tag values also allows fabricated outputs as inputs (raw label bypass). Indexing it by original header bits leaves an unevaluated unknown-header predicate in Build. A full symbolic key translation is exactly the remaining source release problem, not a hash-lock construction. Do not continue by adding more synthetic digest sizes, graph traversal benchmarks, prefix tables, or ordinary verifier minimization; seek an independent construction for the symbolic edge conversion, with its joint simulator. Neither a raw local label nor an independently solvable puzzle is an acceptable replacement for the header.

All three original challenge grounds, R316 maturity correction, R225 native endpoint binding, malicious setup/DA, arbitrary QPT security, hard-TRUE recovery, related capsules and retained source coins remain unproved. No claim all original-source constructions are impossible. No native signature was created; sigma below is a synthetic 32-byte control. The randomized keys are deterministic test-only Python PRNG bytes, not a secure sampler. No ordinary PR comment.

## Exact executed checker (CPython offline)

```python
import hashlib, itertools, random
from collections import defaultdict
H=lambda x: hashlib.sha256(x).digest()
def sx(a,b):return bytes(x^y for x,y in zip(a,b))
def hbits(i,b):return int.from_bytes(H(b'edge'+i.to_bytes(2,'big')),'big')>>(256-b)
# Full residual quotient for a single digest-link constraint, with a fixed read order.
# The strings are not Bitcoin headers, and b is deliberately tiny.
def graph(b):
    words=[f'{i:0{b}b}{hbits(i,b):0{b}b}' for i in range(1<<b)]
    layers=[{} for _ in range(2*b+1)]
    for w in words:
        for j in range(2*b+1): layers[j].setdefault(w[:j],set()).add(w[j:])
    ids=[]; groups=[]
    for layer in layers:
        g={}; idx={}
        for p,r in layer.items():
            k=tuple(sorted(r)); idx[p]=g.setdefault(k,len(g))
        ids.append(idx); groups.append(len(g))
    edges=set()
    for w in words:
        for j in range(2*b):edges.add((j,ids[j][w[:j]],int(w[j]),ids[j+1][w[:j+1]]))
    return words, groups, edges
def run(b):
    words, widths, edges=graph(b)
    rng=random.Random(33+b)
    keys={(j,i):rng.randbytes(32) for j,n in enumerate(widths) for i in range(n)}
    sigma=rng.randbytes(32); ctx=b'residual-graph-control'+bytes([b]); terminal=(2*b,0)
    def pad(k,j,v,a,u):return H(ctx+k+bytes([j,a])+v.to_bytes(4,'big')+u.to_bytes(4,'big'))
    table={(j,v,a):(u,sx(keys[j+1,u],pad(keys[j,v],j,v,a,u))) for j,v,a,u in edges}
    end=sx(sigma,H(ctx+b'end'+keys[terminal]))
    def op(w):
        v=0;k=keys[0,0]
        for j,a in enumerate(map(int,w)):
            entry=table.get((j,v,a))
            if entry is None:return None
            u,c=entry;k=sx(c,pad(k,j,v,a,u));v=u
        return sx(end,H(ctx+b'end'+k))
    assert all(op(w)==sigma for w in words)
    # Construct a witness by traversing the public edges alone.
    v=0; path=''
    for j in range(2*b):
        a=next(a for a in (0,1) if (j,v,a) in table)
        v=table[j,v,a][0];path+=str(a)
    assert path in words and op(path)==sigma
    for i in range(1<<b):
        bad=f'{i:0{b}b}{hbits(i,b)^1:0{b}b}'; assert op(bad) is None
    print(b,'midwidth',widths[b],'nodes',sum(widths),'edges',len(edges),'all correct; public path found')
for b in (4,8,12):run(b)
```

Observed stdout (exit 0):
```
4 midwidth 12 nodes 40 edges 54 all correct; public path found
8 midwidth 163 nodes 654 edges 908 all correct; public path found
12 midwidth 2593 nodes 10472 edges 14566 all correct; public path found
```

Preservation: checked absent path (404), immediately re-read actual head unchanged. One new file on existing draft branch only. The available commit metadata did not expose base tree or parent fields; no expected-head coherent transaction using that metadata. Verify returned commit and readback separately. No completion claim.
