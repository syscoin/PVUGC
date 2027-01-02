# Source orbit-canonical proof preflight — 2026-12-14

Research only, nonqualifying. Start: syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, actual head 47de81eaa273b2569a55eb529d5eea398fa4435d. Read PR metadata and recent substantive comments R153/R176/R177/R225; exact head SOURCE_CHAINING_STATE_TRANSPORT_PREFLIGHT_20261214_6003b53.md (blob 3a86ab31680f9fd9a7b8a05dcaa4fe89264e2394), SOURCE_CONDITIONAL_COLLISION_EXPOSURE_PREFLIGHT_20261214_58fbf38.md and TRANSCRIPT_CHALLENGE_EXCHANGE_PREFLIGHT_20261214_f3749b4.md. R289/R303/R327 and corrected R316 from supplied handoff. No new Core source assertions, external research, or claim of archive-wide novelty.

## Selection and constructive attempt

The missing operation is a serialized public transformation of any whole qualifying original certificate into one setup-selected hidden capability. Try a *witness-independent normalized proof token*, not a canonical original witness, via the symmetry of a proof representation. Distinction from the previous proof-transcript exchange: Open would not change the challenge on a frozen commitment or manufacture a response to a secret-knowledge proof. Instead it would normalize its own valid source proof into exactly the same hidden proof token that Build can generate by a witness-free simulation. The mathematical change relative to the incompatible-label attack is a single permutation acting consistently on the entire graph/proof representation; individual vertices/edges may not be relabeled separately. The graph below is an exploratory intermediate for a hypothetical deterministic NP reduction of the entire original verifier with witness map and reverse certificate extraction; that reduction has NOT been instantiated or qualified. All three original sufficient grounds, source authenticity, claim-prefix policy, depth/work/window, native message/VK and endpoint/setup boundaries remain unchanged.

Let G be the graph of such a reduction, with witness a Hamilton cycle C(w). Let D be the fixed cycle (0,1,...,n-1). Define a normalized full proof token using all adjacency bits, not just the positive cycle edges:
    A(G,C) = lexmin { enc(pi G) : pi C = D }.
For a supplied cycle, the permutations mapping it to D consist of the 2n possible rotations/reversals of one chosen correspondence. Thus normalization is classical PPT for a supplied cycle, including canonical encoding. It uses the whole graph and one coherent permutation. A collision of adjacency encodings does not occur unless the graphs are exactly equal. The hope is that the normalization is independent of which original witness was used.

Proposed Build (attempt): obtain T* = A(G,C) without knowing C, using a witness-free simulated proof of the canonical cycle, then sample independent context salt t and publish
    d = H(check, context,t,T*)
    z = s XOR XOF(wrap, context,t,T*).
Open computes T = A(G,C(w)) from the original certificate and public graph; checks d, then unmasks z. If T=T* this is a genuine common-capability equation and not an honest-code if-check with the raw pad already supplied. The actual build-time operation and independence of T from w both require proof. No assumption that a standard ZK simulator already implements the exact token equation.

## Exact orbit test and failed repairs

For cycles C0,C1 of G the two sets of normalized full adjacency encodings intersect iff there is an automorphism alpha of G mapping C0 to C1. Proof: equality pi0 G=pi1 G with pi_i C_i=D gives alpha=pi1^{-1} pi0, alpha G=G, alpha C0=C1. Conversely such alpha gives pi1=pi0 alpha^{-1}, hence same graph and same normalized cycle. If they intersect they coincide by this correspondence. Therefore the lexmin tokens are equal exactly for cycles in the same automorphism orbit. This result does not rely on hash properties, oracle programming, low-degree interpolation, or independent labels. It is a correctness obstruction to the explicit normalization, not an impossibility statement about all reductions or all hash-only encodings.

Concrete counterexample: n=6, E={(0,1),(0,2),(0,3),(0,5),(1,2),(1,5),(2,3),(3,4),(4,5)}. C0=(0,1,2,3,4,5), C1=(0,1,5,4,3,2). Vertex 0 is the unique degree-4 vertex and 4 the unique degree-2 vertex. Their distance measured along C0 is 2 and along C1 is 3. Any graph automorphism fixes these vertices and preserves cycle distances, so no automorphism maps C0 to C1. This excludes the candidate's witness-independent token property on general graphs. It does NOT establish that a particular actual source reduction produces this graph or these cycles. No new consensus claim.

Repair A: disclose only the cycle-edge projection of the normalized graph, as in a simulated challenge opening. All cycles now give the same vector of n ones, but this vector and the fixed cycle D are public and can be formed without any original certificate. With the stated public salt this exposes the entire pad on every instance including false ones. Add hidden commitment salts to this projection: Build can generate simulated commitments and salts, but Open cannot reconstruct the exact hidden salts from the source witness by the displayed normalization. Publishing the salts restores the public pad. The extra required operation is then precisely a source-dependent opening of Build's commitments, not proof normalization.

Repair B: have Build sample a random permutation of G and normalize the resulting graph with D already present. A uniformly random permutation has D present with probability number of unoriented Hamilton cycles divided by (n-1)!/2 for n>=3; a false graph never succeeds. If Build knows the permutation and succeeds, its inverse maps D into an actual graph witness. There is no PPT guarantee on hard-TRUE graphs, and this cannot be the required Build algorithm on FALSE. A simulated challenge graph with D present need not be isomorphic to G. Standard simulated partial openings do not yield the correct full adjacency token, and even granting a trapdoor for transcript simulation does not imply exact equality with the independently normalized real witness transcript. Witness-independent *distribution* is insufficient for the one fixed mask z. No claim of concrete SHA programmable trapdoor or QROM simulator is made. A deterministic public graph canonicalizer alone also does not solve the issue: if its output including D were computable from the public statement, anyone could compute the pad; if it does not identify D, it has not constructed the required hidden token.

Do not continue with graph size, hash width, proof repetition, random coin tape, or another canonical labeling order. A different reduction with transitive witness orbits is not excluded by the counterexample, but still requires a witness-free Build that privately produces the exact common normalized token on true instances while false/hard-TRUE adversaries cannot compute it, as well as original-certificate extraction. Merely stipulating a private simulator with that property assumes the missing operation. Next selection would need an explicit trapdoor-simulatable, *exactly coupled* token from all original witnesses, with trapdoor generation independent of future evidence and joint public simulation, not the above orbit-normalization or partial-opening repair.

## Executed bounded checker

Executed local CPython via container, standard library, searching for one small orbit counterexample (stopped on first hit). Not a real source proof, proof-system implementation, benchmark, or QPT test. Exact invoked script:

```python
from itertools import permutations,combinations
for n in range(4,8):
 base={tuple(sorted((i,(i+1)%n))) for i in range(n)}
 extras=sorted(set(combinations(range(n),2))-base)
 for k in range(1,min(5,len(extras))+1):
  for add in combinations(extras,k):
   E=base|set(add)
   cycles=[]
   def forms(c):
    return {tuple(sorted(tuple(sorted((p[u],p[v]))) for u,v in E)) for d in (1,-1) for a in range(n) for p in [dict(zip(c,[(a+d*i)%n for i in range(n)]))]}
   for tail in permutations(range(1,n)):
    c=(0,)+tail
    if c[1]>c[-1]:continue
    if all(tuple(sorted((c[i],c[(i+1)%n]))) in E for i in range(n)):cycles.append(c)
   for a,b in combinations(cycles,2):
    fa,fb=forms(a),forms(b)
    if not fa&fb:
     print(n,sorted(E),a,b,len(fa),len(fb),min(fa),min(fb));raise SystemExit
```

Exit 0. Captured stdout:
```
6 [(0, 1), (0, 2), (0, 3), (0, 5), (1, 2), (1, 5), (2, 3), (3, 4), (4, 5)] (0, 1, 2, 3, 4, 5) (0, 1, 5, 4, 3, 2) 12 6 ((0, 1), (0, 2), (0, 3), (0, 5), (1, 2), (1, 5), (2, 3), (3, 4), (4, 5)) ((0, 1), (0, 2), (0, 4), (0, 5), (1, 2), (1, 5), (2, 3), (3, 4), (4, 5))
```

## Full-public security obligations

No candidate survives. Even a successful exact-token construction must jointly simulate d,z, all proof metadata, the native checking key/message, context and source commitments, malicious source-coin retention, auxiliary input, sibling capsules and selective openings with coherent QPT queries. A proof-of-knowledge property of an honest source proof does not imply extraction from an arbitrary capability-recovery adversary. Need a reduction from raw pad/native capability recovery to original witness or independent justified QPT hash/native break, including same-message forgery scope, without adversary state or volunteered representation. No simulator or native forgery argument constructed. The experiment does not require all original witnesses to be identical and does not change the R225 slot-global versus activation-bound choice, the separate N-of-N boundary, or offline source verification. No ordinary PR comment, native cancellation signature, real source admission, actual Build/Open, or complete WKEM.

Unique note path checked absent (404) at pinned head and PR head reread unchanged. Append-only contents API selected because the available head commit read did not expose base tree SHA for a leased tree commit. No overwrite or force update. Verify readback and comparison after append.
