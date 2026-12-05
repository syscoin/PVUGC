# Noncommutative occurrence-product release — preflight (2026-12-03 UTC)

NONQUALIFYING. An explicit candidate and its rejection; not a secure source encoder. No native signature, real source execution or QPT theorem.

Provenance: PR #1 actual start and rechecked head af5644c1184a3112827ef689842b782a7df4a193, open/draft/unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918. Read PR metadata, last five substantive comments including R225, exact head commit file list and PRECOMMITTED_MPC_VIEW_COVER_PREFLIGHT_20261203.md (blob 967e7acb144f637f7262745dbb3cdccfa167e30e), LAZY_NAMESPACE_GARBLING_PREFLIGHT_20261203.md. One initial lazy-file read failed schema validation (incorrect parameter name), then corrected read succeeded. Scoped commit searches Barrington, permutation ratchet, noncommutative and branching program yielded no results; not a novelty guarantee. Destination absent at rechecked head (404). No web, external literature, Core reads or new source-consensus assertions.

## Selection and explicit mathematical change

The missing operation is classical-PPT witness-free Build_inc(x,S), serializing public Open_inc(C,w)=S for every qualifying ORIGINAL witness, with arbitrary FALSE/hard-TRUE recovery/forgery security under the full public view. R289's independent occurrence switching is the nearest attack; R327 also excludes additive low-degree private coefficient release. Instead of another scalar basis, try a noncommutative product of permutation rows whose *whole product* binds every repeated input occurrence. This prevents independent row choice from reaching the target merely by choosing locally valid transitions. Every row is an explicit polynomial-size permutation, not a secret evaluator. The construction uses ordinary finite permutations as deterministic operations, not a discrete-log or other group hardness assumption. The hash is the sole proposed secrecy primitive. This is a preflight: check if the change actually eliminates malicious evaluation before claiming security.

Grant a polynomial-length width-five Boolean branching program over A5 for a bounded full ORIGINAL verifier with an extended circuit trace, where each row tests one Boolean bit of w or trace. Such a trace extension is deterministic from an original w and must be checked for every gate, with public x, claim bindings and all three sufficient OR grounds. For exposition grant a compiled program with output permutation G_acc on acceptance, identity on rejection. This compiler/source is not implemented here. A general polynomial-size circuit may be expressed as local trace constraints and a balanced Boolean conjunction before branching-program compilation; no generic hardness claim follows. The attack below needs no such compiler and uses a transparent small program.

To ensure equality of repeated occurrences, designate one reference occurrence per input bit. For each other occurrence k use a separate two-point block with transposition t_k. In a row selecting bit 1, apply t_k at both the reference and occurrence k; bit 0 applies identity. The full parity vector is zero exactly when all repeated choices agree. Include all blocks in the same permutation product. Optionally repeat the width-five output program in r disjoint blocks with identical semantic program (public per-block conjugation also permitted), so the target differs on many points. All permutations act on N=5r+2m points for m equality pairs. Let A_i,b be this semantic row. For a complete occurrence word b, A(b)=product A_i,b_i. Set A_star=(G_acc repeated, identity tags). Then A(b)=A_star implies one globally consistent accepting input in this granted compiler, and every accepting input has exactly A_star.

Build: choose independent uniform permutations M_0,...,M_l of N points. Publish both T_i,b=M_(i-1)^(-1) A_i,b M_i for every row. Compute P_star=M_0^(-1) A_star M_l and D=S XOR ExpandHash(ctx,canonical(P_star),|S|). Include original statement, context and compiler specification publicly. Open: extend original witness with the deterministic trace, select rows, multiply to obtain P and unmask D with its canonical serialization. This is an actual classical polynomial algorithm for the granted program, without predicting future raw source hashes or making a table per witness. Correctness holds for every accepting input with the same S. The consistency tags genuinely stop the old independent-choice attack *within the prescribed product evaluation*. The security question is whether an arbitrary public algorithm can reconstruct P_star without such a choice. That is where it fails.

## Exact public algebraic bypass

Let A0 be the all-zero semantic product, whose tags are identity. Let Z0 be the all-zero published product. Telescoping gives Z0=M_0^(-1) A0 M_l. For each i let B_i be the all-zero semantic prefix before row i, and Q_i its published counterpart. Compute publicly

 F_i = Q_i T_i,1 T_i,0^(-1) Q_i^(-1)
     = M_0^(-1) (B_i A_i,1 A_i,0^(-1) B_i^(-1)) M_0.

The inner normalized difference is (d_i,e_i), where d_i is the five-point output permutation (diagonally represented across copies) and e_i is an equality-tag parity vector. The parity group is abelian. Consequently every commutator of words in the F_i cancels all consistency tags:

 [F(U),F(V)] = M_0^(-1) ([d(U),d(V)],0) M_0.

Here [a,b]=aba^(-1)b^(-1). This does not require knowing either endpoint mask. Define H=<d_i> in A5. Compute H explicitly by closure, retaining a word for each element (at most 60 elements); enumerate commutators of these words and similarly compute their generated subgroup H'. If delta=G_acc G0^(-1) belongs to H', express delta as a word of those commutators. Substitute their public F_i words to obtain L=M_0^(-1)(delta,0)M_0. Then L Z0=P_star exactly. In particular, H=A5 implies H'=A5: the nontrivial derived subgroup is normal, and A5 is nonabelian simple (or verify the constant group by direct finite closure). No claim all compiled programs have H=A5. The criterion is explicit and applies even when the source statement is false. It survives identical replication with public per-block conjugations because the output representation remains diagonal. For a single output block, there is an even simpler independent polynomial attack: L is a permutation supported on at most five points, so enumerate all at most O(N^5*5!) candidates for L and test the native capability; at least one is exact. This latter attack needs an appropriate public recognition predicate, or produces a polynomial candidate list. The commutator attack recovers the exact P_star, so requires no native recognition oracle.

## Concrete FALSE diagnostic

Use x AND NOT x, with four occurrences of the same bit. Semantic output rows are (id,g), (h,id), (id,g^-1), (h^-1,id), where g=(0 1 2 3 4), h=(0 1 2) on each output block. Both globally consistent assignments yield id. An inconsistent word (1,0,1,0) yields [g,h], but has nonzero tags. Target is ([g,h],0). Hence even unrestricted independent row selection cannot reach the full target. Nevertheless the first two normalized differences have output g and h^-1, respectively. Their public commutator [F_1,F_2^-1] has exactly the target output and zero tag vector. Multiplying it by Z0 reconstructs P_star. This example is synthetic, not a BTC/SYS source or native signature. It proves the proposed generic program construction is insecure even after the specific old row-splice route is eliminated; it is not an attack on the actual source verifier or hash.

Exact executed local Python checker below. SHA-256 of script: 3109eb0a2c3e9a875f12965d5b0becc49e7234b15a52ca71c26a3c0cee80aa29. Deterministic randomness for reproduction only. The diagnostic uses SHA256 of a short canonical permutation as a one-block pad, not a claimed production KDF. Attacker computation takes T and D and uses only public product/inverse/hash operations.

```python
from itertools import product
from random import Random
from hashlib import sha256

# Algebraic diagnostic only. Not a source verifier or cryptographic setup.
def mul(a,b): return tuple(a[b[i]] for i in range(len(a)))
def inv(a): return tuple(a.index(i) for i in range(len(a)))
def comm(a,b): return mul(mul(mul(a,b),inv(a)),inv(b))
def cycle(n,seq):
    a=list(range(n))
    for i,j in zip(seq,seq[1:]+seq[:1]): a[i]=j
    return tuple(a)
def fold(xs,n):
    a=tuple(range(n))
    for x in xs: a=mul(a,x)
    return a
r=3; n=5*r+6; I=tuple(range(n)); rng=Random(20261203)
g=fold([cycle(n,list(range(5*j,5*j+5))) for j in range(r)],n)
h=fold([cycle(n,list(range(5*j,5*j+3))) for j in range(r)],n)
q=[cycle(n,[5*r+2*j,5*r+2*j+1]) for j in range(3)]
tag=[fold(q,n),*q]
raw=[(I,g),(h,I),(I,inv(g)),(inv(h),I)]
A=[(a,mul(b,t)) for (a,b),t in zip(raw,tag)]
target=comm(g,h); assert target!=I
assert all(fold([A[i][b] for i in range(4)],n)!=target for b in (0,1))
assert all(fold([A[i][b] for i,b in enumerate(bits)],n)!=target for bits in product((0,1),repeat=4))
M=[tuple(rng.sample(range(n),n)) for _ in range(5)]
T=[tuple(mul(mul(inv(M[i]),a),M[i+1]) for a in row) for i,row in enumerate(A)]
Pstar=mul(mul(inv(M[0]),target),M[-1])
S=bytes(range(32)); D=bytes(a^b for a,b in zip(S,sha256(bytes(Pstar)).digest()))
# Attacker uses only T and D; no masks, witness, or target label.
Z0=fold([row[0] for row in T],n)
F1=mul(T[0][1],inv(T[0][0]))
F2=mul(mul(mul(T[0][0],T[1][1]),inv(T[1][0])),inv(T[0][0]))
recovered=mul(comm(F1,inv(F2)),Z0)
opened=bytes(a^b for a,b in zip(D,sha256(bytes(recovered)).digest()))
assert recovered==Pstar and opened==S
print('FALSE x AND NOT x; all 16 occurrence assignments miss the full target')
print('masked permutation rows:',len(T),'width:',n,'replicated outputs:',r)
print('public commutator reconstructs exact masked target:',recovered==Pstar)
print('recovered same 32-byte payload:',opened.hex())
```

Captured output:
```
FALSE x AND NOT x; all 16 occurrence assignments miss the full target
masked permutation rows: 4 width: 21 replicated outputs: 3
public commutator reconstructs exact masked target: True
recovered same 32-byte payload: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Precise repair boundary

Do not scale this fixture, replicate more copies, change mask basis, or assume a hidden inverse interface. The exact next operation would be an explicit serialized product representation in which legitimate ordered multiplication is public, but malicious normalized row quotients/commutators cannot recover the target, *including when both row choices are accessible to Open*. Merely declaring a hash-derived PRP opaque does not provide it: if the representation publishes keys/composition code it is not an opaque permutation; an exponential truth table violates PPT. One-way forward-only transitions could remove the inverse algebra but must still enforce the complete original-input consistency and map every accepting path to a common release without exposing reusable base labels (lazy-namespace preflight). Nonabelian consistency tags are a different candidate, not a repair justified by this derivation: they would need a full public security proof, not just a nonzero syndrome for invalid prescribed products. No arbitrary-QPT simulator, real SHA reduction or source encoder established. No ordinary PR comment or user notification.

No changes to the exact same-anchor BTC cumulative-work ground, authenticated finite burn refutation, qualified relevant SYS inconsistency/tag-fault ground, R316 stale-reference coverage, R225 slot-global versus actually activation-bound endpoint, one-honest N-of-N setup, erasure, capsule correctness/DA before funding or timely admissible inclusion. No new #609 claims. No online issuer, invented work, retained source secret, group hardness or lattice foundation, or source verifier on Bitcoin.
