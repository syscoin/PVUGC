# Globally consistent word-product release preflight — 2026-12-07

NONQUALIFYING. Research-only symbolic construction and full public attack. No ordinary PR comment.

## Selection and provenance

Actual PR #1 syscoin/PVUGC open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start and rechecked SHA 34ec16327fdfa843ba6e5c01ce7031fd2edfd49d. Exact head note SOURCE_REVERSE_JOIN_PREFLIGHT_20261207_7a117c6.md (blob 57558d87fa9b52947cf9e39c43c570986ad4f1ee), exact SOURCE_GAUGE_COSET_TRANSPORT_PREFLIGHT_20261207_8f77ddc.md and SOURCE_CHALLENGE_ALIGNED_TRANSPORT_PREFLIGHT_20261207_c3d3bf5.md read. Recent substantive PR discussion through R225 consulted. Narrow commit-message search for "branching" returned no matches, not proof of novelty or full archive coverage. Exact destination lookup at unchanged head returned NOT_FOUND HTTP 404. No external web, literature, agents, new Core source claims or deployment claim.

Missing operation is an offline Build returning a serialized public capsule from the complete original statement and one fixed safe native cancellation capability, with Open on EVERY original qualifying certificate, and full-public arbitrary QPT false/hard-true recovery and accepted-forgery security.

The explicit mathematical change from the reverse all-consumer join is to bind all choices to a SINGLE ordered product, with a separate equality coordinate for every repeated variable occurrence. Even an arbitrary combination of independent row choices along this path attains the accepting target only if it is consistent across the entire original verifier. Unlike a union of locally accessible labels, the product includes every constraint simultaneously. The aim was to hide the accepting product by fresh endpoint/intermediate frames. This differs from the previous gauge-coset proposal: the accepted endpoint is secret-bearing and the accepting word actually computes it, rather than merely solving a synchronization equation with no key correlation. Before implementing the compiler, test whether the full public matrices reveal the hidden endpoint by a different mechanism. No group hardness is assumed or permitted: S5 and Z2 here are small combinatorial permutation alphabets, not discrete-log groups or cryptographic wrappers; the only proposed cryptographic operations are hash/XOF.

## 1. Explicit complete symbolic carrier

Take the bounded complete ORIGINAL verifier R_x(w) with canonical trace encoding. Express each constant-arity Boolean gate consistency condition as a local predicate, with separate unary predicates for fixed input bits and final accepting output. This gives polynomially many individually satisfiable local predicates P_j over shared input/trace variables z. A global satisfying trace projects to a genuine ORIGINAL witness. This is a mathematical compiler on the whole original relation, not an executed verifier; no claim about deployed source rules. In particular do not simplify to an empty false predicate on a FALSE x: fixed public bits are separate unary constraints. Every individual gate consistency predicate is satisfiable.

For every P_j form a constant-length permutation word with instructions (variable, g_0,g_1) in S5, whose product on consistent bits is identity for rejection and a fixed five-cycle a for acceptance. Here is an elementary construction, avoiding any unproved assumption of polynomial branching programs for general P. A single literal uses identity or a according to its bit. NOT maps word W to W^{-1} a, where W^{-1} reverses instruction order and inverts both possible permutations at each instruction, and a is an unconditional instruction. For AND, conjugate two subwords so their accepting cycles are respectively a=(1 2 3 4 5) and b=(1 3 5 4 2). Their commutator is c=(1 4 3 5 2). The word U V U^{-1} V^{-1} is identity if either operand rejects and c if both accept; conjugate by a fixed permutation taking c to a. Conjugation can be implemented by unconditional instructions. All repeated variable occurrences including in inverse copies will be constrained below. Any Boolean predicate of fixed arity has a fixed-size formula, so even this recursive expansion remains constant length per local predicate. Constant true/false leaves use unconditional a/identity. The total length is polynomial. S5 elements are explicit five-point permutations and no computational group assumption is invoked.

Concatenate the local words in distinct S5 factors of one direct product G. Include one anchor bit instruction for each shared variable z_i; the anchor acts as identity in all predicate factors. For EVERY other occurrence o of z_i, introduce its own Z2 factor. In that factor the anchor instruction adds its bit and the occurrence instruction adds its bit; every other instruction is zero. Unconditional instructions have identical two rows and need no equality coordinate. Thus even if a path uses different bits at repeated occurrences, the unmasked total word product equals T=(a,...,a;0,...,0) if and only if all occurrence bits equal the relevant anchor and every local predicate accepts. The accepted word projects to an original witness. Conversely every original witness gives an accepting word by computing its full trace. The factored representation is polynomial in all dimensions (even storing every identity explicitly). It is not an exponential table of whole traces.

Let L be the word length and g_{i,b} the public deterministic compiler's two choices at instruction i. Build samples independent uniform frames r_0,...,r_L in G, publishes A_{i,b}=r_{i-1}^{-1} g_{i,b} r_i for b in {0,1}, and derives the hidden accepting endpoint Y=r_0^{-1} T r_L. Compute K=H(key,ctx,canonical(Y)), E=sigma_cancel XOR XOF(payload,ctx,K) of exact native capability length. Publish all masked choices, E, full original statement, compiler description and native checking context. Erase private frames under eventual setup policy. The domains include all chain, claim, native message, capsule and replay bindings. A genuine original certificate yields the consistent bit sequence b_1,...,b_L. Open multiplies the corresponding public choices to obtain Y by telescoping, then derives K and unwraps E. This is a classical polynomial algorithm and produces the same exact cancellation capability for every qualifying certificate, without a canonical source witness or post-decryption verifier check. Different native contributions, malicious setup and real source verification are not instantiated here.

## 2. Full public attack: normalize the all-zero path

The explicit acceptance/occurrence consistency test above is exact. However it is not enough to make the accepting endpoint secret. Let U_i=A_{1,0}...A_{i,0}, G_i=g_{1,0}...g_{i,0} with U_0=G_0=1. These prefixes are public. Put
  D_i = U_{i-1} A_{i,1} U_i^{-1}
  d_i = G_{i-1} g_{i,1} G_i^{-1}.
By direct cancellation D_i=r_0^{-1} d_i r_0 for every i. For any independent-bit word b, its unmasked product W_b satisfies
  W_b G_L^{-1} = product in increasing i of d_i for which b_i=1.
Proof: write its running prefix normalized by G_i^{-1}; the next factor is identity if b_i=0, and d_i otherwise. This identity holds componentwise with the same order, including noncommuting S5.

For each direct factor F separately, enumerate all possible s in F (at most 120). Pick any s such that s^{-1} d_i[F] s = D_i[F] for every i. Existence follows from the real r_0[F]. Crucially we need not find the actual frame. If T[F] G_L[F]^{-1} is in the subgroup generated by the d_i[F], all matching s induce the same conjugation on it, since they agree on the generators and hence their products/inverses. Here this subgroup condition holds even on globally FALSE instances: in a predicate factor choose any assignment satisfying that individual predicate (constant arity), extend occurrence bits consistently just for that predicate's word, and ignore every other factor. This gives W_b[F]=a=T[F]. In a consistency factor choose all zeros, giving W_b[F]=0=T[F]. The different factors need NOT use the same b. Therefore the subgroup condition holds in every factor of the stated compiler. This is a proof of existence of local products, not a search for a global satisfying trace.

Compute
  Y_hat[F] = s^{-1} (T[F] G_L[F]^{-1}) s U_L[F].
This is exactly r_0[F]^{-1} T[F] r_L[F] since U_L=r_0^{-1} G_L r_L and s agrees with the true conjugation on the needed element. Combine all components to obtain the actual Y, not just an accepting-looking value. Hash and unwrap E. The attack runs in O(120 L number_of_factors) small permutation operations and two ordinary hash/XOF operations. It works on FALSE and hard-TRUE without any source witness and without testing the verifier. It survives all native/context bindings because the exact preselected capability is recovered. No collision, inversion, quantum algorithm, volunteered representation, independent hash/native break or evaluator internals are used. Thus no full-public simulator meeting the required security can exist for these serialized algorithms under the intended original-certificate hardness. This is not the reverse fanout union-of-rows attack: an inconsistent word never hits T; the attacker instead computes the masked target outside any word by public conjugation normalization.

## 3. Repair selection after attack

The next possible change would have to make the frame conjugation jointly inaccessible without losing the one-word telescoping endpoint. Simply adding more independent factors, hashing the endpoint, hiding factor-specific targets that the public compiler deterministically specifies, changing permutation alphabets within enumerable factors, or using more occurrence counters does not address the normalization proof. Do not implement such variants. A single coupled frame represented by explicit efficiently invertible permutations of the full exponentially large product domain is not provided by this compiler. A keyed Feistel circuit using public hash-derived round functions is computable, but publishing each A as a circuit visibly containing the r_{i-1}^{-1}, g_{i,b}, r_i components reveals the endpoint maps directly; stripping those components while retaining exact composition requires an actual representation-hiding compiler, not simply treating composition as a black-box random permutation. A full permutation table on this domain is exponential; a private frame evaluator or an assumption of opaque program composition would change the premises. No such alternative implemented or assumed. The necessary repair equation is a serialized efficient representation of the *whole* masked transition maps with correct endpoint cancellation, such that the endpoint cannot be evaluated from public representation by normalization or direct frame extraction and a full public QPT simulation/extraction proof is independently established. The candidate above fails before that step; no claim of impossibility for other hash-only constructions.

## 4. Executed elementary check (not a source test)

One local CPython execution checked only the concrete commutator used in the constant-arity compiler. Exact script:

```python
from itertools import permutations
I=tuple(range(5))
def mul(a,b):return tuple(a[b[i]] for i in I)
def inv(a):return tuple(a.index(i) for i in I)
def cyc(*s):
 a=list(I)
 for x,y in zip(s,s[1:]+s[:1]):a[x-1]=y-1
 return tuple(a)
a=cyc(1,2,3,4,5);b=cyc(1,3,5,4,2)
c=mul(mul(mul(a,b),inv(a)),inv(b))
print('a,b,commutator (one-based image arrays):',*(tuple(x+1 for x in p) for p in (a,b,c)))
print('orbit from 1:',end=' ');x=0
for _ in I: print(x+1,end=' ');x=c[x]
print('return',x+1)
```

Output:
```
a,b,commutator (one-based image arrays): (2, 3, 4, 5, 1) (3, 1, 5, 2, 4) (4, 1, 5, 3, 2)
orbit from 1: 1 4 3 5 2 return 1
```

The normalization and correctness proofs are symbolic, not an executed end-to-end compiler or empirical QPT security check. No larger fixtures were warranted after the explicit attack.

## 5. Retained scope

Original three independent grounds unchanged: qualified relevant same-anchor strictly greater exact BTC cumulative work, finite authenticated missing/invalid burn authorization, and qualified SYS inconsistency/tag fault at actual LC depth. No greater SYS work, second notary, fake work, proof of no future fork or online issuer. Retain all source authenticity/relevance, claim/replay binding, maturity, tag/carrier typing, windows/reset, DA, network assumptions, R316 stale-reference correction and R225 slot-global veto versus truly activation-bound native message distinction. No actual native signature, one-honest graph setup/abort/pre-funding correctness, all-contribution opening, sibling/auxiliary composition, QPT extraction or accepted-forgery theorem. No lattice/discrete-log fallback, Bitcoin proof verifier, new opcode or production change. No qualifying advance.
