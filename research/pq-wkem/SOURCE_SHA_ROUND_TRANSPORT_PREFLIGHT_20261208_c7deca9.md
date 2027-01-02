# Source-conditioned SHA round transport — 2026-12-08

NONQUALIFYING construction/repair iteration. No original-source WKEM, native signature, or full-public QPT theorem.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start and rechecked head c7deca9d68d02f93b65cce86d56587d107492098. Read actual metadata, recent substantive comments through R225, and exact-head notes SOURCE_HASH_CONTINUATION_PREFLIGHT_20261208_e027f8f.md (d9198e196f2ee0b79eed2a7e46ce329dc5106879), SOURCE_MASKED_BOOLEAN_TRANSITION_PREFLIGHT_20261208_ed51115.md, SOURCE_GLOBAL_CLAW_RANGE_PREFLIGHT_20261208_c7a4a22.md, SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md, SOURCE_CLAW_BLIND_RECEIVER_PREFLIGHT_20261208_4234b50.md, SOURCE_NONCOMMUTING_CONSISTENCY_PREFLIGHT_20261208_4d8b313.md and SOURCE_COMMUTING_ACTION_PREFLIGHT_20261208_b40fc28.md. New path absent at rechecked SHA (NOT_FOUND HTTP 404). No whole PR diff, new Core claim, external literature or web. Local CPython checker executed once, exact code/output below.

Missing operation: witness-free classical-PPT serialized Build_inc(x,S), and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, same frozen safe native capability S, with full-public FALSE and hard-TRUE recovery and accepted-native-forgery security.

The nearest recorded construction is the two-sided commuting hash action; its iteration-index and parallel-coordinate attacks apply to iterated fixed hashes. Instead attempt an equivariant transport directly using the message-keyed *reversible inner rounds of the actual source hash*, rather than an independent iterated hash or keyed continuation of the whole source transcript. The setup would publish a single transformed target, not the randomizer or transformed secret evaluator. An opener uses the original source's message words as an inverse permutation. This is a concrete mathematical change: the desired common value is a second, secretly correlated input/output pair for a whole witness-dependent permutation, not an independently available occurrence label or a publicly known terminal digest. Before implementing a source compiler, test the strongest simple route to constructing such correlations: equivariance with individual SHA rounds. The previous polynomial index enumeration attack does not establish the new round-level attack below.

## 1. Conditional serialized transport candidate

For fixed statement x, suppose we can represent the COMPLETE original relation by public fixed states v,d and a polynomial-size reversible computation P_w, with P_w(v)=d iff the original witness qualifies. This is an obligation; it is not supplied by a single hash equality. Grant that an actual witness determines a public algorithm for P_w and its inverse. Build chooses a secret randomizer Q, computes K=Q(v), C=Q(d), and wraps S as D=S XOR XOF(ctx,K,len(S)). Publish C,D,x,v,d, context and exact native VK/message. Do not publish Q or any raw Q evaluator. Open computes P_w^(-1)(C) and unwraps D. Every original witness recovers the same K if

    P_w(Q(v)) = Q(d) whenever P_w(v)=d.

This is weaker than globally commuting permutations. It is the exact missing correlation. Unlike a masked-transition circuit with secret embedded keys, the proposed Open contains no secret setup key and uses an ordinary inverse computation on the public C. No additional source credential is assumed.

For the full relation, a clean reversible evaluation of V_x(w) followed by uncomputation can make an acceptance-bit toggle on a fixed clean initial state. This alone does NOT implement the second pair equation. If the setup randomizer commutes with every elementary gate used by that compiler, the public elementary acceptance-bit toggle itself transports v to d, and transports Q(v) to Q(d) as well. Thus the known clean endpoints plus a generic gate-equivariance property would already give raw recovery. A computation that is reversible only given a witness is not necessarily hard to transport between its publicly known endpoints by OTHER operations.

Try instead to exploit source SHA-256 itself. A necessary hash-authentication subcheck can involve a fixed chaining state v and known digest d_hash, with message m a portion of actual authenticated source bytes. Removing the feed-forward, d = d_hash-v wordwise modulo 2^32 is the expected inner output state, for this one known compression equality. Then the actual scheduled 64-round permutation P_m maps v to d. This is only an example of how a source hash preimage could supply the transport; most original certificate predicates, including work thresholds, multiple possible histories and burn refutation, are not this single fixed equality. No change to the original relation is proposed. We first ask whether Q can be obtained from elementary-round equivariance.

## 2. Eight arbitrary SHA-256 round words give explicit public transport

All additions and subtractions below are modulo 2^32. Let state be (a,b,c,d,e,f,g,h) and let W_t be the message word, K_t the public round constant. Define

    T1 = h + Sigma1(e) + Ch(e,f,g) + K_t + W_t
    T2 = Sigma0(a) + Maj(a,b,c)
    a' = T1+T2; e' = d+T1
    next = (a',a,b,c,e',e,f,g).

For fixed W_t and K_t this is a permutation: from next state recover old a,b,c,e,f,g by shifts; recover T1 from new a and old a,b,c; recover old d from new e minus T1; recover old h from the T1 equation. No assumption of SHA inversion or collision finding.

Suppose a prospective Q commutes with every individual round for every 32-bit W_t at eight chosen consecutive positions. This permits elementary source equivariance independently of future message bytes. Then Q(v) can be computed from the public C=Q(d) without Q, and without any actual qualifying evidence, as follows.

For arbitrary initial state s and target state z, there exist eight independent round words that transport s to z, and they are computable in straight-line constant work. Write a_t,e_t for the first and fifth registers AFTER round t. The target gives a_8,a_7,a_6,a_5 and e_8,e_7,e_6,e_5. For t from 8 down to 5, the identity

    e_t = a_t - T2(a_(t-1),a_(t-2),a_(t-3)) + a_(t-4)

determines

    a_(t-4) = e_t - a_t + T2(a_(t-1),a_(t-2),a_(t-3)).

Each value on the right has already been fixed. This produces the desired a_1 through a_8. Starting from s, compute forward at each round the unique word

    W_t = a_t - T2(a,b,c) - h - Sigma1(e) - Ch(e,f,g) - K_t.

The round gives exactly the desired a_t. By shifts the last four a values give z's first four registers. The backwards equations ensure the last four e values give its remaining four registers. Consequently the resulting public composition T maps s to z exactly.

Apply with s=d and z=v. Since Q commutes with each of these rounds, T(C)=T(Q(d))=Q(T(d))=Q(v)=K. The public attacker evaluates eight rounds on C and unwraps D. This does not use a valid SHA message schedule, a source witness, a source hash collision/preimage, hidden state, a native forgery, or a quantum query. The lack of a valid message schedule is precisely the authorization defect of the *round-equivariance candidate*, not a consensus defect. In particular the attack must NOT be described as an eight-round attack on standard SHA-256 compression, or as producing an admissible BTC/SYS witness.

For a Q claimed to commute only with complete 64-round P_m for valid message expansions, the above attack is inconclusive. The attack requires the eight round-level commutation identities, not just the complete-message identity. Do not treat independent W_t as a valid schedule. This is the new concrete diagnostic beyond the older normal-form iteration and independent-coordinate attacks. No fixture scaling is warranted.

## 3. Repair attempt: full-schedule-only correlation at one point

To escape the preceding attack, require equivariance solely at the designated source endpoints and solely for full scheduled messages satisfying the original relation. This replaces generic local commutation by a constraint on a second input/output pair, without publishing transformed local transitions or a secret evaluator:

    choose K,C such that for every valid m with P_m(v)=d,
    P_m(K)=C.

If there are multiple such messages, K must lie in the simultaneous equalizer of their permutations (for any representative m0, K is fixed by every P_m0^(-1) P_m). v is a known solution, with image d, but using it gives a public wrapping key. Build is not given m0 or the future source messages. It must efficiently sample a *hidden* second pair (K,C) in this equalizer without witnesses; opening only on full ORIGINAL certificates and proof against arbitrary recovery are additional obligations.

Try a generic hash-keyed permutation Q over the 256-bit state as the setup randomizer, publishing only Q(d). It supplies actual polynomial Build and inverse-round Open as above, but does not enforce the required second pair. In the ideal independent uniform-permutation diagnostic, for any fixed qualifying m and distinct v,d, Q(v)=k uniform and Q(d)=c uniform among states other than k, conditional on k. If P_m(k)=k the desired equation is impossible; otherwise probability 1/(2^256-1). Even one valid m thus has negligible completeness probability in that diagnostic. This is not a theorem for actual SHA or a QROM reduction. Conditioning Q on the desired equation would require a sampler for precisely the source-dependent correlation that is missing. If v=d the suggested key and public image coincide, so that degenerate case is also unusable.

A different Q exploiting the actual expanded schedule could conceivably have a nontrivial second pair without commuting with arbitrary rounds. No such sampling algorithm is constructed. In particular correctness for one known source preimage would not imply correctness for every certificate, and no general hardness of finding another transport between lifted endpoints has been justified. A source-specific result would have to normalize all three original grounds to the second-pair equation or another compatible operation, preserving arbitrary future witness bytes. No unconditional commuting-action, trapdoor permutation, source-normalization oracle, discrete-log/lattice fallback or independent puzzle is assumed. Do not rerun with other round counts or generic Feistel randomizers. The substantive handoff is to seek a second-pair sampler coupled to a COMPLETE authenticated source computation and legal schedules, with joint simulation of the actual public representation; local round equivariance is not a safe route.

## 4. Executed local check (restricted regression only)

Exact CPython source sha256: f50b79d22a01bf3204857841b8d037b8d81ace989e81c9f9776bfda054c4cd8d. Run as a standalone file sha_round_transport.py. The checker corroborates the algebraic identity for arbitrary input and output states, not a 64-round hash, a valid schedule, an ORIGINAL certificate, or a security proof. No native signature, full source verifier, or agent invoked.

```python
"""Check exact SHA-256 round-word steering; NOT a valid message schedule."""
import random
M=(1<<32)-1

def ror(x,n): return ((x>>n)|(x<<(32-n)))&M
def s0(x): return ror(x,2)^ror(x,13)^ror(x,22)
def s1(x): return ror(x,6)^ror(x,11)^ror(x,25)
def ch(e,f,g): return (e&f)^((~e)&g)
def maj(a,b,c): return (a&b)^(a&c)^(b&c)
def t2(a,b,c): return (s0(a)+maj(a,b,c))&M

def step(v,k,w):
    a,b,c,d,e,f,g,h=v
    t=(h+s1(e)+ch(e,f,g)+k+w)&M
    return ((t+t2(a,b,c))&M,a,b,c,(d+t)&M,e,f,g)

def steer(v,target,ks):
    assert len(ks)==8
    # At t=8 the first register contains a_8, etc.; the fifth e_8.
    A={8:target[0],7:target[1],6:target[2],5:target[3]}
    E={8:target[4],7:target[5],6:target[6],5:target[7]}
    for t in range(8,4,-1):
        A[t-4]=(E[t]-A[t]+t2(A[t-1],A[t-2],A[t-3]))&M
    words=[]
    state=v
    for t,k in enumerate(ks,1):
        a,b,c,d,e,f,g,h=state
        w=(A[t]-t2(a,b,c)-h-s1(e)-ch(e,f,g)-k)&M
        words.append(w)
        state=step(state,k,w)
    assert state==target
    return words

def run():
    rng=random.Random(20261208)
    rs=lambda: tuple(rng.getrandbits(32) for _ in range(8))
    edge=[(0,)*8,(M,)*8,tuple(1<<(4*i) for i in range(8))]
    ks=(0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5)
    trials=[(a,b,ks) for a in edge for b in edge]+[(rs(),rs(),rs()) for _ in range(32)]
    for v,target,k in trials:
        w=steer(v,target,k)
        z=v
        for ki,wi in zip(k,w): z=step(z,ki,wi)
        assert z==target
    print(f'{len(trials)} exact steering checks passed; independent round words, NOT SHA-256 full compression or source witnesses.')

if __name__=='__main__': run()
```

Captured stdout:
```
41 exact steering checks passed; independent round words, NOT SHA-256 full compression or source witnesses.
```

## 5. Preserved scope

All three independently sufficient original grounds remain: relevant same-anchor strictly greater exact BTC work, finite authenticated missing/invalid burn authorization, qualified Syscoin history inconsistency/tag fault at actual LC depth. No greater SYS work, extra notary, canonical witness, retained source secret, online issuer, lattice/DL, independent puzzle, new opcode or on-chain source verifier. R316 coverage-only; R225 explicit slot-global veto versus activation-bound native message. Preserve complete carrier/tag typing, actual source ancestry and claim-prefix/window/replay/graph binding, all-contribution opening, one-honest erased N-of-N distinct from initiation and challengers, malicious setup/abort and pre-funding correctness/DA, network assumptions, arbitrary auxiliary input, retained source coins, native VK/message and context correlations, sibling capsules/selective openings, exact recovery versus same-message accepted native forgery, and full-public QPT security. No actual simulator or source-dependent common-value sampler exists in this candidate. No qualifying notification, ordinary PR comment, deployment claim or production change.
