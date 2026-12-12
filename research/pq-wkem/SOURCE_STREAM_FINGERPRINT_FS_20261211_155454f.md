# Read-once source occurrence compiler with transcript-derived fingerprint — 2026-12-11

NONQUALIFYING construction/repair iteration. PR #1 of syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 155454f7a03e811517753e6b32d8e7b92c6c7693. Read PR metadata, last substantive comments (through R225), head commit filename, exact head SOURCE_CONDITIONAL_2SAT_BACKDOOR_20261211_2fa92df.md (blob 31663dc321241d36f2083f9f70bee782565fb97b). No external web, Core source claim, other repo, whole PR diff, agents, or native signature test.

## Selection and actual attempted release construction

Missing operation: turn every qualifying ORIGINAL certificate into the same precommitted native capability, with global source consistency enforced inside the public release path. R289's incompatible local-label splice and the immediate predecessor's monotone 2-SAT pooling attack motivate a different mathematical change: use a read-once stream of local verifier occurrence records with a globally accumulated fingerprint; encrypt each transition under the entire current state label instead of using independently reusable local witness labels. The repair under investigation is compression of this global state using a small field, including a transcript-derived rather than predetermined fingerprint challenge. Do not build another explicit exponential complete-state graph. The compressed state, not a new secret-pad basis, is the proposed operation.

Fix the exact ORIGINAL statement x and its bounded deterministic verifier V_x, with unchanged three OR grounds. A Boolean gate trace has local constraints on constant-size tuples of occurrence records. A genuine w determines a canonical stream T with each local predicate satisfied, input/acceptance pins satisfied, and all copies of each wire equal. Conversely, consistency plus local acceptance gives a genuine trace of V_x (conditional on correct actual verifier and canonicalization). Enumerate pairwise equalities comparing a designated occurrence to every other occurrence of that wire; number them j=0,...,m-1. Let d_j in {0,1} be the XOR difference. A one-pass checker can add each occurrence's contribution c^j b into a single accumulator over GF(2^k), so the terminal value is F_c(T)=sum_j d_j c^j. Each occurrence contribution is publicly predetermined by the wire-equality index and c. It is zero for every genuine stream for every c. Local predicates are checked before transitioning from a row; pins and source context remain part of the verifier, not optional checks after release.

Explicit proposed Build for the predetermined-challenge version (polynomial when q=2^k is polynomial in input length): choose independent lambda-bit labels L_{i,c,s} for stream layer i, challenge c and accumulator state s in GF(q), and one pad r. For each locally admissible row a at i, set s'=s+f_{i,c}(a). Publish D_{i,c,s,a}=L_{i+1,c,s'} XOR H_label(ctx,i,c,s,a,L_{i,c,s}), using separate hash domains and a lambda-bit output. Publish the starting labels L_{0,c,0} and final masks E_c=r XOR H_final(ctx,c,L_{last,c,0}). Mask the identical frozen sigma using H_payload(ctx,r). Serialize the full tables, context, native VK/message and masked payload. Open derives the canonical rows from original w, uses its selected c, iterates the label transitions, and recovers r from E_c when terminal state is zero. Every genuine stream recovers exactly the same r. Incorrect local rows have no transition. An honest path cannot change the accumulator silently; unlike independent local labels, transition keys include the full compressed state. No secret evaluator is used. Table cost O(number of rows times q^2) if all c are included, or O(number of rows times q) for one c. This is an algorithmic specification, not a claim that these tables implement the actual Bitcoin/Syscoin verifier or an executed full capsule.

The initial public-c version permits adaptive false streams. Attempted repair: derive c=H_FS(ctx,T) truncated to k bits, rather than let the evaluator select c freely. For the serialized release this requires enforcing c=H_FS(ctx,T) in the key path, not merely checking it in honest code. A conventional full SHA streaming state does not fit q-sized explicit states, and treating it as an external oracle would not be a construction. Even granting a perfect enforcement of that equality for the next analysis, the compressed relation itself fails. Thus there is no point in implementing that missing FS enforcement layer for these parameters.

## Concrete adaptive false-stream attack, including the FS repair

Consider a false Boolean circuit trace relation containing one wire x0 pinned to 0 at one occurrence and 1 at another, plus N other wires each with a locally allowed pair of Boolean occurrences. Each other pair may have its first occurrence 0 and its second b_i; all 2^N such streams are locally admissible. These auxiliary wires are actual separate local record fields, not an arbitrary appended nonce. The original global relation is false because d0=1 regardless of the other wire choices. Let d_i=b_i for i=1,...,N. This is a counterexample to the proposed generic trace compression, NOT an instantiated authentic BTC/SYS source proof or a claim that the actual LC has such a flaw.

At the nonzero challenge c=1, F_1(T)=1 XOR b_1 XOR ... XOR b_N. Exactly 2^(N-1) distinct locally admissible streams have odd parity and zero terminal fingerprint, and none is globally consistent. Enumerate any polynomial number M of those streams, compute H_FS(ctx,T) and accept the first whose truncated challenge equals 1. In a random oracle, for distinct typed streams, these outputs are independent uniform k-bit values, so success is exactly 1-(1-1/q)^M. For M=ceil(q ln(1/epsilon)), failure <=epsilon provided sufficiently many distinct streams. When q is polynomial, this is a classical PPT attack (hence QPT as well). It does not require a collision in full SHA, a preimage of a full hash, internal adversary state, or an original witness. A small public field challenge fixed via FS is not a cryptographic consistency binding. The same attack works if c=1 is one of the published challenge states and the exact FS equality is perfectly enforced. If equality is not enforced in release, the attack is even simpler: choose c=1 directly.

For this false instance, the compressed state graph has an admissible path to the release state, so the actual full-public transition algorithm recovers r and sigma using its tables. The attack defeats the relation before any joint label simulation; it needs no assumption about the security of those labels. The attack is a classical direct path, not R289 label switching. No source claim or cryptographic break is inferred for the original protocol.

At k=128 or greater, the explicit accumulator-state table has at least 2^128 entries per layer (and more if it incorporates all c); this is not practical. Separate small-field capsules fail to enforce that the same stream traverses every graph; combining independently selected accepted streams would reintroduce the known incompatible-witness problem. A combined product state restores the large state cost. A hash commitment to the stream used across all passes needs cryptographic enforcement within the release path; a public metadata check after recovery does not meet the requirement. These are rejection criteria, not new candidates for larger toy fixtures.

## Remaining constructive equation

To retain this direction one would need a serialized polynomial-size transition compiler that supports an exponentially large, cryptographically consistent accumulator state, without exposing independent state labels or an evaluator that can be run on an arbitrary fabricated state. More precisely, for a global state S including the source consistency binding, build a public token tau_{i,a} independent of unknown future S such that an existing authentic state label L_i(S) and the actual admissible row a derive L_{i+1}(U(S,a)), while any unauthorized successful terminal recovery gives one globally consistent ORIGINAL trace or an independent justified hash/native break. The token must be jointly simulatable with all public state initialization, checking keys, related capsules, and retained source coins. No such token or simulator was obtained. Merely replacing the accumulator by a large hash and assuming this token is the missing operation, not a solution. Do not repeat the small-field, FS, separate-pass, independent-label or full-state-table variants without a new mathematical change.

## Executed bounded checker (Python 3 standard library)

Actual container execution, SHA256 only for the transcript challenge. Synthetic locally admissible records, not the actual verifier, native signatures, or full graph/capsule. A general small-field DP for the prefix subset, then suffix enumeration, produces distinct zero-syndrome records for a chosen c. Exact script:

```python
import hashlib, math
# FALSE relation: same Boolean x0 is pinned to 0 and 1. Remaining
# variables have two separately recorded unconstrained Boolean occurrences.
# d0=1; d_i = XOR of two occurrences (one pinned to 0 in this fixture).
# Global consistency would require all d_i=0. Fingerprint is polynomial eval
# in GF(2^k) with c as challenge; FS picks c from SHA256 of exact record.
# k=8, polynomial x^8+x^4+x^3+x+1; zero c cannot cancel d0.
K=8; Q=1<<K; MOD=0x11b; N=24

def mul(a,b):
    r=0
    while b:
        if b&1:r^=a
        b>>=1;a<<=1
        if a&Q:a^=MOD
    return r

def coeffs(c):
    p=1; out=[]
    for _ in range(N):
        p=mul(p,c);out.append(p)
    return out

def fp(c,mask):
    r=1
    for i,p in enumerate(coeffs(c)):
        if mask>>i&1:r^=p
    return r

def candidates(c):
    # DP finds one subset for each attainable syndrome; suffix choices
    # provide distinct actual occurrence streams, not an extra nonce.
    a=coeffs(c); d={0:0}
    for i,p in enumerate(a[:K]):
        for s,m in list(d.items()):d.setdefault(s^p,m|(1<<i))
    for tail in range(1<<(N-K)):
        s=1
        for j,p in enumerate(a[K:]):
            if tail>>j&1:s^=p
        if s in d:yield d[s]|(tail<<K)

def fs(mask):
    # Exact stream: [0,1] for x0, then [0,b] for each of N variables.
    record=bytes([0,1]+[b for i in range(N) for b in (0,(mask>>i)&1)])
    return hashlib.sha256(b'PQWKEM/stream-fingerprint/v1\0'+record).digest()[0]

# c=1 gives all coefficients 1, hence all odd parity masks pass.
# Holding challenge c fixed and finding FS fixed points is enough.
c=1; tested=0
for m in candidates(c):
    assert fp(c,m)==0
    tested+=1
    if fs(m)==c:
        print('k',K,'q',Q,'N',N,'challenge',c,'queries',tested,'mask',hex(m),'fingerprint',fp(c,m),'FS',fs(m),'original_consistent',False)
        break
else:raise AssertionError('no FS fixed point in enumerated records')
# Exact count for c=1: half of all N-bit masks, all have d0=1.
print('passing_local_streams_for_c1',1<<(N-1),'original_witnesses',0)
```

Captured output:

```
k 8 q 256 N 24 challenge 1 queries 236 mask 0xeb01 fingerprint 0 FS 1 original_consistent False
passing_local_streams_for_c1 8388608 original_witnesses 0
```

The SHA fixture is illustrative, not proof of a concrete SHA security property. The probability law above is explicitly random-oracle reasoning. No quantum lifting, label QROM simulation, hard-TRUE extraction, malicious setup, native endpoint, or practical original-source Build/Open is claimed.

## Preservation and scope

No qualifying notification or ordinary PR comment. R316/R225 corrections unchanged. Start head reread before create; unique path absent (404). Contents create has no expected-head CAS; nonoverwriting unique path only, verify readback and parent if available. No other files or production changes.
