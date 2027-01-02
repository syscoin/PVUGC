# Local-equivalence random-walk compiler — 2026-12-14

Research only, nonqualifying. Start syscoin/PVUGC PR #1, bd48495b1527382e390159b5b6c948e41166e94f, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion R176/R177/R225, exact head REVERSE_GARBLING_SEMANTIC_MAP_PREFLIGHT_20261214_766cfaf.md blob b49b32c25d91498bd3bff1fb065edf2fd2b90405, R327 note blob ab7602bfc54403bf68294034557206f62d69a5dc, and exact-head earlier named preflights (transcript challenge exchange, local proof shares, full-index cyclic masks, source chaining, residual-state, source conditional collision, authenticated MPC, source orbit). R289/R303 and corrected R316 from supplied handoff. No external research, archive-wide novelty assertion or new Core source claims.

## Selection and actual bounded compiler attempt

The exact missing source operation is a serialized public program whose output supplies a setup-selected hidden bit of a common cancellation pad from ANY whole original witness, but whose entire program description does not disclose the bit without qualifying evidence. Try randomizing equivalent transparent Boolean programs, rather than hiding gate labels, giving a raw private-coefficient evaluator, or assuming a secret evaluation service. Mathematical change relative to R289: no transferable wire labels at all, and every accepted transformation preserves the whole function on all inputs, with no independent selection of local input encodings. Relative to R327: invalid-trace evaluations of the actual program give zero, not a low-degree family of raw pad values. We attempt to hide the bit in the *description distribution*, not assume that functional equality implies indistinguishability. Nonlinear Boolean gates are included. A construction preserving all possible implementations of opaque hash calls is not selected: evaluating with substituted hash outputs could bypass source authentication where a fabricated oracle-relative trace is admitted. Instead the intended source compiler hardwires x and inlines the full original verification, including concrete hash bit gates. No actual source circuit compiler is implemented here.

Let R_x(w) be a supplied bounded Boolean circuit over canonical original certificate bits, with the exact full original relation unchanged (three independent sufficient grounds: qualified greater exact cumulative BTC work; finite authenticated missing/invalid burn refutation; qualified Syscoin inconsistency/tag fault at actual LC maturity, all source authentication, claim/relevance/anchors/window/reset/deadline and graph/native binding). Build chooses uniform ell-bit K. For each K bit b, construct a gate-level program P_b(w)=R_x(w) AND b, using an appended gate of truth table 0 or projection of the first input. Each program is serialized with a fixed number N of two-input gates, topological order, two earlier fan-in indices and a 4-bit truth table per gate. Unused gates permitted. Publish all randomized program descriptions and Z=s XOR XOF(wrap,context,K), where s is the exact frozen safe native capability. Open evaluates each program on a whole original w and uses the resulting bit vector to unwrap Z. Every accepted program rewrite preserves P_b. Thus for every valid original w, Open recovers the same K and s, conditional on supplying the real full verifier circuit. For invalid w the unmodified evaluator gives the zero vector; this is not a security proof because the program can be inspected or edited. No replacement of original evidence by a public proof or an online authority.

Explicit walk: choose k distinct gate positions uniformly (arbitrary nonadjacent positions allowed), with a probability-1/2 lazy self-loop. Propose resampling all gate descriptions at those positions uniformly from their valid fan-ins and truth tables. Keep all other gates unchanged. Compute the union of old/new incoming patch wires from outside, and the set of outgoing patch wires read outside or designated as final output. Enumerate every Boolean valuation on the incoming patch wires (at most 4k) and accept only if old/new outgoing values agree. For fixed k or k=O(log lambda) the verification is polynomial in the circuit length and security parameter. Noncontiguous patches are sound: any exported wire depends only on earlier boundary inputs; induction over the global topological order gives equality even if outside gates occur between patch gates. The patch proposal is symmetric (for fixed positions each replacement has the same probability); the equivalence test is symmetric since the input union and unchanged outside references are symmetric. With ideal independent uniform coins the lazy transition matrix is symmetric and the uniform distribution on each connected component is stationary. The executed code uses SHA-256 seeded bounded sampling for reproducibility and SHAKE wrapping; no proof for that concrete seeded distribution or programmable SHA is claimed. The research harness returns K and diagnostic counts privately, not as fields in the capsule.

## Simulator attempt and actual missing proof

On a false x, P_0 and P_1 compute the same zero function. A sufficient ingredient for hiding key bits from the public programs would be a proof that both starts belong to a common component and the walk in polynomial T steps approaches the same stationary distribution. For each bit, support intersection after T steps implies an explicit bounded local equivalence proof of length at most 2T between the two starts (concatenate paths, reversing one). No polynomial proof-length, connectedness within the fixed gate budget, or mixing bound has been constructed. An efficient deterministic canonicalizer returning equal descriptions for all equivalent P_0,P_1 and preserving function would itself decide the supported source satisfiability problem by equality, so a deterministic syntactic normalizer cannot simply be assumed. This is not a generic complexity impossibility statement, and randomized mixing does not automatically give such a decision algorithm. The stationary measure is not an algorithm for sampling it without a mixing proof.

Even granting a bit-independent false distribution, a joint simulator also needs the wrap pseudorandomness conditioned on all descriptions, native VK/message, exact context, source/setup coin retention, nonuniform auxiliary input, related capsules and selective openings. For hard-TRUE, arbitrary recovery by inspecting programs need not correspond to running them on a qualifying input. Functional correctness plus false mixing does NOT prove recovery/accepted native forgery implies an actual original certificate or independent QPT hash/native break. No query-log, representation, same-message uniqueness or classical rewind assumption. Do not call this iO or assume it as a hash-only foundation.

## Concrete public cut-intervention attack

Let g denote the penultimate gate (the original R output) and o the last appended gate. A public attacker evaluates each released program after forcing the value at the fixed wire g to 1, on an arbitrary input. If NO accepted patch ever includes both g and o, this modified program's output is exactly the original bit b, independent of the supplied input. Proof: initially this holds. A patch excluding g preserves function even in the intervened circuit because equivalence was checked on all boundary valuations, including arbitrary values of g when it is an incoming wire. For a patch including g but not o, all other patch gates precede g and cannot depend on it; their exported values retain their functions, while the modified evaluator overrides g regardless of its new gate description. The unchanged outside gates preserve the modified function by topological induction. Only a patch containing both g and o can invalidate this invariant. This is an attack using the actual serialized code, not a supplied internal adversary representation or a raw polynomial evaluator.

A uniformly chosen k-set of N gates includes both with probability k(k-1)/(N(N-1)); the lazy probability makes this k(k-1)/(2N(N-1)) per step. Union bound over ell circuits and T steps: in the independent uniform proposal model the attacker recovers every bit and hence exact s with probability at least max(0,1-ell*T*k(k-1)/(2N(N-1))). Acceptance can only reduce the chance of breaking the invariant. No source evidence, hash collision or native forgery is needed. This attack does not require knowing which joint patches occurred or obtaining coins. It is exact for k=1 at any T (even the concrete seeded sampler), where the final effective truth table is constant iff b=0. For larger k, the probability statement concerns the ideal independent proposal model, not a proved distribution of concrete SHA coins; it is significant in the large-source-circuit, small-patch and modest-walk-budget regime, not an impossibility for arbitrary polynomial schedules. We have no claim of actual recovery on a real source capsule.

A scheduler forcing the last pair into a patch could defeat that sufficient no-joint-patch event. It does not establish common-component mixing, prevent moving a cut into the upstream source circuit, or supply the hard-TRUE extraction. This is not a surviving repair. Do not spend more runs varying walk length, patch size, coin seed or selection frequency. A further attempt would need a genuinely different, explicit source-dependent description-coupling algorithm and its joint simulator/extractor, not an assumed global semantic equivalence sampler. The new candidate is transparent executable programs, rather than the previous reverse-garbling hidden-orientation interface; the above cut test rules out the specified inexpensive rewrite schedule even if no label-splice interface exists.

## Executed checker (generic Boolean smoke fixture only)

CPython standard library, local execution; no Bitcoin/Syscoin verification or native signature. The fixture has two different satisfying inputs and is not an easier relation offered as the original solution. The 32-bit fixture key is not a security parameter. The k=1 regression is a direct last-gate inspection, not a claim of a k=2 security test. The default Build key length is 256 bits. Exact executed source follows. Local source SHA256 12697b10a750c3cc6ad3df09c7e2d9401e4fc7a902c94df2665225c1c040441c, output SHA256 2456f7d9c29f676a3a4155a6573691a59e50ae3579482cc703843f9650b9503d.

```python
"""Research preflight only; public circuit rewriter, NOT a secure WKEM.
Generic bounded Boolean circuit input; does not implement Bitcoin/Syscoin admission.
"""
import hashlib, json, itertools

class Coins:
    def __init__(self, seed): self.seed, self.counter = seed, 0
    def below(self, n):
        assert 1 <= n <= 2**256
        # Exact rejection under uniform hash blocks; cap gives strict bounded runtime.
        lim = (2**256 // n) * n
        for _ in range(32):
            v = int.from_bytes(hashlib.sha256(b'rewrite-coins-v1'+self.seed+self.counter.to_bytes(16,'big')).digest(),'big')
            self.counter += 1
            if v < lim: return v % n
        raise RuntimeError('sampling cap')

def bit(t,a,b): return (t >> (2*a+b)) & 1

def evaluate(n, gates, w):
    if len(w)!=n or any(v not in (0,1) for v in w): raise ValueError('input')
    a=list(w)
    for i,j,t in gates:
        if not (0<=i<len(a) and 0<=j<len(a) and 0<=t<16): raise ValueError('gate')
        a.append(bit(t,a[i],a[j]))
    return a[-1]

def boundary(n,gates,new,inds):
    inside={n+i for i in inds}
    inputs=sorted({j for g in (gates,new) for i in inds for j in g[i][:2] if j not in inside})
    outputs=sorted({j for i,g in enumerate(gates) if i not in inds for j in g[:2] if j in inside} | ({n+len(gates)-1} & inside))
    return inputs,outputs

def block_value(n,g,inds,inputs,v,outputs):
    a=dict(zip(inputs,v))
    for i in sorted(inds):
        j,k,t=g[i]
        a[n+i]=bit(t,a[j],a[k])
    return tuple(a[i] for i in outputs)

def equivalent_patch(n,g,h,inds):
    inputs,outputs=boundary(n,g,h,inds)
    return all(block_value(n,g,inds,inputs,v,outputs)==block_value(n,h,inds,inputs,v,outputs)
               for v in itertools.product((0,1),repeat=len(inputs)))

def walk(n,gates,coins,steps,k):
    # Arbitrary distinct positions, including nonadjacent ones; k is fixed.
    g=list(gates)
    assert 1<=k<=len(g) and n>=1
    accepted=0
    for _ in range(steps):
        if coins.below(2)==0: continue # explicit laziness
        pool=list(range(len(g)))
        inds=sorted(pool.pop(coins.below(len(pool))) for _ in range(k))
        h=list(g)
        for i in inds:
            h[i]=(coins.below(n+i),coins.below(n+i),coins.below(16))
        if equivalent_patch(n,g,h,inds):
            g=h; accepted+=1
    return g,accepted

def wrap(ctx,key,s):
    pad=hashlib.shake_256(b'rewrite-wrap-v1'+len(ctx).to_bytes(8,'big')+ctx+key).digest(len(s))
    return bytes(a^b for a,b in zip(s,pad))

def build(n,R,ctx,s,seed,steps,k=2,key_bytes=32):
    # For research reproducibility seed is explicit; production coins would be private.
    # Context is an opaque canonical byte string supplied by a qualified source compiler.
    coins=Coins(seed)
    key=bytes(coins.below(256) for _ in range(key_bytes))
    c=[]; stats=[]; out=n+len(R)-1
    for byte in key:
        for b in range(8):
            # truth table 0 or projection of first input (1100)
            g,a=walk(n,list(R)+[(out,out,12 if (byte>>b)&1 else 0)],coins,steps,k)
            c.append(g); stats.append(a)
    cap={'n':n,'ctx':ctx.hex(),'z':wrap(ctx,key,s).hex(),'circuits':c}
    return json.dumps(cap,separators=(',',':'),sort_keys=True).encode(),key,stats

def open_cap(c,w):
    p=json.loads(c); n=p['n']; bits=[evaluate(n,g,w) for g in p['circuits']]
    if len(bits)%8: raise ValueError('key length')
    key=bytes(sum(bits[i+b]<<b for b in range(8)) for i in range(0,len(bits),8))
    return wrap(bytes.fromhex(p['ctx']),key,bytes.fromhex(p['z']))

def public_last_gate_attack(c):
    # k=1 regression only: no adjacent gate can be absorbed by a one-gate patch.
    p=json.loads(c); bits=[]
    for g in p['circuits']:
        i,j,t=g[-1]
        vals=[bit(t,a,b) for a,b in itertools.product((0,1),repeat=2) if i!=j or a==b]
        bits.append(int(len(set(vals))>1))
    key=bytes(sum(bits[i+b]<<b for b in range(8)) for i in range(0,len(bits),8))
    return wrap(bytes.fromhex(p['ctx']),key,bytes.fromhex(p['z']))

if __name__=='__main__':
    # Arbitrary Boolean circuits for code correctness ONLY, not original-source examples.
    # R=(w0 XOR w1) AND w2, has two different witnesses.
    R=[(0,1,6),(3,2,8)]
    # Use a small fixed 32-bit key for the bounded smoke check; default is 256 bits.
    s=b'fixed example bytes; not a native signature'
    cap,key,stats=build(3,R,b'non-source fixture',s,b'A'*32,64,2,4)
    cap1,key1,stats1=build(3,R,b'non-source fixture',s,b'B'*32,64,1,4)
    p=json.loads(cap); p1=json.loads(cap1)
    for w in itertools.product((0,1),repeat=3):
        r=evaluate(3,R,w)
        expected=[((byte>>b)&1)*r for byte in key for b in range(8)]
        assert [evaluate(3,g,w) for g in p['circuits']]==expected
        if r: assert open_cap(cap,w)==s
    assert public_last_gate_attack(cap1)==s
    print(json.dumps({'fixture_only':True,'key_bits':len(key)*8,'steps_per_circuit':64,
        'k2_accepted_total':sum(stats),'k1_accepted_total':sum(stats1),
        'k2_accepted_minmax':[min(stats),max(stats)],'k2_all_witness_correct':True,
        'k1_raw_recovery':True,'k2_cap_sha256':hashlib.sha256(cap).hexdigest(),
        'k1_cap_sha256':hashlib.sha256(cap1).hexdigest()},sort_keys=True))
```

Captured stdout (exit 0):
```json
{"fixture_only": true, "k1_accepted_total": 73, "k1_cap_sha256": "26bfcdf7d4fbbf6f6ab63eae0fdb19b3b39e78a2083c9708d6fdafbe04e87d09", "k1_raw_recovery": true, "k2_accepted_minmax": [0, 13], "k2_accepted_total": 66, "k2_all_witness_correct": true, "k2_cap_sha256": "a1f45b7d1b0080a1c6dbe6b0ca1b2aab4b6ca958591a02efb97cbbfb55950c6e", "key_bits": 32, "steps_per_circuit": 64}
```

## Handoff

No practical original-source-dependent secure release, actual original source compiler/certificate, native signature, arbitrary QPT proof, malicious setup proof, or qualifying advance. All three original OR branches unchanged, R225 slot-global vs activation-specific native binding and separate N-of-N setup/erasure unchanged, large source evidence stays off chain. This candidate has a serialized functional implementation for a generic input verifier, not a secure source foundation. No ordinary PR comment. Unique path returned 404 at exact start SHA; reread actual PR head unchanged immediately before append. Append-only contents API selected because exact head commit read did not expose base tree SHA for a leased tree commit. No overwrite/force update. Verify exact content and commit comparison after append.
