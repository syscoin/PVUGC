# Global Beaver-view completion with original-input consistency — 2026-12-15

NONQUALIFYING research continuation. Actual start PR syscoin/PVUGC#1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 54cb82ea4ac71ba10657ed0b0556086ce861b4f0. Read exact head note GLOBAL_SUBSTITUTION_BOUNDARY_20261215_c4c3ad1.md (blob b1e6110f83ff4cbce1ae2f68425005be5c6c2d85), R327 blob ab7602bfc54403bf68294034557206f62d69a5dc and recent substantive PR comments including R225. No external search, new Core claims, real source validation, agents or native signatures.

## Selection

Missing original operation: before unknown future original certificate w exists, serialize a public conditional disclosure of one fixed cancel capability, with public Build using x_W and capability only, and an actual joint simulator/reduction. Reject another S5 boundary association, low-degree mask, or independently issued local label variant. Instead attempt a witness-completed globally consistent secret-sharing transcript. This uses a **single actual witness input** to determine all hidden multiplication triples and wire shares by forward evaluation, rather than composing independently available intermediate garbled labels (R289 splice), and does not expose the grammar-dependent relative interval masks of the immediate predecessor. This is a change of mechanism, not a claim to have defeated all prior attacks. The verifier is modeled as a public Boolean circuit V(x_W,w) with XOR and AND; no source simplification or changed maturity policy is authorized.

## Serialized candidate and exact partial simulator

Work over F2. Three additive shares of every wire; shares 0 and 1 are public, share 2 reconstructed from the witness. At Build, for every input sample independent uniform public shares u0,u1 (for statement bits one may instead fix their actual sum with a corresponding hidden share). For each AND gate with operands x,y, publish independently uniform d,e,a0,a1,b0,b1,c0,c1. All XOR gates are sharewise. At an AND, set for i=0,1:
    z_i = c_i + d b_i + e a_i + [i=0] d e.
These open-party wires are computable without knowing w, in topological order. For a given actual witness and full already evaluated x,y, reconstruct:
    a=x+d, b=y+e, a2=a+a0+a1, b2=b+b0+b1, c2=ab+c0+c1;
    z2=c2+d b2+e a2.
Then sum_i z_i=ab+db+ea+de=(a+d)(b+e)=xy. The same complete trace supplies all operand values. No need for a precomputed table over witnesses, private evaluator, or source retention. Serialized partial view is O(number of input wires + AND gates); completion is ordinary classical PPT. This observation concerns a generic Boolean computation, not deployment or an implementation of the actual original verifier.

Distribution for each *fixed* w: real preprocessing samples independent a,b uniform, then independent first two shares of a,b,c=ab, and defines the remaining shares. Since x,y are already determined by w and the public statement, (d,e)=(x+a,y+b) is uniform independent of the two public triple shares. By conditioning in topological order, the entire partial public view sampled by Build has exactly the real open-party distribution for every w. Completion produces exactly the corresponding conditioned hidden view. Thus the open-party transcript alone has an exact witness-independent simulator, including coherent queries to a deterministic function of that transcript in an ideal model. This is NOT a capsule simulator: it says nothing about a wrapped key or correlated native VK. It does not invoke a classical-to-quantum extraction argument.

## Attempted extraction and two repairs

Candidate A: take target hidden final accept share kbit=1+out0+out1 and derive K=H(domain,context,kbit); put D=S xor K in the serialized capsule (extend XOF to S length). Open derives hidden out2 by completing the whole transcript on w and uses H of that bit. Every qualifying witness yields same S by output conservation, but that very conservation makes K public to anyone, including FALSE instances. This is full-public unauthorized recovery, without an oracle query on a single witness, no need for incompatible labels, and no preimage break. Repeating independent views and concatenating kbits cannot repair it because all are publicly determined. Hiding the public final shares by merely hashing them blocks the specified Open as well unless a separate release primitive is implemented.

Candidate B: hash the entire reconstructed hidden Beaver triple tape instead, hoping to retain nonlinear full-input dependence. It avoids the public final-share formula but loses same-capability correctness. For each gate, hidden a2=x+d+a0+a1 and b2=y+e+b0+b1. Consequently the hidden tape contains an invertible encoding (given the public view) of the entire ordered vector of nonlinear gate operands. If two qualifying witnesses disagree on even one such operand then their hidden tapes differ. In a hash random-oracle model the two tape-derived pads match with probability 2^-lambda for distinct fixed tapes; for concrete SHA the test below only establishes observed inequality, not a reduction to collision resistance for arbitrary correlated setups. The builder cannot enumerate or learn all future completions; even granting it one satisfying witness does not supply every-witness correctness. This failure applies independently of whether the actual original verifier has some witness-invariant operands; no proof of their existence or usefulness is claimed. Restricting the tape to publicly known operands restores the public-only attack. In particular these are not independent random labels whose distribution can be swapped into R303.

Rejected before additional implementation: secret additive low-degree projection of the tape on arbitrary trace coordinates (the R327 premise applies when raw invalid-point evaluations and low degree are retained); public nonlinear hash of the same final share; new rounds of the same public output-sharing scheme. A genuine next equation would be an actual serialized, jointly simulated nonlinear transfer T_C(t(w)) yielding one chosen high-entropy K for every authentic original w, where T_C cannot be evaluated on a publicly fabricated completion of the accept output. T_C is missing, not an assumption proposed as a solution. The full-public key/path must depend on source authentication, not only on an honest if-check. Do not repeat this family by changing share count or field.

## Local reproducibility

Python 3 standard library, deterministic Random fixture seeds, SHA256 for the illustrative pad, JSON round-trip for the public view. No native signature or source evidence. The toy OR of two conjunctions is a test of multi-witness correctness, NOT a replacement for the three original grounds. Eight tapes: public-only recovery each time; each of seven valid inputs has distinct hidden triple tape, and the overgenerous one-witness tape-hash wrapper opens on exactly one. The program was executed twice locally, the second stdout compared byte-for-byte with the first. Exact checker SHA256 06140a876b9192e0296d6f8c8e3f9a930c9dfd6b4d1697fd04c920c38114aa54; stdout SHA256 de411442be3e60b28a2857cac39b1ae5e9d3d5b55799fd3836a999a3bedb2765.

```python
import hashlib, json, random

# Three-party F2 Beaver completion. Public parties 0,1; hidden party 2.
# The only nonlinear gates are (w0&w1), (w2&w3), and their conjunction.
GATES = [(0, 1), (2, 3), (4, 5)]

def build(seed):
    r = random.Random(seed)  # reproducible fixture only
    bit = lambda: r.getrandbits(1)
    return {'inputs': [[bit() for _ in range(4)] for _ in range(2)],
            'gates': [[bit() for _ in range(8)] for _ in GATES]}

def eval_open(C):
    s = [v[:] for v in C['inputs']]
    for a, b, row in zip([x for x,y in GATES], [y for x,y in GATES], C['gates']):
        d,e,a0,a1,b0,b1,c0,c1 = row
        s[0].append(c0 ^ (d & b0) ^ (e & a0) ^ (d & e))
        s[1].append(c1 ^ (d & b1) ^ (e & a1))
    return s

def complete(C, w):
    s = eval_open(C)
    h = [w[j] ^ s[0][j] ^ s[1][j] for j in range(4)]
    tape = []
    for (i,j), row in zip(GATES,C['gates']):
        d,e,a0,a1,b0,b1,c0,c1 = row
        x,y = s[0][i]^s[1][i]^h[i], s[0][j]^s[1][j]^h[j]
        a,b = x^d,y^e
        a2,b2,c2 = a^a0^a1, b^b0^b1, (a&b)^c0^c1
        # Check triple and opening consistency with the two public views.
        assert (a0^a1^a2)&(b0^b1^b2) == c0^c1^c2
        assert d == (s[0][i]^a0)^(s[1][i]^a1)^(h[i]^a2)
        assert e == (s[0][j]^b0)^(s[1][j]^b1)^(h[j]^b2)
        h.append(c2^(d&b2)^(e&a2))
        assert s[0][len(h)-1]^s[1][len(h)-1]^h[-1] == x&y
        tape.extend([a2,b2,c2])
    return h[4]^h[5]^h[6], bytes(tape)

def public_target(C):
    p = eval_open(C)
    return 1 ^ p[0][4]^p[0][5]^p[0][6]^p[1][4]^p[1][5]^p[1][6]

def H(domain, context, data):
    return hashlib.sha256(domain+b'\0'+context+b'\0'+data).digest()

def xor(a,b): return bytes(x^y for x,y in zip(a,b))

def run():
    result=[]
    for seed in range(8):
        C=json.loads(json.dumps(build(seed))) # serialized capsule component
        ctx=seed.to_bytes(4,'big')
        secret=H(b'fixture secret',ctx,b'not a native signature')
        k=H(b'output share',ctx,bytes([public_target(C)]))
        ct=xor(secret,k)
        # Arbitrary recovery uses only public data, no completion or witness.
        recovered=xor(ct,H(b'output share',ctx,bytes([public_target(C)])))
        assert recovered==secret
        valid=[]; all_tapes=set()
        for n in range(16):
            w=[(n>>i)&1 for i in range(4)]
            y,t=complete(C,w)
            ok=(w[0]&w[1])|(w[2]&w[3])
            assert (y==public_target(C))==bool(ok)
            all_tapes.add(t)
            if ok:
                assert xor(ct,H(b'output share',ctx,bytes([y])))==secret
                valid.append(t)
        # Overgenerous repair: let Build know one satisfying completion.
        # Not available to actual original-source Build; tests completeness.
        ct2=xor(secret,H(b'hidden tape',ctx,valid[0]))
        matches=sum(xor(ct2,H(b'hidden tape',ctx,t))==secret for t in valid)
        assert matches==1 and len(set(valid))==7 and len(all_tapes)==16
        result.append({'seed':seed,'valid_witnesses':len(valid),'public_only_recovery':True,
                       'distinct_hidden_tapes_all_inputs':len(all_tapes),
                       'distinct_hidden_tapes_valid':len(set(valid)),
                       'tape_hash_repair_valid_openings':matches})
    print(json.dumps(result,separators=(',',':')))

if __name__=='__main__': run()
```

Captured stdout (one line plus newline):
```json
[{"seed":0,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":1,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":2,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":3,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":4,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":5,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":6,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1},{"seed":7,"valid_witnesses":7,"public_only_recovery":true,"distinct_hidden_tapes_all_inputs":16,"distinct_hidden_tapes_valid":7,"tape_hash_repair_valid_openings":1}]
```

No qualifying advance. No PR comment. All original OR grounds, relevance/ancestry/maturity and exact native endpoint requirements remain intact, including R316 and R225 corrections. No claim that ordinary Beaver preprocessing, hash functions or actual source consensus are broken. No production changes or activation. Fresh metadata confirmed unchanged head and this exact path returned 404. Prior head commit metadata exposed only filename, not tree/parents; use additive contents API with no overwrite or force, not expected-head atomic; exact readback and compare required.
