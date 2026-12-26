# Witness-assisted MPC transcript completion — 2026-12-12 UTC

Nonqualifying constructive iteration. Actual syscoin/PVUGC PR #1 open, draft, unmerged; head df2f14c5e1bf7b321bad9b37e4e6afe24e8d08be on research/pq-wkem-validation-20260918. Read metadata, recent discussion through R225, head SOURCE_HIDDEN_MODE_CLIQUE_PROJECTION_20261211_c26d646.md (blob 1bcdfbd518a83d02025120c791c1e23e8110241b), and exact predecessor SOURCE_EXACT_JOIN_PREFIX_DELEGATION_20261211_2226588.md at d468460f7f044c6467aeef8c2abd79941c08a97c. No web, other repo, full PR diff, native test, agent or Core source claim.

## Selection

Missing original-source operation: use a public witness-independent simulated transcript to permit every qualifying ORIGINAL witness to compute the same hidden capability while the complete public transcript remains safe against arbitrary unauthorized recovery. Try MPC view completion, not a local garbled label, prefix delegation, private low-degree coefficient evaluation, or public graph projection. Mathematical change from the immediate clique candidate: no projection or selected subgraph whose entire public adjacency can be reconstructed; instead use global circuit-consistent completion of secret shares and fresh multiplication correlations for each gate. The transcript simulator is explicitly witness-independent, including on false instances. Test whether a hidden party's completed output supplies a genuinely hidden mode. This is an attempted whole-verifier carrier, conditional on a bounded Boolean circuit for the unchanged original OR relation; that circuit is not implemented here.

## Attempted public construction with exact transcript simulator

All operations below in F2. For any bounded Boolean circuit R_x(w), use two additive shares on each wire. A NOT adds 1 to party 0's share; XOR is local. At each AND generate independent uniform party-0 mask shares a0,b0,c0 and opened differences d,e. More precisely if the true gate inputs are X,Y, the full masks are A=X+d, B=Y+e, C=AB. Set party 1's shares a1=X+d+a0, b1=Y+e+b0, c1=(X+d)(Y+e)+c0. The share updates are

  Z0=c0+d b0+e a0+d e,
  Z1=c1+d b1+e a1.

Direct substitution gives Z0+Z1=XY. For every w the completed transcript exactly satisfies all Beaver correlations and opened differences. Each simulated party-0 input share is independent uniform; each gate tuple (a0,b0,c0,d,e) is independent uniform. This is also the exact distribution of the visible shares/differences in the honest two-party algebraic experiment with fresh independent triples, for any fixed input w: the full masks A,B are independent uniform even conditioned on earlier visible tuples, so d,e are uniform; random additive splitting makes the visible shares independent of the full triple. This proves marginal simulation of this particular view, not security against an adversary with source-dependent auxiliary information or a real protocol producing these transcripts.

Let T be the canonical serialized collection of visible input shares and visible gate tuples. The builder computes Z0 at the terminal gate from T, and sets k_i=1+Z0 for each independently simulated transcript i. Publish 256 transcripts and E=sigma_cancel XOR KDF(ctx,k). Use a typed extension of the KDF for arbitrary payload length. Open with a qualifying ORIGINAL w evaluates the circuit and completes party 1 gate by gate, using the formulas above. Every accepting input produces the same terminal hidden share k_i because the actual terminal value equals 1. The full classical algorithms have O(256*|R_x|) bit arithmetic plus hashing, without witness enumeration or an unconstructed private evaluator. The fixture below uses a fixed 32-byte synthetic payload, not a native signature, and deterministic RNG only for repeatability. Actual statement and native context are not implemented.

## Joint full-public recovery

The witness-independent view simulation is true, but the hidden share is not a secret conditioned on the public T: anyone can compute Z0 by the same public recurrence, then set k_i=1+Z0. They need not complete any hidden share, produce any source certificate, ask an oracle for labels, or exploit inconsistent intermediate labels. This recovers the actual payload even for circuits whose relation is false. It is independent of any hash assumption, so QPT, auxiliary inputs, and siblings cannot repair it. The global consistency of the honest completion did not imply possession soundness of the released value. This is not a claim that all MPC-based constructions fail.

Attempted repair: hide the final AND tuple's c0 rather than publishing all of T. With d,e,a0,b0 and the earlier shares fixed, the two choices c0=0 and c0=1 yield exactly the same true gate value, and flip both terminal output shares. For each accepting witness both choices permit consistent completion by choosing the complementary c1. A salted hash commitment to c0 makes the public commitment binding but does not let a witness recover which c0 was sampled. If the salt is public or opened for arbitrary inputs, the two choices can be tested publicly; if salt is hidden, completion requires an independent opening not provided by w. More generally withholding the visible output value without changing the provisioning equation merely makes the hidden output share uncomputable by honest witnesses. Three or more additive shares with multiple hidden parties do not fix this: their sum is public given the fixed accepted output, while their individual shares are underdetermined by the visible view and w. This repair is rejected analytically, without running more fixtures.

Next missing operation: change the simulator/completion relation so that a hidden tape-derived value is *uniquely* computable by any actual accepting w and the builder knows its common value before w exists, but it is neither a public function of the simulated transcript and the publicly fixed acceptance bit nor a missing random choice independent of w. A general statement-conditioned hash commitment trapdoor that already supplies this property is not an independent assumption. Do not repeat output-share complements or conceal a random tape without an actual source-dependent recovery correlation. Need the actual serialized algorithm and full public simulator/extractor together. No advance toward the mandatory full-public security proof or original native endpoint here.

R316/R225 unchanged. No material correction to a previously claimed secure construction, no actual original source authentication, no QPT reduction or malicious setup proof. No ordinary comment. Reread head immediately before create; unique path returned 404. Contents creation lacks expected-head CAS, use unique nonoverwriting path and verify actual commit/readback.

## Exact executed checker

Container Python, standard library only. SHA256 of exact source 8588e3bfeddd1fb516c38730226dbafde20585e85d55194a51548ab57fee2397.

~~~python
import hashlib,json,random

def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def h(ctx,key): return hashlib.sha256(b'mpc-view-v1\0'+len(ctx).to_bytes(4,'big')+ctx+key).digest()
def plain(n,g,w):
    z=list(w)
    for op,i,j in g:
        z.append(z[i]^z[j] if op=='X' else z[i]&z[j] if op=='A' else 1^z[i])
    return z[-1]
def simulate(n,g,rng):
    v=[rng.randrange(2) for _ in range(n)]; inp=v[:]; gates=[]
    for op,i,j in g:
        if op=='X': z=v[i]^v[j]
        elif op=='N': z=1^v[i]
        else:
            d,e,a,b,c=[rng.randrange(2) for _ in range(5)]
            gates.append([d,e,a,b,c]); z=c^(d&b)^(e&a)^(d&e)
        v.append(z)
    return [inp,gates],v[-1]
def visible(g,t):
    v=list(t[0]); it=iter(t[1])
    for op,i,j in g:
        if op=='X': z=v[i]^v[j]
        elif op=='N': z=1^v[i]
        else:
            d,e,a,b,c=next(it); z=c^(d&b)^(e&a)^(d&e)
        v.append(z)
    return v[-1]
def complete(g,t,w):
    v=list(t[0]); u=[a^b for a,b in zip(v,w)]; it=iter(t[1])
    for op,i,j in g:
        if op=='X': z=v[i]^v[j]; zz=u[i]^u[j]
        elif op=='N': z=1^v[i]; zz=u[i]
        else:
            d,e,a,b,c=next(it)
            x=v[i]^u[i]; y=v[j]^u[j]
            aa=x^d^a; bb=y^e^b; cc=((x^d)&(y^e))^c
            assert ((a^aa)&(b^bb))==c^cc
            assert d==x^a^aa and e==y^b^bb
            z=c^(d&b)^(e&a)^(d&e); zz=cc^(d&bb)^(e&aa)
            assert z^zz==x&y
        v.append(z); u.append(zz)
    return v[-1],u[-1]
def pack(bits): return bytes(sum(bits[i+j]<<j for j in range(8)) for i in range(0,len(bits),8))
def build(n,g,ctx,sigma,rng):
    ts=[]; bits=[]
    for _ in range(256):
        t,o=simulate(n,g,rng); ts.append(t); bits.append(1^o)
    return json.dumps({'t':ts,'e':xor(sigma,h(ctx,pack(bits))).hex()},separators=(',',':')).encode()
def recover(ctx,raw,bits): return xor(bytes.fromhex(raw['e']),h(ctx,pack(bits)))
def opening(n,g,ctx,C,w):
    if not plain(n,g,w): return None
    raw=json.loads(C); return recover(ctx,raw,[complete(g,t,w)[1] for t in raw['t']])
def attack(g,ctx,C):
    raw=json.loads(C); return recover(ctx,raw,[1^visible(g,t) for t in raw['t']])
if __name__=='__main__':
    from itertools import product
    rng=random.Random(20261212); sigma=hashlib.sha256(b'fixture').digest(); ctx=b'abstract-mpc'
    for name,n,g in [('true',3,[('X',1,2),('A',0,3)]),('false',1,[('N',0,0),('A',0,1)])]:
        C=build(n,g,ctx,sigma,rng); ws=list(product([0,1],repeat=n)); valid=[w for w in ws if plain(n,g,w)]
        for w in ws:
            for t in json.loads(C)['t']:
                a,b=complete(g,t,w); assert a^b==plain(n,g,w)
            assert opening(n,g,ctx,C,w)==(sigma if w in valid else None)
        assert attack(g,ctx,C)==sigma
        print(name,'valid witnesses',len(valid),'public attack recovers',True,'capsule bytes',len(C))
    print('scope: synthetic Boolean circuits; deterministic randomness; no source or native signature')
~~~

Captured output:
~~~
true valid witnesses 2 public attack recovers True capsule bytes 6222
false valid witnesses 0 public attack recovers True capsule bytes 5198
scope: synthetic Boolean circuits; deterministic randomness; no source or native signature
~~~
