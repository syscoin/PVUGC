# Globally rekeyed register machine — context merge preflight, 2026-12-03

NONQUALIFYING. Actual polynomial finite-state register release candidate, then exact FALSE recovery through a genuine context merge. No original-source WKEM or full-public QPT theorem, no native signature or PR comment.

## Selection and provenance

Actual PR #1 start and pre-write recheck: 67d9b7c73432ec87ce4c6b9194f19980f32909f5, open/draft/unmerged, syscoin/PVUGC branch research/pq-wkem-validation-20260918. Read metadata, recent substantive comments R176/R177/R225, head commit metadata, exact-version CONSERVATIVE_PREFIX_SHARE_RELEASE_PREFLIGHT_20261203.md (blob b9f6d9352cdd759bc5825e4965617a1015af36ab), ONE_WAY_CONTEXT_RETARGET_RELEASE_PREFLIGHT_20261203.md (d986ea571f087a015e0d2cad128c7bb4a8c5b5a0), JOINT_TREE_CONTROL_RELEASE_PREFLIGHT_20261203.md (2e99a173e03ae319ac8a728736f0d322f15dd32b) and COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md. Narrow commit search for "branching program" returned no matches, not a novelty claim. New destination absent (404). No web, new Core claims, external agents. CPython checker executed locally; exact source and output appended. Diagnostic fixed seed, not production randomness.

Missing original operation: witness-free serialized classical-PPT Build(x,S), public Open(C,w) giving the same frozen native capability for every original qualified certificate, without unauthorized recovery. Mathematical change from prior conserved prefix shares and R289's independent local labels: use one sequential finite-state verifier, explicitly track repeated-variable consistency with counters, and cryptographically rekey ALL register labels under the SAME transition-dependent tag at EVERY step. Rows for different tags cannot simply be interchanged as in the earlier independent-label construction. This avoids the exponential common-order prefix cover by using a polynomial local register state space. The key test is whether rekeying survives legitimate state convergence, not whether larger independent-label fixtures pass.

## 1. Actual polynomial carrier

A bounded source verification circuit can be expressed as bounded-arity local Boolean constraints on original evidence and a canonical execution trace, with output required to be 1. A finite-state read-many program P checks these local constraints one at a time, reusing input bits across constraints. For example 3CNF gate clauses require only a small current-clause OR state and absorbing reject state; program position is public. This is a generic compiler interface, not actual BTC/SYS source admission. The three independent original OR grounds must be inside the circuit. Let j_t be the variable read at step t, m_j its total read multiplicity, q the finite-state control. Maintain each counter c_j in [0,m_j], incremented by the bit b chosen at each occurrence of j. A complete sequence agrees with one global assignment iff each final c_j is either 0 or m_j. Thus counters enforce repeated-variable consistency semantically without keeping an exponential full register-vector table.

Use a fresh private uniform seed in Build to sample independent-format lambda-bit labels L(t,a,r,v) by a domain-separated keyed hash expansion, for time t, global tag a, register r (control q or variable counter), semantic value v. The tag at the new layer is a'=(q,b,c_{j_t}), with time included in all domains. Start with public labels for the initial all-zero register vector and root tag. For every possible old tag a and new tag a', Build computes
    K = H(transition,t,a,a',L(t,a,qreg,q),L(t,a,j_t,c_{j_t})).
Publish rows encrypting the next control and active counter labels with independent-domain H(K, row context) pads. For EVERY inactive register r and possible value v, publish
    C(t,a,a',r,v) = L(t+1,a',r,v) XOR H(row,t,a,a',r,v,K,L(t,a,r,v)).
Public Open derives K from current labels and selected bit, and updates all registers from the matching rows; no secret evaluator. Every next label is keyed to the common new tag, not just the current variable. A wrong-tag inactive label no longer decrypts correctly. The number of tags at time t is <=2 |Q| m_{j_t}; each layer has polynomially many old/new tag pairs, times sum_r of the register state counts. All tables are finite serializable hash outputs. The code includes unreachable rows; the attack below uses only reachable control and counter values.

For terminal normalization, choose independent random A_r for each register. For each terminal tag a publish A_q encrypted under the label for accepting control, and A_j encrypted under either of the labels for count 0 or m_j. Publish E = S XOR Expand(H(final,A_q,A_1,...,A_n)) (in the fixture S is one hash block). Every honest accepting assignment yields those exact A values and hence the SAME S, regardless of the chosen bits. No final public if-check substitutes for this mask equation. This is a classical polynomial Build/Open for the synthetic verifier interface; it is not yet a secure source-release construction.

## 2. Exact coalescence attack against the joint-tag repair

Consider false conjunction (x=y) AND (x!=y) with an intervening read of dummy z. Read x,y,z,x,y. Control stores the first bit for the next comparison, returns to ok on passing each test, and otherwise rejects permanently. The dummy is a no-op. m_x=m_y=2, m_z=1. Prefix (0,0) and prefix (1,1) BOTH pass the first test. Their counter vectors are (0,0,0) and (1,1,0), respectively. Their last transition tags differ. So the immediate transplant of y from the second prefix into the first does not decrypt properly through the next rekey: the old tag for the row is wrong. This was tested, not asserted as a general security theorem.

Now evaluate the same z=0 read on BOTH prefixes. They have identical control q=ok, active count c_z=0 and b=0. Consequently both get exactly the SAME new global tag a'=(ok,0,0). Every unchanged counter label is now normalized to L(t+1,a',r,v) independently of its earlier history. The attacker takes the x label/value from prefix 00, y label/value from prefix 11, q and z labels from either. This is a syntactically exact vector of the shared tag, not a guessed or mismatched hash label. Choose x=0, y=1 in the second comparison. The inequality passes, x's count is 0, y's count is 2, z's count is 0. All terminal normalization rows decrypt, hence S is recovered on FALSE. This is a straight-line deterministic attack for ANY honestly generated seed, not a reliance on hash collision, oracle programming or the diagnostic fixed seed. The checker also verifies both distinct satisfying witnesses of the TRUE equality-twice variant open to the same S.

This is not the earlier edge-share XOR cancellation: no sums of incompatible path shares are used, only a genuine common control/active-count transition that legally rekeys both histories into the same public tag. Keeping all register labels bound to a bounded last-k transition suffix similarly permits coalescence after k intervening common no-op reads; this is a symbolic observation, not a parameter sweep. No claim that the actual original verifier has these exact synthetic clauses; it rejects this proposed generic compiler.

## 3. Repair equation and simulation

Replace the tag update by a'=H(history,a,q,b,c_j,t), so legitimate merging requires an actual hash collision rather than just a repeated control state. This would defeat the above exact coalescence for separate prefixes, but breaks the actual Build: the tables now require row keys containing L(t,a,r,v) for potentially exponentially many history tags. If the labels are instead public derivations of (a,r,v), all terminal labels become directly computable, exposing S. If they depend on a hidden base label via a one-way hash, the required public rekey row is precisely
    L(t+1,a',r,v') XOR H(row,t,a,a',r,v,K,L(t,a,r,v)).
Build must enable it for all dynamically arising a WITHOUT publishing the base labels or a retained evaluator. Prior one-way context retarget preflight already rules out the minimal helper with independent hidden labels in its restricted QROM model. Do not rerun that helper at larger widths, nor assume a hash homomorphism. The missing operation is a genuinely new succinct history-dependent rekey algorithm and joint simulator, or a different compact history-binding representation. No such algorithm supplied here.

A simulator of the actual bounded-tag carrier cannot hide S even on the synthetic FALSE instance, since the exact public recovery above works. Granting QPT power or arbitrary auxiliary data only strengthens the attacker. The full-history repair is unimplemented, not an ideal oracle admitted as a construction. No theorem about concrete SHA or universal impossibility, no arbitrary hard-TRUE extraction or native same-message forgery theorem. No optimization claimed. Full original source authentication, relevance and maturity, all three OR branches, finite authenticated burn refutation, malformed-carrier typing, R316 coverage-only correction, R225 endpoint scope, useful one-honest N-of-N setup and erasure, multi-capsule/source-coin retention/auxiliary/selective-opening security and all-contribution native release remain required.

## 4. Exact executed checker

Local filename pq_wkem_context_rekey_checker.py. SHA256 3eed71d1071367651df9a1d51dea67b72188816692d452304b4df2c4e97c7fc4 (UTF-8, trailing LF). Extract the Python fenced block verbatim and execute with Python 3. No external libraries. Fixed known seed is ONLY for reproducibility; the algebraic attack does not use it or S, except the final assertion compares recovery to the expected S. No real BTC/SYS source verification or native signature. The diagnostic H uses length-prefixed repr for non-byte values, not a production codec.

```python
import hashlib

def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        b = p if isinstance(p, bytes) else repr(p).encode()
        h.update(len(b).to_bytes(4, 'big')); h.update(b)
    return h.digest()
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
Q=range(4)  # 0=ok, 1=hold 0, 2=hold 1, 3=reject
V=('x','y','z'); M={'x':2,'y':2,'z':1}
OPS=('x','y','z','x','y'); ROOT=(-1,-1,-1)

def step(t,q,b,neq):
    if q==3: return 3
    if t in (0,3): return 1+b if q==0 else 3
    if t==2: return q
    if q not in (1,2): return 3
    return 0 if ((q-1 != b) == (neq and t==4)) else 3

def build(neq):
    seed=H('fixed diagnostic seed',neq); S=H('capability',seed)
    def L(t,tag,r,v): return H('label',seed,t,tag,r,v)
    def tagset(j): return [(q,b,c) for q in Q for b in range(2) for c in range(M[j])]
    def T(t,old,new,lq,lj): return H('transition',t,old,new,lq,lj)
    def pad(t,old,new,r,v,k,*extra): return H('row',t,old,new,r,v,k,*extra)
    C={}; oldtags=[ROOT]
    for t,j in enumerate(OPS):
        newtags=tagset(j)
        for old in oldtags:
            for new in newtags:
                q,b,c=new; k=T(t,old,new,L(t,old,'q',q),L(t,old,j,c))
                for r,v,vnext in [('q',q,step(t,q,b,neq)),(j,c,c+b)]:
                    C[t,old,new,r,v]=xor(L(t+1,new,r,vnext),pad(t,old,new,r,v,k))
                for r in V:
                    if r==j: continue
                    for v in range(M[r]+1):
                        C[t,old,new,r,v]=xor(L(t+1,new,r,v),pad(t,old,new,r,v,k,L(t,old,r,v)))
        oldtags=newtags
    A={r:H('terminal normalized',seed,r) for r in ('q',)+V}
    N={}
    for tag in oldtags:
        for r in A:
            for v in ((0,) if r=='q' else (0,M[r])):
                N[tag,r,v]=xor(A[r],H('terminal',tag,r,v,L(len(OPS),tag,r,v)))
    E=xor(S,H('final',*(A[r] for r in ('q',)+V)))
    initial=(ROOT,{r:0 for r in A},{r:L(0,ROOT,r,0) for r in A})
    return (neq,C,N,E,initial),S

def advance(pub,t,state,b):
    neq,C,_,_,_=pub; old,vals,labels=state; j=OPS[t]; q,c=vals['q'],vals[j]; new=(q,b,c)
    k=H('transition',t,old,new,labels['q'],labels[j]); nv=dict(vals); nl={}
    nv['q']=step(t,q,b,neq); nv[j]=c+b
    for r,v in vals.items():
        extra=() if r in ('q',j) else (labels[r],)
        nl[r]=xor(C[t,old,new,r,v],H('row',t,old,new,r,v,k,*extra))
    return new,nv,nl

def run(pub,bits,state=None,start=0):
    if state is None: state=pub[4]
    for t,b in enumerate(bits,start): state=advance(pub,t,state,b)
    return state

def finish(pub,state):
    _,_,N,E,_=pub; tag,vals,labels=state
    a=[xor(N[tag,r,vals[r]],H('terminal',tag,r,vals[r],labels[r])) for r in ('q',)+V]
    return xor(E,H('final',*a))

def splice(a,b):
    tag,vals,labels=a; vals=dict(vals); labels=dict(labels)
    vals['y']=b[1]['y']; labels['y']=b[2]['y']
    return tag,vals,labels

p,S=build(False)
for bit in (0,1):
    assert finish(p,run(p,(bit,bit,0,bit,bit)))==S
print('TRUE control: both distinct consistent witnesses recover the same capability')
p,S=build(True)
assert not any((x==y and x!=y) for x in (0,1) for y in (0,1))
a=run(p,(0,0)); b=run(p,(1,1)); assert a[0]!=b[0]
assert finish(p,run(p,(0,0,1),splice(a,b),2))!=S
print('Distinct-tag transplant before the common transition: rejected by hash label mismatch')
a=advance(p,2,a,0); b=advance(p,2,b,0); assert a[0]==b[0]
c=splice(a,b); end=run(p,(0,1),c,3)
assert end[1]=={'q':0,'x':0,'y':2,'z':0}
assert finish(p,end)==S
print('Same-tag transplant after genuine merge: FALSE capability recovered')
print('Transition ciphertexts:',len(p[1]),'terminal ciphertexts:',len(p[2]))
```

Captured stdout:

```text
TRUE control: both distinct consistent witnesses recover the same capability
Distinct-tag transplant before the common transition: rejected by hash label mismatch
Same-tag transplant after genuine merge: FALSE capability recovered
Transition ciphertexts: 5616 terminal ciphertexts: 112
```

Preserve as a failed constructive iteration only. No notification-gate result.
