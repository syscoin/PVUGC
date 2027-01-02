# Noncommutative branching program with global occurrence trackers — 2026-12-11

Research only, no qualifying missing advance. Start d3922952d06d109d8b1d426bc347a2a35ad9a880, PVUGC PR #1 open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments through R225, exact head SOURCE_TRANSCRIPT_SWITCH_20261211_5d3bf3e.md (blob c841970c599b94614da6cc2126d0dedd78877f49), SOURCE_RESIDUAL_GRAPH_20261211_831d94f.md and SOURCE_NONLOCAL_CYCLE_20261211_bc1ebfb.md. No web, agents, new Core claims, native signing or consensus tests.

## Selection and new candidate

Missing operation: source-dependent public SAME capability recovery with globally consistent original witness, without independent secret evaluator. Change from R289's independently selectable wire labels and the residual-language graph: a noncommutative product evaluating the entire relation, plus one exact repeated-variable consistency counter per variable INSIDE that product. A path of inconsistent occurrences cannot evaluate to the target even if the main computation accepts. This is not the prior determinant/low-degree evaluator or WI proof sidecar. Ordinary explicit finite permutations are used only as a computational representation, not discrete-log groups, a group-hardness assumption or a hash-security wrapper. SHA is the only proposed masking primitive. Test arbitrary public algebraic recovery, not only evaluations through the honest Open.

For the fixed full ORIGINAL relation (all three OR grounds with original source checking and claim/window bindings), compile a bounded polynomial-time deterministic verifier into Boolean gates and then a bounded-width CNF of gate-consistency clauses, fixed public inputs (unit clauses), and required acceptance. Variables include original witness bits and full computed trace; honest Open computes the trace from w. Keep unsimplified clauses, including units; no empty clause needed. A genuine satisfying assignment yields an original certificate by projection under the standard exact gate-equivalence encoding. Balance AND over clauses, OR within clauses. Formula depth O(log size) and polynomial size. The concrete source verifier is not newly instantiated here; the compiler argument applies to it conditionally on the stated bounded verifier.

Build a width-five permutation branching program for the formula, with output identity on FALSE and fixed 5-cycle g on TRUE. A literal chooses identity or g. NOT uses g P^-1. AND conjugates its two operands to fixed 5-cycles a,b whose commutator is a 5-cycle, then concatenates the operand programs, their inverses in order, and conjugates the resulting commutator to g. Inverting a program reverses instructions and inverts both choices; conjugation is instructionwise. OR via NOT and AND. The needed cycles exist by constant enumeration (executed below). Each bounded fan-in gate increases length by at most a constant factor plus constants, so logarithmic depth gives polynomial L. Constant instructions use identical branches and a dummy variable if desired. Each instruction i has variable v(i) and permutations U[i,0], U[i,1] in A5.

For each variable v with t_v occurrences (including dummy), add a disjoint tracker cycle of prime length p_v>max(5,t_v). The first occurrence of v has weight -(t_v-1), every other occurrence weight 1. On bit b, instruction i acts on the main five points by U[i,b], on the cycle v by rotation b*weight_i, and trivially on other cycles. Write P[i,b] for this direct-sum permutation on N=5+sum p_v points. Counter sum is between -(t_v-1) and t_v-1, hence zero mod p_v iff all occurrences choose the same bit. This is exact, including t_v=1. There is no chance of an accidental modular wrap. All tracker rotations commute with the main action, and all even main permutations have order dividing 60.

Let T=(g,identity trackers). Sample independent uniform permutations R_0,...,R_L of the N points; serialize B[i,b]=R_(i-1)^-1 P[i,b] R_i for both branches. Use canonical permutation encoding and context/domain-separated hash expansion to mask the exact precommitted sigma_cancel as E=sigma_cancel XOR Expand(H(context,encode(R_0^-1 T R_L))). Publish the occurrence mapping, tracker prime lengths (or compute them from the public formula), B, E, full context/native checking data; no R_i retained for Open. Honest Open derives the full consistent assignment from original w and computes the ordered product of B choices; every qualifying w gives exactly R_0^-1 T R_L. Recovery is via this product, not a raw key from the verifier. Polynomial number of explicit array operations; prime selection by elementary search remains polynomial (primes of size O(t_v+1) suffice). This establishes syntactic correctness if the actual bounded source verifier is supplied. No practical sizing claim, no source certificate generated.

Unlike independent local labels, an arbitrary inconsistent choice string cannot give the target: a nonzero tracker cannot be canceled by a main permutation. The question is whether the *serialized public permutations* reveal a better attack. They do.

## Exact public key-list attack: coprime order projection

Use products in right-action convention (apply left then right), although the telescoping identities hold in any consistent group convention. Define A_i=B[1,0]...B[i,0], A_0=1, and public

    D_i=A_(i-1) B[i,1] B[i,0]^-1 A_(i-1)^-1.

Let L_i=P[1,0]...P[i,0]. Cancellation of masks gives

    D_i=R_0^-1 L_(i-1) P[i,1] P[i,0]^-1 L_(i-1)^-1 R_0.

All zero-branch tracker rotations are identity. Thus inside conjugation by R_0, D_i is the product of a main A5 element and a rotation on the single v(i) tracker. Both commute. Their respective orders divide 60 and p_v. Compute e_i=p_v*(p_v^-1 mod 60), so e_i=1 mod 60 and e_i=0 mod p_v. The public permutation D_i^e_i is exactly the conjugate of the main-only ratio, removing its tracker without learning R_0, the hidden partition, any original witness, or any hash preimage. This is the explicit failure of this attempted global-consistency repair: the consistency predicate is enforced by the honest product, but is removable in the public representation.

Generate the subgroup G from the projected D_i by breadth-first closure under right multiplication. It has size at most 60 because its action is conjugate to a subgroup of A5, even though N and the hidden permutations grow. The list {u A_L : u in G} contains the masked target whenever the MAIN branching program has a choice string giving g, even if that string violates repeated-variable consistency. Proof: for any occurrence string b, product of its B choices equals D_1^b1 ... D_L^bL A_L by telescoping. Replacing each D_i with its projection computes the same main result but forces identity trackers. In particular the list contains R_0^-1 T R_L whenever the main result can be g. This argument needs no actual knowledge of that string.

For every TRUE original statement the list contains the target by completeness. Moreover for every nonempty-clause, unsimplified CNF compiled as above, even when FALSE, a relaxed occurrence string makes the main program evaluate to g: assign independent choices to each literal occurrence of the formula tree, so each nonempty clause can be made true. When expanding a commutator, use the same local choices in each inverse copy of its operand. Induction on the formula tree then yields the desired relaxed main evaluation. Dummy constants use any bit. No satisfaction of the original shared variables is implied. This is a symbolic statement about the compiler, not a claim of actual BTC/SYS admissible source witnesses. For the defined compiler a FALSE instance with only nonempty clauses therefore also yields the target in the list. This includes the ordinary unsimplified circuit-to-CNF gate-equivalence encoding with fixed input units.

Unmask E for every list entry. An arbitrary random candidate gives exact sigma_cancel with probability at least 1/60, independent of hash strength, payload length, source difficulty, or permutation mask entropy. Public native verification can identify an accepted cancellation signature from the list (it need not distinguish multiple accepted signatures; that is not needed for accepted native recovery). On FALSE x this directly breaks confidentiality/release, without an original certificate or independent hash/native primitive break. For hard-TRUE x the attack also does not need to know a certificate; any claim of certificate extraction would have to solve the original source search independently. This is a deterministic public list algorithm with polynomial classical cost, hence already a QPT adversary. No oracle programming, query logs, rewinding or adversarial representation needed. There cannot be the required full-public simulator/security argument for this compiler. Native checking-key correlations or sibling capsules cannot repair a one-capsule FALSE recovery.

This is distinct from selecting inconsistent local wire labels, or recovering a low-rank determinant basis: the original honest path has exact occurrence consistency, yet the public action supports an order projection that strips that consistency. Making the tracker cycles larger, hiding their names, increasing hash output or permutation-mask randomness cannot fix the stated public-prime compiler. Hiding primes alone is not the claimed construction since the verifier/formula and deterministic prime policy determine them; the attack does not need cycle support. Do not pursue another tracker prime sweep or simply widen the same small main action. A non-direct-product, nonprojectable global consistency mechanism would need a new explicit PPT public evaluator and independent security proof; merely naming a semidirect product or a hard subgroup problem is not a permitted hash-only solution. The other source and native endpoint requirements remain entirely open: R316 correction, R225 activation binding, malicious setup/DA, useful completeness, sibling capsules, selective openings, retained source coins, native same-message security, and concrete SHA versus QROM. No qualifying result, no ordinary PR comment.

## Exact executed checker

CPython offline, deterministic synthetic payload and RNG, not secure sampling or an actual original-source verifier. First version checked the two 4-instruction controls. Added actual clause compiler and linear-time inverse/4-byte canonical test encoding; initial expanded run failed with StopIteration because the test loop reused the global name b for a bitmask, overwriting the fixed group generator. Renamed group generators and reran successfully. Final source SHA256 7f49ea84195521c521668642ac88aa8e7b24cb8dfb86826b31e9a3f3005e8a88. Exact final source (including final newline):

```python
from itertools import permutations
from random import Random
from hashlib import sha256
from math import gcd

# Right-action composition: apply a then b.
def mul(a,b): return tuple(b[i] for i in a)
def inv(a):
    out=[0]*len(a)
    for i,j in enumerate(a):out[j]=i
    return tuple(out)
def prod(xs,n):
    r=tuple(range(n))
    for a in xs:r=mul(r,a)
    return r
def power(a,k):
    r=tuple(range(len(a)))
    while k:
        if k&1:r=mul(r,a)
        a=mul(a,a);k>>=1
    return r
def cycle(n,inds):
    a=list(range(n))
    for i,j in zip(inds,inds[1:]+inds[:1]):a[i]=j
    return tuple(a)
def comm(a,b):return prod([a,b,inv(a),inv(b)],len(a))
def prime_above(t):
    p=max(7,t+1)
    while any(p%d==0 for d in range(2,int(p**.5)+1)):p+=1
    return p
I=tuple(range(5)); g=cycle(5,list(range(5)))
# Find 5-cycles whose commutator is also a 5-cycle; conjugate it to g.
group_a,group_b=next((a,b) for a in permutations(range(5)) for b in permutations(range(5))
         if power(a,5)==I and a!=I and power(b,5)==I and b!=I
         and power(comm(a,b),5)==I and comm(a,b)!=I)
def conj(t,c):return prod([inv(c),t,c],5)
def conjugator(t,u):return next(c for c in permutations(range(5)) if conj(t,c)==u)
# A branching program is a sequence of (variable, branch0, branch1).
def change(B,c):return [(v,conj(x,c),conj(y,c)) for v,x,y in B]
def reverse(B):return [(v,inv(x),inv(y)) for v,x,y in B[::-1]]
def and_bp(P,Q):
    A=change(P,conjugator(g,group_a));B=change(Q,conjugator(g,group_b))
    return change(A+B+reverse(A)+reverse(B),conjugator(comm(group_a,group_b),g))
def literal(v,positive):return [(v,I,g) if positive else (v,g,I)]

def build(bp,seed):
    rng=Random(seed); counts={v:sum(x==v for x,_,_ in bp) for v,_,_ in bp}
    primes={v:prime_above(t) for v,t in counts.items()}; offs={};n=5
    for v,p in primes.items():offs[v]=n;n+=p
    seen=set();plain=[];ps=[]
    for v,u0,u1 in bp:
        p=primes[v];offset=offs[v];weight=1 if v in seen else -(counts[v]-1);seen.add(v)
        def extend(u,bit):
            r=list(u)+list(range(5,n))
            for j in range(p):r[offset+j]=offset+(j+bit*weight)%p
            return tuple(r)
        plain.append((extend(u0,0),extend(u1,1)));ps.append(p)
    masks=[tuple(rng.sample(range(n),n)) for _ in range(len(bp)+1)]
    B=[tuple(prod([inv(masks[i]),u,masks[i+1]],n) for u in row) for i,row in enumerate(plain)]
    T=tuple(g)+tuple(range(5,n));target=prod([inv(masks[0]),T,masks[-1]],n)
    payload=rng.randbytes(32)
    pad=lambda v:sha256(b'permutation-control'+len(v).to_bytes(4,'big')+b''.join(i.to_bytes(4,'big') for i in v)).digest()
    E=bytes(x^y for x,y in zip(payload,pad(target)))
    return B,ps,E,payload,target,pad,plain

def op(B,choices):return prod([r[b] for r,b in zip(B,choices)],len(B[0][0]))
def public_candidates(B,ps):
    n=len(B[0][0]); I=tuple(range(n));prefix=I;D=[]
    for (b0,b1),p in zip(B,ps):
        d=prod([prefix,b1,inv(b0),inv(prefix)],n)
        # tracker order divides p; main order divides 60. No mask knowledge.
        D.append(power(d,p*pow(p,-1,60)))
        prefix=mul(prefix,b0)
    subgroup={I};todo=[I]
    while todo:
        u=todo.pop()
        for d in D:
            v=mul(u,d)
            if v not in subgroup:subgroup.add(v);todo.append(v)
    assert len(subgroup)<=60
    return {mul(u,prefix) for u in subgroup}

# FALSE control: x AND NOT x. TRUE control: x AND y.
for name,bp in [('FALSE',and_bp(literal('x',True),literal('x',False))),('TRUE',and_bp(literal('x',True),literal('y',True)))]:
    B,ps,E,payload,target,pad,plain=build(bp,20261211)
    vs=sorted({v for v,_,_ in bp}); good=[]
    for bits in range(1<<len(vs)):
        w={v:(bits>>j)&1 for j,v in enumerate(vs)};choice=[w[v] for v,_,_ in bp]
        if op(B,choice)==target:good.append(w)
    cand=public_candidates(B,ps)
    assert target in cand
    recovered=[bytes(x^y for x,y in zip(E,pad(c))) for c in cand]
    assert payload in recovered
    print(name,'occurrences',len(bp),'degree',len(target),'consistent accepting',good,'public candidates',len(cand),'payload in list',payload in recovered)
    if name=='FALSE':
        assert not good
        # Confirm the tracker actually blocks inconsistent accepted-main paths.
        main_hit=0;full_hit=0
        for b in range(1<<len(bp)):
            choice=[(b>>i)&1 for i in range(len(bp))]
            p=prod([r[z] for r,z in zip(plain,choice)],len(target))
            main_hit+=p[:5]==g;full_hit+=op(B,choice)==target
        assert main_hit>0 and full_hit==0
        print('FALSE arbitrary occurrence strings: main accepted',main_hit,'main+tracker accepted',full_hit)
    else:assert good==[{'x':1,'y':1}]

# Full clause compiler, with a dummy bit for constant steps.
def not_bp(P):return [('_const',g,g)]+reverse(P)
def or_bp(P,Q):return not_bp(and_bp(not_bp(P),not_bp(Q)))
def balanced(ops,combine):
    if len(ops)==1:return ops[0]
    m=len(ops)//2
    return combine(balanced(ops[:m],combine),balanced(ops[m:],combine))
def cnf_bp(clauses):return balanced([balanced([literal(v,b) for v,b in c],or_bp) for c in clauses],and_bp)
# Contradictory fixed-output AND gate CNF, all six clauses nonempty.
clauses=[[('x',False),('y',False),('z',True)],[('x',True),('z',False)],[('y',True),('z',False)],[('x',True)],[('y',True)],[('z',False)]]
assert not any(all(any(bool(bits>>('xyz'.index(v))&1)==b for v,b in c) for c in clauses) for bits in range(8))
bp=cnf_bp(clauses);B,ps,E,payload,target,pad,plain=build(bp,42)
cand=public_candidates(B,ps)
assert target in cand
print('FALSE gate CNF','occurrences',len(bp),'degree',len(target),'public candidates',len(cand),'payload in list',any(bytes(x^y for x,y in zip(E,pad(c)))==payload for c in cand))
```

Final observed stdout (exit 0):
```
FALSE occurrences 4 degree 12 consistent accepting [] public candidates 60 payload in list True
FALSE arbitrary occurrence strings: main accepted 1 main+tracker accepted 0
TRUE occurrences 4 degree 19 consistent accepting [{'x': 1, 'y': 1}] public candidates 60 payload in list True
FALSE gate CNF occurrences 264 degree 283 public candidates 60 payload in list True
```

Preservation: path checked absent at start (404), re-read actual PR head immediately before single new-file creation. Prior commit read omitted parent/base tree fields, so use contents API, no overwrite or forced update. Verify returned commit and exact readback separately. Research-only; no production change or completed WKEM.
