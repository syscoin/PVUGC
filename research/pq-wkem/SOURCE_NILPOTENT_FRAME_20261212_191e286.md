# Nilpotent frame transport for whole-path release — 2026-12-12 UTC

Nonqualifying constructive iteration. Actual syscoin/PVUGC PR #1 open, draft, unmerged, start 191e2868ad918aa69414a833276514c7ab381db6 on research/pq-wkem-validation-20260918. Read actual metadata, recent substantive discussion through R225, exact head SOURCE_EXACT_COVER_FRONTIER_20261212_782f262.md (blob dcaf134ab0e7b76d8387b6f2f2b925c5c0aa5dd3) and the exact trace-root, MPC-view, OR-transfer predecessor notes at this same head. No web, external literature, other repo, whole PR diff, agent, native test or new Core source claims.

## Selection and explicit mathematical change

Missing operation: construct a witness-independent serialized capsule in which all qualifying ORIGINAL certificates yield the same opaque capability but incompatible partial paths cannot be spliced. Unlike the last exact-cover frontier (public union suffices even on false statements), use an algebraic transition that is intrinsically destructive on repeated visits, not independent subtree keys. Unlike a reversible frame, the edge transport is a singular projection; no inverse is provided and an honest path accumulates a linearly independent frame only if it has visited distinct vertices. Field arithmetic here is merely a candidate computational representation, not a discrete-log or other group hardness assumption. No degree/basis retuning of R327. Test the entire public view before any large fixture.

Conditionally give the unchanged bounded original OR verifier a polynomial reduction to directed Hamiltonian path with fixed distinct endpoints s,t. Require a polynomial map from every original witness to a Hamiltonian path and a polynomial inverse from a valid path to an actual original certificate. This is an abstract subcompiler interface for the attempt only, not an implemented Bitcoin/Syscoin relation or a new source assumption.

Let n vertices have canonical coordinates e_v in F_p^n. Choose independent uniform invertible matrices P_v, and b_v=P_v e_v. The initial reversible transport A_uv=P_v P_u^{-1} would expose normalized partial labels by direct composition, so reject that variant without testing. Instead use D_v=I-e_v e_v^T, which annihilates coordinate v, and publish the actual rank-(n-1) edge matrices

    A_uv = P_v D_v P_u^{-1}   for directed edges (u,v).

Publish b_v and all A_uv, plus E=sigma_cancel XOR KDF(ctx,det(P_t)). For actual payload length use length-matched domain-separated expansion, and take a field of sufficiently large order (or independent lanes); no security or entropy claim is inferred from the tiny executed fixture. ctx would bind all original claim/chain/window/outpoint/activation/capsule/native VK and exact message fields, not implemented here. Build samples without a witness, O(n^3+n^2 |E_graph|) field elements and polynomial arithmetic (including matrix inversions). No enumerated paths, no secret evaluator.

Open starts at b_s as a one-column frame. For each directed step u->v, compute F_new=[A_uv F_old | b_v] and require full column rank. For a simple path (s,v_2,...,u), induction gives F_old=[P_u e_s,...,P_u e_u] in path order. If v is new, D_v leaves all these coordinates unchanged and the new frame has one additional independent column. If v was visited, its previous column is annihilated, so the frame cannot have full column rank. This is intrinsic loss of rank rather than only an honest-code rejection of repeated visits. After any Hamiltonian path ending at t, canonical column reordering gives exactly P_t. Equivalently the determinant is det(P_t) times the known sign of the vertex permutation. Every accepting path decrypts the same fixed sigma; there is no public inversion of an A_uv or a separately normalized witness-specific output label. Honest algorithms use only the public serialized C and path.

## Full-public failure without any inverse

This candidate still fails against a straight-line classical full-public attacker. The destroyed coordinate at an edge depends only on its destination, not on whether the attacker has a legitimate entire prior frame. Let v be any vertex from which t is reachable; choose a simple directed path v=u_0,u_1,...,u_l=t (ordinary BFS, no Hamiltonian search). Starting with the single public column b_v, compute

    A_(u_(l-1),t) ... A_(v,u_1) b_v = P_t e_v.

Proof: since none of the later vertices is v, every D_(u_i) leaves e_v unchanged. This calculation uses no inverse, no representation from the adversary, no hash collision, and no hidden tape. If every vertex reaches t, do this independently for each v, concatenate the resulting columns in canonical vertex order to recover P_t, then decrypt E directly. There need not be any Hamiltonian path. E.g. s->a,s->b,a->t,b->t, with four distinct vertices, all reach t but every s-to-t path visits only one of a,b. This is a FALSE instance of the abstract subcompiler, not a fabricated claim about a live source chain. It shows that intrinsic rank loss on whole-frame repeated visits is insufficient when the serialized maps permit independent forward column transport. The simulator cannot hide the payload in this distribution even against classical attackers. QPT, source-retained coins, siblings and native signatures cannot repair deterministic exact-payload recovery.

The reversible-frame splice was not used; the attack works with only singular maps and simple forward paths. This is the new failed repair, not a proof that all noninvertible transitions fail. In fact making b_v a public affine append row rather than a separately serialized column does not help: evaluation of the public affine map on the zero frame exposes that appended column.

## Attempted atomic exterior-degree repair and handoff

To make the transition intrinsically whole-frame rather than a per-column matrix, encode a k-frame by its exterior product B in wedge^k F_p^n. Define a degree-typed linear map

    W_(uv,k)(B) = (wedge^k A_uv)(B) wedge b_v.

The honest recurrence is nonzero for a simple path and zero when any previous coordinate repeats, by the alternating exterior product. At degree n the endpoint is scalar times the canonical volume element; sign correction gives the same det(P_t). This equation no longer explicitly asks the evaluator to obtain separately transportable columns if W is supplied as a black-box operator on an opaque blade. But the explicit matrix description between degrees k and k+1 requires up to binomial(n,k+1)*binomial(n,k) field entries per edge; the middle-degree ambient vector space is exponential. A compact decomposable-blade evaluation using the displayed factorization A_uv and b_v gives precisely the per-column attack just demonstrated. Merely stating that the evaluator must present a decomposable frame with correct start history would be an external validity check, not a restriction on the public arithmetic. I did not construct a different compact representation whose public evaluation is intrinsically atomic and whose complete view prevents extraction of individual transported columns; no general lower bound on all representations is claimed. Rejected this repair before implementing any exponential or larger fixture.

Next equation: a polynomial serialized noninvertible transition acting on an opaque globally consistent source path state, with exact destructive rejection of repeated/incompatible steps, no access to the independent transport of its components, and convergence to the same builder-selected terminal key for every admissible path. This needs actual classical Build/Open and a joint simulator/extractor, not an oracle for exterior operators, a hidden factorization assumption, or a shift to an easier graph relation. Do not repeat public linear frame transport (including singular maps), canonical determinant extraction, decomposable-blade factorization or complete exterior-space tables. All original source/OR, malicious setup, full-public QPT and native endpoint obligations remain open. R316/R225 unchanged.

No ordinary PR comment. Head reread unchanged and path NOT_FOUND 404 immediately before preservation; contents create lacks expected-head CAS, unique nonoverwriting path used with returned commit/readback verification to follow. No qualifying advance.

## Exact executed checker

Container Python standard library, deterministic fixture only, field p=101. SHA256 of exact checker: 389764b48b40cf33c55137d93ad0de03746f59a9bc86bb023f78e387b8af9224. One true graph (two different valid orders) and one false graph; no larger parameter sweep. No actual source or native signature.

~~~python
import hashlib, json, random
P=101

def eye(n): return [[int(i==j) for j in range(n)] for i in range(n)]
def mul(a,b): return [[sum(x*y for x,y in zip(r,c))%P for c in zip(*b)] for r in a]
def elimination(a):
    n=len(a); m=len(a[0]); a=[r[:] for r in a]; rank=0; det=1
    for j in range(m):
        i=next((i for i in range(rank,n) if a[i][j]),None)
        if i is None: continue
        if i!=rank: a[i],a[rank]=a[rank],a[i]; det=-det
        z=a[rank][j]; det=det*z%P; a[rank]=[x*pow(z,-1,P)%P for x in a[rank]]
        for i in range(n):
            if i!=rank:
                z=a[i][j]; a[i]=[(x-z*y)%P for x,y in zip(a[i],a[rank])]
        rank+=1
        if rank==n: break
    return rank,det%P,a

def inv(a):
    n=len(a); r,_,b=elimination([x+y for x,y in zip(a,eye(n))]); assert r==n and [x[:n] for x in b]==eye(n)
    return [x[n:] for x in b]
def det(a):
    assert len(a)==len(a[0]); r,d,_=elimination(a); return d if r==len(a) else 0
def randmat(n,rng):
    while True:
        a=[[rng.randrange(P) for _ in range(n)] for _ in range(n)]
        if det(a): return a

def H(ctx,k): return hashlib.sha256(b'frame-payload\0'+len(ctx).to_bytes(4,'big')+ctx+k.to_bytes(2,'big')).digest()
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def build(n,edges,ctx,sigma,rng):
    mats=[randmat(n,rng) for _ in range(n)]; b=[[[r[v]] for r in mats[v]] for v in range(n)]; tr={}
    for u,v in edges:
        d=eye(n); d[v][v]=0
        tr[f'{u},{v}']=mul(mul(mats[v],d),inv(mats[u]))
        assert elimination(tr[f'{u},{v}'])[0]==n-1
    return json.dumps({'n':n,'ctx':ctx.hex(),'b':b,'tr':tr,'e':xor(sigma,H(ctx,det(mats[-1]))).hex()},separators=(',',':')).encode()
def recover(c,frame): return xor(bytes.fromhex(c['e']),H(bytes.fromhex(c['ctx']),det(frame)))
def open_path(C,path):
    c=json.loads(C); n=c['n']; path=list(path)
    if len(path)!=n or path[0]!=0 or path[-1]!=n-1: return None
    frame=c['b'][path[0]]
    for u,v in zip(path,path[1:]):
        a=c['tr'].get(f'{u},{v}')
        if a is None: return None
        frame=[r+s for r,s in zip(mul(a,frame),c['b'][v])]
        if elimination(frame)[0]!=len(frame[0]): return None
    # Canonicalize columns by vertex index; full rank implies no repeats.
    frame=[[r[path.index(v)] for v in range(n)] for r in frame]
    return recover(c,frame)
def bfs(c,start):
    t=c['n']-1; todo=[(start,)]; seen={start}
    for path in todo:
        if path[-1]==t: return path
        for v in range(c['n']):
            if v not in seen and f'{path[-1]},{v}' in c['tr']:
                seen.add(v); todo.append(path+(v,))
    return None
def attack(C):
    c=json.loads(C); cols=[]
    for v,b in enumerate(c['b']):
        path=bfs(c,v)
        if path is None: return None
        for u,w in zip(path,path[1:]): b=mul(c['tr'][f'{u},{w}'],b)
        cols.append(b)
    frame=[[b[i][0] for b in cols] for i in range(c['n'])]
    return recover(c,frame)

if __name__=='__main__':
    from itertools import permutations
    rng=random.Random(20261212); ctx=b'abstract-directed-Hamilton-path'; sigma=hashlib.sha256(b'fixture').digest()
    for name,edges in [('true',[(0,1),(0,2),(1,2),(2,1),(1,3),(2,3)]),('false',[(0,1),(0,2),(1,3),(2,3)])]:
        C=build(4,edges,ctx,sigma,rng); paths=[(0,)+p+(3,) for p in permutations((1,2))]
        valid=[p for p in paths if all(e in edges for e in zip(p,p[1:]))]
        assert all(open_path(C,p)==(sigma if p in valid else None) for p in paths)
        assert attack(C)==sigma
        print(name,'Hamilton paths',len(valid),'raw single-column recovery',True,'capsule bytes',len(C))
    print('synthetic graph only; p=101; deterministic fixture; no native signature or source')
~~~

Captured output:
~~~
true Hamilton paths 2 raw single-column recovery True capsule bytes 628
false Hamilton paths 0 raw single-column recovery True capsule bytes 495
synthetic graph only; p=101; deterministic fixture; no native signature or source
~~~
