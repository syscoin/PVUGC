# Exact-cover canonical frontier and atomic subset transitions — 2026-12-12 UTC

Nonqualifying construction/repair iteration. Actual syscoin/PVUGC PR #1 open, draft, unmerged; start 782f26298266912f1b1c592ca5436d873f894660, branch research/pq-wkem-validation-20260918. Read actual metadata, substantive discussion through R225, exact head SOURCE_TRACE_ROOT_GARBLE_TRANSLATION_20261212_2d46819.md (blob ed699df0d3d8bbe1dbebca54a18609d8598c8772) and exact predecessor notes SOURCE_OR_CHALLENGE_TRANSFER_20261212_2db4ee5.md, SOURCE_MPC_VIEW_COMPLETION_20261212_df2f14c.md, SOURCE_HIDDEN_MODE_CLIQUE_PROJECTION_20261211_c26d646.md, SOURCE_EXACT_JOIN_PREFIX_DELEGATION_20261211_2226588.md at their recorded revisions. No web, external literature, other repo, full PR diff, agent, native signature test, or new Core/source claims.

## Selection and missing operation

Need a witness-independent public construction whose accepting source traces can select *different partitions of one common hidden capability*, not translate between root-conditioned garblings (immediate predecessor) or rely on independent occurrence labels (R289). Use a single globally indexed universe, a canonical binary hierarchy with independent hidden node keys, and nonlinear hash-masked parent merge rows. This is a different mathematical route to common output: the output is the same root for all partitions, with no public normalization of a witness-specific label or inversion of a root-conditioned garbling. The intended restriction is that the input rows form a globally disjoint exact cover, so incompatible local choices should not jointly release the root. Test whether disjointness is actually inside the cryptographic merge. This is not a proposal to use source evidence as an unrelated puzzle or to weaken any original OR branch.

Conditionally compile the unchanged bounded original OR verifier to an exact-cover instance (U,S), with polynomial forward map from every qualifying original witness to a cover and inverse map from a valid cover to actual original evidence. Grant these standard reduction interfaces for analysis; no actual Bitcoin/Syscoin compiler or source authentication implemented. The instance is public. An exact cover is a subcollection whose row subsets are pairwise disjoint and whose union is U. Index U canonically and pad to power-of-two size with mandatory dummy singleton rows. Dummy rows never alter the projected original witness.

## Explicit attempted Build/Open and simulator requirement

Let U have N leaves of a fixed complete binary tree, numbered by heap indices, root 1. Build samples independent uniform lambda-bit keys K_i for every node, with a fresh context binding the original statement, capsule, native VK and exact cancellation message (synthetic context only in fixture). For each internal i, publish

    D_i = K_i XOR H_merge(ctx,i,K_(2i),K_(2i+1)).

For each subset S_j, publish its maximal complete-subtree frontier F_j and keys K_i for i in F_j. A frontier partitions exactly the elements of S_j; it contains at most |S_j| nodes. Publish E=sigma_cancel XOR KDF(ctx,K_1), with length-matched domain-separated expansion for actual payload length. Build is classical PPT in instance size, samples without a witness, and does not enumerate covers. The executed fixture uses SHA256 for one 32-byte synthetic payload and deterministic RNG for reproduction only.

Given an actual witness, compute the cover, collect the row frontiers, and merge bottom-up whenever both child keys are known. Since the selected rows partition the whole leaf set, induction on tree height gives K_1: any subtree wholly contained in one row is directly available at its maximal frontier or covered by finer nodes; otherwise its two children are covered and recoverable. All accepting witnesses yield the identical builder-selected root key, without independent state normalization. The honest implementation checks the cover before invoking raw merge.

The required full-public simulator must hide E even for false x and cannot merely simulate the view of one valid partition. In fact, the exact equations make the full-public requirement fail deterministically. The merge relation tests availability of both children, *not* disjointness of the original rows from which the keys were obtained. Since any known node covers its full subtree, possession of a frontier collection covering U implies possession of K_1, irrespective of overlaps. Proof by induction: start at root; if key known, done; otherwise for each child, the leaves below it are still covered by descendants in the collection, hence recurse and apply D_i. Drop redundant descendants of a known node. If the union of all rows is U, raw public evaluation therefore recovers the actual fixed sigma, in polynomial time. False instances with full union need not have any exact cover, e.g. U={0,1,2,3}, rows {0,1,2} and {1,2,3}; neither row covers U and the pair overlaps. Here the row frontiers are {2,6} and {5,3} (heap numbering); K_2 and K_3 already suffice. No source certificate, hash collision, query log, or native forgery needed. This fails in the complete serialized view even for classical attackers. Unlike a mismatched-index splice, both child labels are the correct globally indexed labels; the actual missing condition is conservation of original row selection. The counterexample applies to this general subcompiler, not a demonstrated false production bridge claim.

## Repair attempt: subset-atomic rather than decomposable tokens

To make the disjointness condition intrinsic, change the label interface: sample an opaque independent token L_A for every possible accumulated coverage subset A. Provide the start token L_empty. For each original row S_j and state A disjoint from S_j, publish a typed transition

    C_(A,j) = L_(A union S_j) XOR H_step(ctx,A,j,L_A).

Publish E masked under L_U. Unlike frontier decomposition, each usable transition advances one actual disjoint row; no row keys for arbitrary descendants, no union projection, and no reverse normalization. Honest Open follows its exact cover; every path to U recovers the same L_U. With independent labels and explicit rows, the specific all-frontier union recovery above is no longer a valid computation: on the false example, after either transition the other row overlaps and has no correction. This is only a candidate mechanism and exact correctness observation, not a QPT simulator or possession extractor. Raw attacks via all public rows, quantum queries and sibling correlations would still require proof. In particular an explicit polynomial-size public state graph with known edges would make reachability and witness reconstruction polynomial, so cannot in itself solve a hard-TRUE source relation.

The direct Build is not practical: up to 2^N states. Even restricting to canonical cover order (each next row contains the least uncovered element) does not give a polynomial bound in the general exact-cover subcompiler. For m pairs (a_i,b_i), order all a before all b, and include rows {a_i}, {a_i,b_i}, {b_i}. Every choice at each a_i can extend to a valid cover by using remaining singleton b rows. After processing the m a positions there are 2^m distinct accumulated subsets A, all legitimately reachable and all extendible. This is a structural counterexample to canonical-order enumeration as a general compression; it does not establish a lower bound for all original-source-specific compilers. A known succinct factorization of this illustrative easy family would not give independent opaque labels/transition corrections for a general source verifier.

Attempt a hash-only compression with L_A=H_lab(ctx,k,encode(A)) for secret k. Build can evaluate a queried correction if it knows k, but a public evaluator holding L_A cannot compute L_(A union S_j) through that hash definition. Publishing k restores arbitrary L_U recovery. Publishing a GGM ancestor seed delegating more than an exact state restores state expansion, already ruled out by the exact separator note. Public deterministic L_next=H_step(L_A,S_j) avoids secret-key evaluation but generally yields different labels for different valid cover orders/partitions of the same subset; canonical order still has different row decompositions (e.g. one row {a,b} versus two singleton rows). A public rule to collapse these to one opaque subset label cannot merely reveal reusable element keys, since the initial frontier attack then returns. No acceptable compact transition generator supplied.

Next required equation: for each opaque token associated with an actual exact partial cover, generate the valid disjoint transition from public polynomial-size C and the selected original row, never grant L_A on the basis of arbitrary coverage union, and converge to one L_U for all full covers without exposing a master label seed. Need the actual serialized compiler plus full-public simulator and arbitrary QPT extraction, not a state-evaluation oracle. Do not repeat independent frontier keys, public-union reconstruction, complete-state graphs or GGM ancestor delegation. A compact solution would have to exploit original-source structure while preserving every qualifying witness and all three OR grounds, rather than claiming this abstract reduction instantiates source admission.

No original evidence, native signature, practical Build/Open, full-public QPT argument, malicious setup or endpoint change. R316/R225 unchanged; no material correction to a previously claimed secure construction. No ordinary PR comment. Head reread unchanged before preservation; unique path fetch returned NOT_FOUND 404. Contents create has no expected-head CAS; unique nonoverwriting path, verify returned commit and exact readback. No completion claim.

## Exact executed checker

Container Python standard library, exact source SHA256 6e1f4418de07c7afd857fbe9ca4856a5f46a3d4acf40f8887ccf2481496f0bf8. One tiny fixture per correctness/failure case, no sweep. The subset-atomic repair was rejected analytically for size and missing compression, not tested at larger scales.

~~~python
import hashlib, json, random
from itertools import combinations

def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def H(domain,*parts):
    return hashlib.sha256(domain+b'\0'+b''.join(len(p).to_bytes(4,'big')+p for p in parts)).digest()
def idx(i): return i.to_bytes(4,'big')
def frontier(row,n):
    row=set(row)
    def visit(i,lo,hi):
        s=set(range(lo,hi))
        if s<=row: return [i]
        if not s&row: return []
        mid=(lo+hi)//2
        return visit(2*i,lo,mid)+visit(2*i+1,mid,hi)
    return visit(1,0,n)
def build(rows,n,ctx,sigma,rng):
    k={i:rng.randbytes(32) for i in range(1,2*n)}
    return json.dumps({'n':n,'ctx':ctx.hex(),
        'rows':[[[i,k[i].hex()] for i in frontier(row,n)] for row in rows],
        'merge':{str(i):xor(k[i],H(b'merge',ctx,idx(i),k[2*i],k[2*i+1])).hex() for i in range(1,n)},
        'E':xor(sigma,H(b'payload',ctx,k[1])).hex()},separators=(',',':')).encode()
def raw_open(C,choices):
    c=json.loads(C); ctx=bytes.fromhex(c['ctx']); n=c['n']; keys={}
    for j in choices:
        for i,t in c['rows'][j]: keys[i]=bytes.fromhex(t)
    for i in range(n-1,0,-1):
        if 2*i in keys and 2*i+1 in keys:
            k=xor(bytes.fromhex(c['merge'][str(i)]),H(b'merge',ctx,idx(i),keys[2*i],keys[2*i+1]))
            if i in keys: assert keys[i]==k
            keys[i]=k
    return xor(bytes.fromhex(c['E']),H(b'payload',ctx,keys[1])) if 1 in keys else None

def is_cover(rows,n,cs):
    seen=set()
    for j in cs:
        if seen&set(rows[j]): return False
        seen.update(rows[j])
    return seen==set(range(n))
def honest_open(rows,n,C,cs): return raw_open(C,cs) if is_cover(rows,n,cs) else None
if __name__=='__main__':
    rng=random.Random(20261212); sigma=H(b'fixture',b'payload'); ctx=b'abstract-exact-cover'
    for name,rows in [('true',[(0,1),(2,3),(0,),(1,2,3)]),('false',[(0,1,2),(1,2,3)])]:
        C=build(rows,4,ctx,sigma,rng)
        choices=[cs for k in range(len(rows)+1) for cs in combinations(range(len(rows)),k)]
        valid=[cs for cs in choices if is_cover(rows,4,cs)]
        assert all(honest_open(rows,4,C,cs)==(sigma if cs in valid else None) for cs in choices)
        assert raw_open(C,range(len(rows)))==sigma
        print(name,'exact covers',len(valid),'raw all-row recovery',True,'capsule bytes',len(C))
    print('synthetic exact cover; deterministic fixture; no source or native signature')
~~~

Captured output:
~~~
true exact covers 2 raw all-row recovery True capsule bytes 722
false exact covers 0 raw all-row recovery True capsule bytes 647
synthetic exact cover; deterministic fixture; no source or native signature
~~~
