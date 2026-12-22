# Exact-cover atomic frontier release preflight — 2026-12-22 (nonqualifying)

## Selection and provenance

PR #1 at actual start 6e324557d245348a489a77434baa290e69d76599, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, substantive discussion tail (R153/R176/R177/R225), exact latest note DUAL_SEED_FUNCTION_SHARE_PREFLIGHT_20261222_c3ddd7a.md (blob 89cd27730cffe924747355b085233f6bb8075523), and COMMITMENT_FIXED_RESPONSE_TRANSFER_PREFLIGHT_20261222_ecddbf5.md at 867091e9e2e33f693fd93ef67ad7254528988583. Narrow searches for exact cover, Merkle frontier, multiset, smooth projective, garbled RAM, branching program and punctured PRF returned no matches; not proof of historical novelty. No external literature, new Core source claim, full PR diff, or source execution. Destination lookup at start returned NOT_FOUND HTTP 404.

Exact missing original-source operation: encode the entire authenticated bounded challenge relation, before future evidence exists, in a public representation that delivers the same frozen cancellation capability on every qualifying ORIGINAL certificate. The attempted mathematical change is to replace per-occurrence evaluator labels and additive trace corrections by atomic opaque subtree commitments to globally shared constraint resources. A valid original witness would select a disjoint exact cover of those resources. Root reconstruction is nonlinear, independent of the choice of disjoint cover, and setup requires no future witness. The original R289 split-label algebra is not used; the issue tested is whether subtree opacity and exact row ownership actually enforce disjointness, rather than permitting an adapted splice through a different interface. Do not treat exact cover as a replacement challenge relation: for a positive result a polynomial witness-preserving and extracting compilation of the whole original verifier (all three grounds) would be required. This run tests the proposed release carrier before investing in that compiler; the carrier must be secure for the compiled family, not just arbitrary easy examples. No generic NP claim.

## 1. Serialized candidate and correctness

Let U be a universe of N=2^d resources (pad if needed) and A_j its public candidate rows, with exact-cover witness J such that for each e in U the number of selected rows containing e is exactly one. Consider a binary Merkle tree over the fixed universe ordering. Builder samples independent uniform lambda-bit z_e and computes L_e=H(leaf,ctx,e,z_e); an internal node T_I=H(node,ctx,I,T_left,T_right) is indexed by its interval I. Domain-separated, framed hashes everywhere. K=Expand(pad,ctx,T_U). For each row publish the maximal dyadic subintervals fully contained in the row, with their subtree hashes. This is the minimal dyadic frontier for that row; no underlying leaf openings are needed for full subtrees. Serialize rows, interval-addressed tokens and C=S xor K, for S the frozen capability. Polynomial size in explicit row incidence. Each frontier disjointly covers its row. Build does not solve exact cover.

Open with an exact cover selects its row frontiers; these partition U into dyadic nodes. Repeatedly combine siblings to obtain T_U and return C xor Expand(pad,ctx,T_U). Every exact cover gets the identical root, hence S, without guessing a canonical cover or sharing a common private witness. Root correctness is exact by induction on the dyadic tree, not a random-oracle claim. The checker below uses a 32-byte synthetic S, deterministic fixture randomness and SHA256; general m-byte S requires an appropriately framed expansion. No native key or actual source signature is used.

## 2. Full-public failure of the candidate

Every subtree token for a given interval has the same value wherever it occurs. Dyadic intervals are laminar: two intervals are disjoint or one contains the other. Consequently the inclusion-maximal intervals of ANY collection of published frontiers partition the UNION of the rows. If the union of all rows is U, these maximal intervals partition U, whether or not any exact cover exists. An arbitrary inspector can discard contained/redundant tokens and hash siblings exactly as an honest opener. Equivalently, recursively start at the root; use an available token if present, otherwise recurse into both children. Complete union ensures that the recursion can reach available tokens on every path. The reconstructed root is exactly the setup root. No hash break, collision, key guess, source proof or oracle query log is required. This is an adapted splice of opaque subtrees by containment, not the low-degree or independent wire-label argument.

Explicit FALSE carrier: U={0,1,2,3}, A0={0,1,2}, A1={1,2,3}. Neither row covers U, and both overlap, so there is no exact cover. Published interval tokens include [0,2) from A0 and [2,4) from A1. These alone reconstruct the root, dropping the two other frontier intervals. The full public view therefore recovers S deterministically. An honest-code exact-cover test is irrelevant. This is a generic-carrier counterexample, not an assertion that these rows are a compiled Bitcoin/Syscoin instance or that every specialized compiler has this property.

## 3. Attempted repair: enforce row ownership and multiplicity inside the hash

A public row-level commitment to the complete frontier does not remove its component tokens from the public view. Instead hide them under a row key and require a merge of whole rows. An explicit per-row key in the capsule restores the same failure; an unknown row key prevents honest arbitrary-cover evaluation unless the evaluator gets a new source-dependent cryptographic opening. The original witness supplies row indices, not the builder's hidden row keys.

Try replacing each leaf label by H(leaf,ctx,e,j,z_e) for ownership j. A valid exact cover now selects one j_e per e. Distinct exact covers differing in owner at e have different framed leaf inputs. Equality of their root hashes implies a collision at a leaf or internal hash (assuming distinct encodings; follow differing child values up to the first equality). The common root property is therefore lost, absent a deliberately engineered collision or a different primitive. Merely dropping j from the parent hash does not make the leaf values equal. Using a universal correction to strip j from the leaf hash while exposing no component labels requires a public evaluator not given by ordinary hashes; exposing corrected tokens restores the union attack.

A multiplicity-aware multiset tree could encode leaf H(leaf,ctx,e,count_e,z_e), with count=1 for every accepted cover. This rejects overcounts in an honest algorithm but cannot protect an individual count-one token once it is publicly accessible. The root attack simply selects the count-one contribution for each element. To avoid this, a genuinely atomic row token would need a public opaque join:
  Join(T_A,T_B)=T_(A disjoint-union B)
with public serialized data, no access to individual removable contributions, and common T_U across all valid covers, without providing a way to obtain T_U using intersecting rows. A conventional Merkle hash of child token values implements an ordered binary history, not a canonical set join; even disjoint merges in differing order have different framed inputs and therefore distinct roots except collisions. A normal public canonical merge necessarily processes frontier components and the union attack applies to this particular instantiation. This does not rule out other nonblack-box or nondecomposable hash-only mechanisms.

For a possible boundary-state repair, a fixed universe decomposition can keep row ownership assignments for rows crossing each subtree boundary and only merge assignments with matching ownership. Explicitly tabulating all partial ownership states of width b costs up to 2^b; there is no established polynomial-width decomposition for the actual source verifier. Moreover a public table must cryptographically gate access to an entire ownership-consistent state, not expose per-boundary bits, or the earlier switching regression returns. Do not pursue width tuning or another fixture before constructing that opaque join and its joint simulator. No general width lower bound or impossibility result is asserted.

## 4. Executed finite diagnostic (not a security proof)

Container CPython executed the following exact script. SHA256 of script bytes: 1c4073747ce5947e7aff73616a32ac2113afb29cdf5cb84c5943f99af201988e. The fixture specifically tests subtree opacity/containment after replacing local wire labels, not parameter scaling.

```python
import hashlib
from itertools import combinations

def H(tag, *xs):
    return hashlib.sha256(tag + b''.join(len(x).to_bytes(4,'big')+x for x in xs)).digest()
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def pos(a,b): return a.to_bytes(4,'big')+b.to_bytes(4,'big')
ctx=b'frontier-preflight-test-only'

def build(rows, n, seed, S):
    nodes={}
    def rec(a,b):
        if b-a==1: v=H(b'leaf',ctx,pos(a,b),H(b'test-seed',seed,pos(a,b)))
        else:
            m=(a+b)//2
            v=H(b'node',ctx,pos(a,b),rec(a,m),rec(m,b))
        nodes[a,b]=v
        return v
    root=rec(0,n)
    def frontier(row,a,b):
        if all(i in row for i in range(a,b)): return {(a,b):nodes[a,b]}
        if not any(i in row for i in range(a,b)): return {}
        m=(a+b)//2
        return frontier(row,a,m)|frontier(row,m,b)
    return [frontier(r,0,n) for r in rows],xor(S,H(b'pad',ctx,root))

def recover(tokens,n,masked):
    known={p:v for t in tokens for p,v in t.items()}
    def rec(a,b):
        if (a,b) in known: return known[a,b]
        if b-a==1: raise ValueError('incomplete')
        m=(a+b)//2
        return H(b'node',ctx,pos(a,b),rec(a,m),rec(m,b))
    return xor(masked,H(b'pad',ctx,rec(0,n)))

def exact(rows,n,ids):
    return all(sum(i in rows[j] for j in ids)==1 for i in range(n))
def open_honest(rows,n,ids,tokens,masked):
    if not exact(rows,n,ids): raise ValueError('not exact')
    return recover([tokens[j] for j in ids],n,masked)

S=H(b'test-capability',b'not a native signature')
seed=H(b'test-only',b'not production randomness')
rows=[{0,1},{2,3},{0,2},{1,3}]
t,c=build(rows,4,seed,S)
assert open_honest(rows,4,[0,1],t,c)==S
assert open_honest(rows,4,[2,3],t,c)==S
print('two distinct exact covers: same payload')
rows=[{0,1,2},{1,2,3}]
t,c=build(rows,4,seed,S)
assert not any(exact(rows,4,ids) for k in range(3) for ids in combinations(range(2),k))
try: open_honest(rows,4,[0,1],t,c)
except ValueError: pass
else: raise AssertionError('invalid cover accepted')
assert recover(t,4,c)==S
print('FALSE exact-cover instance: all public frontier tokens recover payload')
print('frontier positions:',[sorted(x) for x in t])
```

Captured stdout, exit 0:
```
two distinct exact covers: same payload
FALSE exact-cover instance: all public frontier tokens recover payload
frontier positions: [[(0, 2), (2, 3)], [(1, 2), (2, 4)]]
```

## Disposition and handoff

Reject this Merkle-frontier carrier and simple ownership/multiplicity repairs; the direct classical inspector already defeats generic FALSE hiding. No joint simulator can simulate away S in that counterexample. Do not count exact-cover correctness as original release progress. An atomic join would have to be actually serialized, nondecomposable under arbitrary inspection, generated before source evidence, proven jointly with source authentication and independent hash/native assumptions (not assumed as a new common-value primitive). The next iteration should avoid additional exact-cover table or width experiments absent such a mechanism. No original certificate extraction, complete source compilation, malicious setup, QPT reduction, native signature or same-message forgery theorem, or related-capsule security. R316 maturity/ancestry and R225 native slot scope unchanged; the three independent grounds remain required; no greater Syscoin work, additional notary, online issuer, or on-chain source verifier. No ordinary PR progress comment or qualifying notification. Preservation is not progress.
