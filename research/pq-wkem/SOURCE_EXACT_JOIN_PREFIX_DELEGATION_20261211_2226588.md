# Exact source separator join with prefix delegation — 2026-12-11

NONQUALIFYING construction/repair iteration. syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 22265882180307639d59eb581e451e3a51f27eea. Read PR metadata, last substantive comments through R225, exact head file SOURCE_STREAM_FINGERPRINT_FS_20261211_155454f.md (blob ba40600568baa8af492b8a3b516ec3cd67e9edcd) and immediate predecessor SOURCE_CONDITIONAL_2SAT_BACKDOOR_20261211_2fa92df.md at 155454f7a03e811517753e6b32d8e7b92c6c7693. No web, Core changes/claims, agents, native signature test, other repo, or whole PR diff.

## Selection and explicit attempted release layer

The missing operation is a public token that combines two actual authenticated source fragments at the exact same separator assignment, ultimately returning the same frozen native capability for every ORIGINAL witness. Unlike the previous streaming fingerprint, use the *exact* separator, not an additive syndrome. Unlike independent local labels in R289, the join consumes two labels for the same separator, not just two successful child predicates. The proposed compression is GGM prefix delegation of labels for a separator domain, rather than an explicit exponential state graph. The relevant target is a recursive verifier decomposition: each child enforces all local constraints in its subtree, shared input/trace coordinates must agree exactly on the separator y, and existentially eliminated coordinates can differ among witnesses. This is an attempted cryptographic layer for the unchanged ORIGINAL relation (all three OR grounds), not a claim that the actual Bitcoin/Syscoin verifier has a small decomposition or that its source leaf labels are available.

Consider a single join J with child predicates L(y,u), R(y,v), y in {0,1}^n. At this node, genuine matching child evidence is necessary for the join. With independent random seed roots k_L,k_R and a typed hash-based GGM expansion, let k_C(p) be the descendant seed at binary prefix p. Suppose the two children expose compressed prefix labels: upon successful local evidence (y,u), return k_L(p) where p is a public cover prefix of y; similarly right returns k_R(q). Covers could describe locally admissible assignments or even exact existential child support. For each compatible p,q (one prefix of the other), let t be the longer prefix. Build publishes

    D_(p,q) = r XOR H_join(ctx,p,q,k_L(t),k_R(t))

where r is the desired common output pad, with context, typed tables and sigma XOR H_payload(ctx,r). Open takes actual child witnesses, obtains their prefix labels, expands the shorter-prefix seed to t, and recovers r. Every pair of genuine matching witnesses, whatever its internal states, gives the same pad. Build of this join table is classical PPT in cover size; parent label provisioning by this method remains the proposed recursion. A complete recursive compiler and the original source leaf release have NOT been constructed.

Exact leaf labels and exact joins (without delegation) would not accept a left label at y0 and right label at y1 by merely reusing the two labels at different coordinates. This is the mathematical change tested here. However prefix compression itself changes the possession semantics.

## New regression: possession is not existential support

Even an EXACT cover of existential support is insufficient for delegating a GGM seed. If a child releases k_C(p) using one known original fragment at y0 in p, this immediately gives k_C(y1) for every descendant y1 in p, without knowing a child fragment at y1. The join then accepts two labels indexed by exactly the same y1; the attack is no longer a mismatched-index label splice, but expansion of one authentic label to a different index. Hash domain separation, exact typed equality checks and public native VK cannot distinguish the expanded label from the intended one.

Counterexample to the compression as a general compositional layer: take n=1, L(0,u) true for the empty string; L(1,u) iff H_pre(u)=d; R(y,v) true iff y=1 and v empty. In an ideal experiment sample an independent uniform lambda-bit preimage, publish d=H_pre(preimage), with the preimage never given to Build or adversary. Then the exact existential supports are {0,1} and {1}. The compact prefix covers are {epsilon} and {1}. All full original witnesses for this abstract relation require a preimage at y=1. A party holding only the easy L(0,empty) and R(1,empty) obtains the delegated left root and right leaf seed. It expands the root along 1, and the actual D_(epsilon,1) releases r. It does not invoke any honest check for a matching witness. This algebraic recovery holds for every sampled d, even when finding an actual preimage is hard in the ideal model. No proof of a concrete SHA break or actual BTC/SYS hard-TRUE instance follows. The preimage relation is a synthetic counterexample to the proposed generic subcompiler, not a substitute for the source evidence or a new puzzle in the bridge.

This distinction matters even if false support is excluded perfectly: nonempty intersection of *existential* supports is not possession of a qualifying source witness. It also applies if a malicious source retains other child openings, since possessing any one opening under the delegated prefix gives every descendant label regardless of that opening's actual separator. Do not assume that hiding the cover annotations or using a public metadata equality check repairs it.

## Repair attempt: point-only labels, correlated leaves

Do not disclose an ancestor seed. The minimally corrected interface would release a single point label A_y from the left child and B_y from the right child for the actual separator assignment only. Independent leaf PRFs with per-point correction D_y=r XOR H_join(ctx,y,A_y,B_y) avoid the specific prefix amplification; a table for all n-bit values costs 2^n. Using H_join on the point does not fix compression if ancestor seeds are still disclosed: the adversary can derive the exact point leaves.

Try eliminating the correction table entirely with correlated leaves. Choose secret seed k and r, define A_y=H_A(ctx,k,y) and B_y=A_y XOR r. The join simply XORs the two exact point outputs. For an independently random label function, on any two fixed disjoint sets of left/right observed indices the complete observed labels are jointly uniform and independent of r. This is because each sampled underlying A_y occurs at most once, possibly translated by r. The statement is conditional on *actual* point-only access and fixed disjoint domains, not an adaptive full-public QROM theorem, source derivation proof, or generic solution. A matching index reveals r as designed. This conditional interface is not the missing algorithm, and should not be counted as an advance over R303 or the earlier split-mask work.

The attempted repair runs into the concrete recursive provisioning equation: a parent output label is a function of all its separator coordinates, while children know only their own projected separator coordinates. For the correlated-XOR proposal, if two independent bits i,j of the parent separator occur only on the left and right respectively, and all other coordinates are fixed, any decomposition into child functions f(i) XOR g(j) satisfies

    A_00 XOR A_01 XOR A_10 XOR A_11 = 0.

A random point-label function has that identity with probability 2^-lambda, not certainty. Even an ideal correlated leaf interface at one join does not automatically compose across projection/elimination. Adding a public correction for every (i,j) generalizes to the per-point table; replacing the parent label by a separable function reintroduces algebraic mixing concerns and is not a proposed repair. For arbitrary separators, copying all coordinates into both children reintroduces the large separator at source leaves; giving them a GGM seed reintroduces the demonstrated amplification.

The next equation, not a claimed interface, is a polynomial-size public token compiler that gives a point-only label for a large exact separator with original fragment possession enforced, composes across projection of internal variables and joins, and is jointly simulatable with all checking keys, capsule/native correlations, auxiliary inputs and sibling capsules. Merely using DPF/FSS shares for the same index is not this compiler: anyone given a share's complete evaluation key can obtain that share at arbitrary indices; provisioning only the actual witness-dependent point is the missing operation. Reject prefix-seed widening, existential-cover delegation and public point-evaluation keys without a mathematical change. No full-source release or independent security reduction obtained.

## Executed bounded checker

Python standard library, deterministic SHA256 fixture. The digest is the standard SHA256("abc") test vector, NOT a hard sampled instance. The fixture does not use a preimage in Build or recovery and only checks the capability-expansion identity; comments mentioning a sampled secret describe the theoretical experiment above, not actual sampling. No actual original verifier, source-fragment authentication, full capsule, QPT attack/reduction, or native signature. Exact executed code (SHA256 of file e672865a6c56157e86bb38e27faf1cb3b018a5964f4a490c735aa8633428628d):

~~~python
import hashlib

def h(tag,*parts):
    data=tag.encode()+b'\0'+b''.join(len(p).to_bytes(4,'big')+p for p in parts)
    return hashlib.sha256(data).digest()
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def derive(seed,path):
    for bit in path: seed=h('GGM',seed,bit.encode())
    return seed
ctx=b'join-regression-v1'
left=h('fixture',b'left'); right=h('fixture',b'right'); pad=h('fixture',b'pad')
# Local fixture: Left(0,w) iff w=empty. Left(1,w) iff SHA256(w)=d.
# Right(y,w) iff y=1 and w=empty. The sampled secret is used only to
# confirm the fixture is true, not as input to Build, Attack or Open.
d=bytes.fromhex('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
def left_pred(y,w): return (y=='0' and w==b'') or (y=='1' and hashlib.sha256(w).digest()==d)
def right_pred(y,w): return y=='1' and w==b''
# Claimed exact existential supports: left {0,1}, right {1}.
# Left's empty-prefix seed is released by the easy local row.
# Right's point seed is released by its known local row.
assert left_pred('0',b'') and right_pred('1',b'') and not left_pred('1',b'')
# Actual serialized correction for the only overlapping prefix pair: ('', '1').
q='1'
mask=h('join',ctx,q.encode(),derive(left,q),derive(right,q))
C=xor(pad,mask)
# The attacker knows only the easy Left witness and the Right witness, not
# any Left witness at y=1. It uses the delegated prefix capability as-is.
public_left_seed=left; public_right_seed=derive(right,'1')
recovered=xor(C,h('join',ctx,b'1',derive(public_left_seed,'1'),public_right_seed))
assert recovered==pad
# Compare a point-only token for the easy local row. Merely treating it as
# the other point label, or expanding it one extra level, fails here.
leaf0=derive(left,'0'); leaf1=derive(left,'1')
assert leaf0!=leaf1 and derive(leaf0,'1')!=leaf1
assert xor(C,h('join',ctx,b'1',leaf0,public_right_seed))!=pad
assert xor(C,h('join',ctx,b'1',derive(leaf0,'1'),public_right_seed))!=pad
# Alternative correlated leaf labels, no explicit join correction at all.
# For equal indices, XOR yields the fixed pad; unequal indices do not here.
A=[h('leaf-A',ctx,left,bytes([i])) for i in range(2)]
B=[xor(a,pad) for a in A]
assert all(xor(A[i],B[i])==pad for i in range(2))
assert all(xor(A[i],B[1-i])!=pad for i in range(2))
print('prefix_release_without_matching_left_witness',recovered==pad)
print('point_token_naive_switch_releases',False)
print('correlated_point_equal_index_releases',True)
print('correlated_point_unequal_index_releases',False)
print('scope: deterministic SHA256 fixture; no original source, QPT reduction, or native signature')
~~~

Captured output:

~~~
prefix_release_without_matching_left_witness True
point_token_naive_switch_releases False
correlated_point_equal_index_releases True
correlated_point_unequal_index_releases False
scope: deterministic SHA256 fixture; no original source, QPT reduction, or native signature
~~~

The fixture has one fixed compatible prefix pair, typed by the fixture context and q only; the general formula includes both p and q explicitly. The deterministic fixture tests only the mathematical widening, not a full serialization. No qualifying notification or ordinary PR comment. R316 and R225 corrections unchanged. Head reread unchanged and unique path absent (404) before contents create; contents create has no expected-head CAS, nonoverwriting unique path only. No production changes.
