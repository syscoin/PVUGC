# Original-source cross-extraction via hash-commitment challenge switching (2026-12-09)

NONQUALIFYING constructive iteration. No WKEM or full-public security claim.

## Selection and provenance

Actual PVUGC PR #1 head 0352805ebe2ebbbff2573f3c934f6b31f3f20b9f, open/draft/unmerged, same-repo research/pq-wkem-validation-20260918. Read metadata, recent substantive comments through R225 and the exact-head SOURCE_CLIQUE_NEIGHBORHOOD_PREFLIGHT_20261209_638d2a7.md (blob b421f43897df7ae204ba6047fff89507a226f1c7). Narrow commit searches for "special soundness", "OR proof", "MPC-in-the-head", "transcript extraction", "sigma protocol", "projective hash", "self-reduction" returned no matches; not an exhaustive novelty claim. No web, outside literature, Core source change claim, code fixture or subagent. Static constructive preflight. New path absent at pinned head (NOT_FOUND 404); head rechecked.

Missing operation: witness-free classical-PPT Build_inc(x,S), public Open_inc(C,w)=S for every qualifying ORIGINAL w, same exact frozen safe native cancellation capability S; arbitrary full-public FALSE/hard-TRUE recovery or accepted forgery reduction.

Mathematical change versus R289/R303: replace independently reusable wire/occurrence labels with a fixed, binding commitment to one entire permuted instance and special-soundness extraction from two complete challenge responses. A response pair must share every commitment, not merely some local labels. This avoids assuming a compatible collection of independently opened gate labels is an original witness. Goal is to turn the original witness into an alternate response for a commitment to the *native* secret relation, so the ordinary explicit extractor returns S. Test the actual transcript coupling rather than assume an extractable adversary state, ideal secret evaluator, or another coefficient/packing layer.

## 1. Explicit hash-only transcript machinery

For a bounded canonical verifier R_x use an ordinary witness-preserving polynomial reduction to Hamiltonian cycle G_A. This is symbolic compiler input, not a new Core implementation. A valid original w maps deterministically to a cycle; decoding an actual cycle gives an original certificate. For native branch B use a distinct relation on a fixed-length byte string s: H("exact" || ctx || s)=d and NativeVerify(VK,M,s)=1. Builder knows S satisfying it, sets d accordingly. A witness-preserving reduction gives G_B. The digest check pins exact capability under collision/second-preimage assumptions; merely extracting some accepted signature does not prove exact recovery. This branch is used as a candidate release carrier, not an independent challenge or replacement for original evidence.

For each graph G choose random permutation pi of its n vertices and independent lambda-bit salts r_uv, one per unordered distinct vertex pair. Commit A_uv=H("edge" || ctx || branch || u || v || bit_uv || r_uv), where bit_uv is adjacency in pi(G). Lengths/encodings are fixed and domain-separated. Two responses to the SAME commitment array:

- challenge 0: (pi, all r_uv), check full array against pi(G).
- challenge 1: (cycle order, salts for its n edges), check each listed edge opens to bit 1 and order is a permutation of all vertices.

A pair of accepted responses to opposite challenges yields pi^{-1}(cycle), except if it supplies two unequal inputs to the same edge hash. This is a deterministic straight-line extractor on *actual supplied transcripts*, not a claim of extracting arbitrary QPT provers by rewinding. No simulator or QROM theorem is assumed by this identity.

A challenge-0 first-message simulator requires no witness: choose pi and salts and produce commitments and response. A challenge-1 simulator without witness can commit to a graph with a planted cycle, disclose its cycle response and hide remaining adjacency. That simulated first message is not thereby openable as a permutation of the actual G.

## 2. Concrete serialization and alternate response

Build chooses independent honest commitment arrays A,B for G_A,G_B, and publishes both challenge-0 responses Z_A0,Z_B0, the canonical relation/compiler context, d, VK,M, exact capsule ID. Set public initial challenge e=0, split a=b=0, and include this valid OR transcript. The standard XOR-composed OR challenge satisfies e=a XOR b; verifier checks the response for each branch under its respective split challenge.

With genuine w, Open can compute the cycle of G_A, permute it using Z_A0.pi, and take edge salts from Z_A0. It now has Z_A1, a valid opposite challenge response to A. It can output the alternate OR transcript for e'=1 using (a',b')=(1,0), Z_A1,Z_B0. The entire commitment arrays are fixed, so this is not an occurrence splice. It works for every original w without requiring all witnesses to share a cycle. The deterministic transcript extractor returns the original w (or another valid original certificate) from A. It does NOT return S from B: both B responses are the identical challenge-0 opening.

Attempted release rule: apply native-branch extraction Ext_B to the original and alternate transcripts, then wrap/recover S. This has no defined output on the honest alternate transcript, because the B challenge did not change. This is a correctness failure before any FALSE or hard-TRUE simulation. No functioning KEM API is claimed.

The exact challenge algebra for a single-bit change is

    (a XOR a') XOR (b XOR b') = e XOR e' = 1.

The two permissible cases are (delta_A,delta_B)=(1,0),(0,1). Standard special soundness of OR is inherently a disjunction of extractable branches, not cross-extraction of the other branch. Generalizing to vector challenges preserves this issue at every coordinate. Repetition does not force the native branch to change merely because the original witness permits changing the original branch.

## 3. Explicit coupling repair and preflight

Attempt to force b'=1 by adding a public check that the alternate OR transcript must retain a'=0. This would make native extraction possible given the alternate response. But the witness-based algorithm from Section 2 changes only A; it cannot produce Z_B1. In this serialization Z_B0 is already public. Any candidate public translator T(C,w) producing accepted Z_B1 would immediately solve the exact native secret relation by Ext_B(Z_B0,T(C,w)). This is a useful target formulation, not an implementation of T.

Try to construct T by making B's cycle response a deterministic function of A's cycle response with shared salts/permutations. If all native edge openings used by the translator are present in Z_B0 (they are), salt reuse alone does nothing: the untranslated missing object is a Hamiltonian cycle in G_B. For the natural copy/permutation translator f induced by a public vertex map, an honest cycle maps only if the native graph contains the mapped cycle. If f is a graph isomorphism and both inverse reductions are available, any original cycle indeed yields S, but creating such an f from arbitrary R_x and the independently chosen exact-secret predicate is the missing witness-preserving secret transfer. It is not supplied by independent standard NP reductions. A noninjective map that maps every original cycle to a native Hamiltonian cycle would need an additional proof and a concrete sampler; neither arbitrary relabeling nor an XOR challenge gives one.

Another concrete repair is to publish Z_B1 as an auxiliary fixed response and require Z_A1 in the honest Open routine. This fails full-public immediately: Z_B0 and Z_B1 are accepted opposite responses to the identical commitment. Any reader runs Ext_B directly and recovers an exact preimage/capability (up to the stated digest binding), no ORIGINAL certificate. This holds even if G_A is FALSE and without ever invoking Open. Hiding Z_B1 with a pad determined by Z_A1 instead requires a witness-free Build computing a pad usable from *every* original transcript, returning to the exact source-dependent common-release gap. A pad from the hash of one cycle transcript is not guaranteed identical for other valid cycles. Programming a random oracle on the entire unknown response set is not a classical-PPT real Build.

For a factorized multi-copy transcript repair with all B challenge-0 openings public, any publicly included accepted B challenge-1 response is itself a complete extraction witness for the native branch. Conversely if no such response is public, requiring a native challenge flip creates a new task: a public source-dependent response generator. Merely changing challenge parity, a public acceptance predicate, repetition or hash commitment placement cannot fill this operation. This observation is about this explicit transcript interface; it is not an impossibility theorem for all proof-based release constructions. No need to run larger graph fixtures or another round-count sweep.

## 4. Precise handoff

Potentially meaningful next direction: a genuinely coupled commitment sampler for A and B with a *constructive public* witness-to-native-response map, not an OR proof with independent branch commitments. Before scaling, write:

    Build(x,S) -> (C,Z_B0)
    T(C,w) -> Z_B1
    Ext_B(Z_B0,Z_B1) -> S

and an independently justified security reduction for arbitrary recovery, not only attackers voluntarily providing Z_B1. In particular an adversary may output S or a valid native signature directly; extraction from a supplied transcript pair is not a reduction from either event to an original certificate. A simulator that receives only x,d,VK,M must account for all shared commitment randomness and public translator material, native checking-key correlation, source-coin retention, auxiliary/sibling capsules and selective openings. The proposed transfer cannot simply be postulated as a new proof-system property already promising source-dependent common-value release. Standard hash binding or ZK simulations for individual transcripts do not establish this joint distribution. No classical special-soundness rewinding is lifted to QPT; QROM idealization would need separate argument.

All three original OR grounds preserved (strictly greater same-anchor exact BTC work, finite authenticated missing/invalid burn, qualified SYS inconsistency/tag fault at LC depth). No greater SYS work, canonical witness, second notary, retained issuer/source secret, group/lattice wrapper, independent puzzle as challenge, online service, opcode change or on-chain verifier. R316 remains coverage-only and R225 requires explicit slot-global or genuine activation-specific endpoint. All claim, source, maturity, DA, setup correctness/erasure, all-contribution opening, inclusion/censorship and multi-capsule obligations remain. No native signature, real source test, production change, deployment or qualifying notification.
