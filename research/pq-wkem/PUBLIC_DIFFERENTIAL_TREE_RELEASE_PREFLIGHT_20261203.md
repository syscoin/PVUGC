# Public differential-tree release — construction preflight (2026-12-03 UTC)

NONQUALIFYING. Static derivation and attempted repair of a hash/PRG tree candidate. No secure original-source encoder, native signature, real source verification or QPT recovery theorem.

Provenance: actual PR #1 start and rechecked head af57c4733192e82f0432ebdbe18c4e3b56c76131, open/draft/unmerged, syscoin/PVUGC branch research/pq-wkem-validation-20260918. Read PR metadata, last five substantive comments (including R225), exact head commit file list, NONCOMMUTATIVE_OCCURRENCE_PRODUCT_PREFLIGHT_20261203.md (blob a372cd6ca03b6080b54b6fa87457d3db883fa724), LAZY_NAMESPACE_GARBLING_PREFLIGHT_20261203.md and PRECOMMITTED_MPC_VIEW_COVER_PREFLIGHT_20261203.md. Scoped commit searches for function secret sharing, distributed point function, DPF and GGM returned no results; not a novelty guarantee. Destination absent at rechecked head (404). No web, Core reads, full PR diff, or new source-consensus assertions.

## Selection and explicit mathematical change

The missing operation is classical-PPT witness-free Build_inc(x,S), with serialized public Open_inc(C,w)=S for EVERY qualifying ORIGINAL witness and full-public FALSE/hard-TRUE recovery/forgery security. The closest attacks are R289 occurrence splicing and the preceding explicit permutation-row commutator attack. Instead of exposing independent wire labels or invertible row maps, try a correlated pair of forward-only PRG trees. A single complete address drives BOTH trees, and a terminal differential yields the setup-selected key. The intended repair is to make all rejected paths cancel by paired state evolution, without exposing a separate accepting label or algebraic inverse. This is a different mechanism from a private coefficient evaluator. It is not sufficient to invoke ordinary single-key function-secret-sharing security, because both trees are public. The following explicit candidate is a preflight, including its source-binding repair; no larger fixtures are warranted if it fails.

## 1. Actual paired-tree equations

Let G expand a lambda-bit seed into two lambda-bit seeds and two control bits, using domain-separated hash/PRG expansion. For clarity use a length-m binary address a and one terminal target K (lambda bits); D=S XOR ExpandHash(ctx,K,|S|). These equations are an independent derivation of the standard distributed point-function shape, not a new FSS primitive.

Each party j has state (s_j,t_j) at a node. Start with independent seeds s_0,s_1, controls t_0=0,t_1=1. For each level i the common correction is (c_i,d_i,0,d_i,1), where c_i is a lambda-bit string and the d terms are bits (the last subscripts denote the two children, not additional components). Write G(s_j)=(u_j,0,u_j,1,v_j,0,v_j,1). For child b the public update is

    s'_j = u_j,b XOR (t_j * c_i)
    t'_j = v_j,b XOR (t_j * d_i,b).

Here multiplying by a bit selects the all-zero value or the operand. Build follows the designated address a. At each level let k=a_i and l=1-k, and choose

    c_i = u_0,l XOR u_1,l
    d_i,b = v_0,b XOR v_1,b XOR [b=k].

As long as the kept-path controls differ, the losing child has equal seeds and equal controls, and the kept child has different controls. Once states are equal, deterministic public updates keep them equal on every common continuation. At the final kept state set

    c_fin = K XOR H_F(ctx,s_0) XOR H_F(ctx,s_1).

For a supplied address p the paired public evaluation outputs

    J(p) = H_F(ctx,s_0(p)) XOR H_F(ctx,s_1(p))
           XOR ((t_0(p) XOR t_1(p)) * c_fin).

Thus J(a)=K and J(p)=0 for every other address. Build and evaluation are explicit polynomial algorithms for a known address. The paired deterministic traversal eliminates the *prescribed* independent row-switching attack: different choices cannot be combined into the same traversed address by the prescribed algorithm. No algebraic inverse of G is needed. But the construction must survive arbitrary access to both serialized trees.

## 2. Full-public extraction, independent of source witness

A classical attacker starts at the two published root states and evaluates BOTH possible child updates at each level. Exactly one pair of updated controls differs; follow that child. The invariant above proves inductively that this reconstructs a and the terminal kept states in O(m) PRG expansions, even if the point a was intended to be hidden. The attacker computes J(a)=K and recovers S from D. This uses neither inversion of G, hash collisions, multiple incompatible original witnesses, internal attacker traces, nor the noncommutative-row quotient. It works with ideal independent random-function expansions as well as concrete deterministic G. Single-key FSS secrecy is irrelevant to this joint-key view.

In particular, attempting to place the address in a fixed known source commitment, or to encode an acceptable digest prefix rather than raw evidence, does not solve the original problem. Even if a has a hard-to-find authenticated preimage, the attack computes K from the two trees without one. A point function on the raw evidence itself instead requires Build to know that evidence and does not accept every future valid witness. A sum or OR of separately published point-key pairs exposing the same native capability is already defeated by extracting any exposed nonzero component. Enumerating all valid witnesses is not a PPT original compiler.

## 3. Attempted repair: defer the differential into ORIGINAL-source-keyed controls, not raw digest address

To remove the above control-bit differential test, attempt to conceal the correction bits, not merely the terminal key. Let z_i(w) be the prefix of a canonical address derived from the complete original witness (including the original relation's authenticated claim, source, deadline, and depth information). Replace d_i,b by a hidden correction wrapped as

    E_i,b = d_i,b XOR bit(H_C(ctx,i,b,z_i(w),w)).

A correct public Open would unmask E_i,b with the actual w, then update the paired states. This does not assume an evaluator that keeps the control states inaccessible. The precise Build equation is to generate ONE fixed serialized E_i,b before w is known, with the correct correction for every original w that must traverse that node. A correction computed for one selected w is not a solution. For two w,w' at the same address prefix and with the same required d_i,b, correctness requires

    bit(H_C(ctx,i,b,z_i(w),w)) =
    bit(H_C(ctx,i,b,z_i(w'),w')).

Independent domain-separated hashes do not enforce that identity. Using the full lambda-bit value to wrap a padded correction makes accidental equality even less likely, not a repair. Reducing the mask input to the public traversed prefix makes the correction available to the differential attacker from section 2. Giving separate ciphertexts for every raw original witness is again exponential and requires the builder to predict future evidence. A public proof of validity of w followed by unmasking a public correction is merely an honest-code gate; an attacker skips the check.

The proposed masked-control repair consequently fails *before* simulation: the fixed correction equation is not constructible from the allowed inputs. It cannot be repaired by an independently hidden pad, unless an actual public source-dependent operation translates EVERY valid w into the needed correction without giving it to arbitrary prefixes. That would be the missing cryptographic operation, not an application of existing FSS.

A more substantial alternative would be a jointly public, correlated two-tree generator with distinct states on rejected subtrees and cancellation only at terminal output, so no efficiently computable local equality predicate identifies live subtrees. For this alternative the exact constructive requirement is to generate the two compact state descriptions and shared update data without knowing any original witness, such that J(w)=0 (or hides K) for rejected w and J(w)=K for every accepted w. Ordinary independent PRGs provide no mechanism for the required correlated terminal functions across all descendants. Explicitly publishing both deterministic expansions and a separate per-path correction J_corr(w)=F0(w) XOR F1(w) XOR K*V_x(w) merely moves the secret-bearing conditional program into J_corr; a circuit containing K in clear, or an ideal hidden evaluator, does not construct it. No proof that such a different generator is impossible is claimed.

## 4. Handoff and scope

Reject this explicit paired-tree candidate and its source-keyed control wrapper. Do not run a larger DPF fixture, change PRG lengths, or mask the public difference bit with another prefix hash. The next operation would require compact witness-free correlated terminal cancellation *without* public state equality or a setup-known set of source witness leaves, and a joint simulator rather than one-key FSS security. It must solve the original relation, not an address-only preimage puzzle. No new generic impossibility theorem, arbitrary-QPT extraction, QROM programming argument, concrete SHA reduction, or native same-message forgery result. Static derivation only, no checker executed or performance claim.

All three ORIGINAL OR grounds remain unchanged: exact same-anchor greater BTC cumulative work, finite authenticated burn refutation, and qualified relevant SYS inconsistency/tag fault at LC depth. R316 stale-reference coverage only; no LC defect asserted. No new #609 source assertion. R225 slot-global veto versus genuinely activation-bound native message, one-honest N-of-N setup and erasure, capsule correctness/DA before irreversible funding, and timely admissible inclusion remain mandatory. No online issuer, retained source secret, fake work, unrelated preimage, lattice/group foundation or source verifier on Bitcoin was introduced. No ordinary PR comment or user notification; this note/publication is not research completion.
