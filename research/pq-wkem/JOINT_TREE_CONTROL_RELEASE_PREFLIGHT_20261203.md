# Joint-public two-tree control release — preflight, 2026-12-03

NONQUALIFYING. Static construction/repair iteration; no completed original-source WKEM, source or native security theorem, or ordinary PR comment.

## Selection and provenance

Actual PR #1 start and rechecked head 3f56fa650a9b2bfd7d50e98528406f146018999d, branch research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments (including R176/R177/R225), exact head commit file metadata, WHOLE_PREDICATE_DUAL_CIRCUIT_RELEASE_PREFLIGHT_20261203.md (blob df54aded72e6d4dd32741d40cde48632c0229e04), and COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md at that head. Destination was absent (404). No web, new Core claims, external agents or executed checker. This is an analytical iteration; no archival novelty claim.

Missing operation: witness-free Build(x,S) and public Open(C,w) returning the identical frozen native cancellation capability S for every qualifying ORIGINAL witness w, with source authentication cryptographically controlling recovery. Mathematical change from the closest preceding dual-circuit local gate orientation and R289's mixed wire labels: evaluate TWO coupled PRG trees on the same complete source witness, and encode the secret into a final *joint* correction word rather than a public gate's acceptance orientation or a collection of independently usable local labels. The desired control difference appears only at leaves whose full source verifier accepts. Intermediate control differences are allowed and do not constitute releases. The question is whether a shared final correction can be generated without solving for a witness and remain hidden given BOTH public tree keys. Ordinary single-key distributed point function (DPF) privacy would not suffice. No generic FSS, related-key PRG, private evaluator or oracle giving a constrained key is assumed.

## 1. Explicit diagnostic carrier

Grant the original bounded deterministic Boolean verifier V_x on padded m-bit ORIGINAL evidence, including the three independently sufficient branches. This is an interface, not an implemented source compiler. Use a domain-separated hash expansion G to obtain two child seeds and control bits from a lambda-bit seed. Each tree starts from its own public root seed and control bit. At each depth and on each input bit, expand the seed, select the indicated child, and conditionally XOR the published seed and control correction words using the previous control bit. Both root keys and all corrections are public. Write (a(w),u(w)),(b(w),v(w)) for the two final states. Let F be a separate hash expansion to L bits, the capability length. Publish a shared final word D. Define the candidate raw opening (no honest-code verifier check):

    Y(w) = F(a(w)) XOR F(b(w)) XOR ((u(w) XOR v(w))*D).

This evaluator is classical PPT, using O(m) expansions per tree with per-depth correction words. Its output is the XOR of the two conventional control-corrected output shares. Target correctness is Y(w)=S whenever V_x(w)=1; a convenient sufficient rejecting condition is Y(w)=0 for V_x(w)=0. Rejecting output zero is a design choice for this diagnostic, not a requirement on a genuine KEM. Setup must sample the roots and corrections without knowing future w. All tree states for a supplied path are public computations, not hidden oracle answers.

One tempting sufficient invariant is:

    rejecting leaf: a=b, u=v;
    accepting leaf: u XOR v=1, F(a) XOR F(b)=M,

for one common L-bit mask M fixed by Build. Then D=S XOR M gives exact every-witness correctness. The rejecting invariant is conventional pair cancellation; the accepting invariant is the new required operation. It is *not* established merely by running V_x(w) to set the control bits. Build also has to construct the correlated accepting seed pairs. For arbitrary public states, correctness at two accepting w,w' with differing masks is impossible for a single D under this invariant.

## 2. Point-function adaptation does not construct the set carrier

For a known single target alpha, the usual per-level construction can expand both seed states along alpha, compute a seed correction that equalizes the losing child, and choose control corrections so the losing branch has equal controls while the chosen branch has different controls. At equal seed/control state both later expansions and corrections remain equal, so every off-target leaf cancels. At the known target leaf, Build can compute its actual pair, set D=S XOR F(a(alpha)) XOR F(b(alpha)), and recover S at alpha.

This is a useful algebraic reference for the same public evaluator. With both keys public, the special target is also discoverable by expanding both children and following their control-bit difference at each level. That discovery would yield an ORIGINAL certificate if alpha were already a qualifying original witness, so it is *not* asserted to be an unauthorized hard-TRUE attack under that premise. The actual issue is that generating the correction tape requires knowing alpha; moreover this opens only at alpha, not at every original witness. A trie of known accepting points would require enumerating its relevant branching states and producing terminal corrections. It is neither a witness-free source compiler nor a justified PPT construction for the original relation. No point-function privacy theorem transfers to this joint-public target.

## 3. Repair attempt: run the source verifier at the terminal join

Try leaving both trees live along every input path and enforcing the control difference only at the final decision. The opener can run the full original V_x(w) publicly. To get the accepting invariant above, try replacing the accepting leaf seeds by a fixed pair A,B chosen during Build. Then D=S XOR F(A) XOR F(B) works for every qualifying w, even if there are many unrelated witnesses.

The obvious serialized implementation is:

    if V_x(w): return (A,B,1)
    else: return (Z,Z,0)

where Z is any common public seed and the last component is the joint control. Both the branch and the seed constants are part of the serialized evaluator. This changes the per-level point correction to a global source-dependent join; it gives exact algebraic correctness and polynomial Build/Open, but S is recovered directly from D and the publicly serialized A,B, even for identically false V_x. There is no source certificate, hash inversion, label splice, or gate-majority inference in that recovery. Hiding the constants by publishing their hashes does not help if those hashes suffice to evaluate F; otherwise it removes the honest evaluator's ability to obtain the required seeds. Merely requiring the honest interpreter to execute the verifier before touching the constants does not change the public distribution.

A second repair keeps accepting seeds dependent on w, without a fixed public reset pair. If final control difference is V_x(w), the necessary public path-specific correction for exact accepting outputs is

    D_w = S XOR F(a(w)) XOR F(b(w))     when V_x(w)=1.

The roots/tapes are public, so a public generator for D_w on *every* w cannot rely on the secrecy of its leaf mask from an adversary holding that w. If the generator works by storing a universal D plus an ordinary publicly computable mask adjustment, then on accepted leaves the adjustment must normalize the same common mask. If that adjustment also exposes the common mask on rejected leaves or via public constants, recovery follows immediately. If it is available only for valid leaves, the gate protecting it is the missing source-dependent release, not ordinary PRG evaluation.

For independently random accepting leaf seed pairs with all four seed/domain inputs distinct, ideal independent L-bit hash outputs give probability 2^-L that their XOR masks agree. This is a conditional random-oracle diagnostic for independent unprogrammed inputs, NOT a theorem for adaptive seed selection, correlated DPF states, concrete SHA or arbitrary QPT attackers. In particular correlated seeds could invalidate independence, and a genuine new construction might exploit that. The common-mask condition is the equation that would then need an explicit witness-free generator and proof.

A direct public per-leaf correction table avoids the equal-mask issue for enumerated leaves, but Build must know which leaves qualify and write each applicable correction. This abandons practical witness-free construction in the intended large source space. Replacing it with a succinct public evaluator merely returns to the missing gate unless the actual encoding is provided.

## 4. Joint simulator and next operation

No simulator closes the terminal-reset candidate. The adversary reads the serialized accepting reset pair, computes F(A) XOR F(B), and unmasks D in the real joint view regardless of source validity. A simulator outputting an independent D does not reproduce that relation to the fixed native capability, whose verification key and exact message are public. This does not depend on whether individual root seeds, per-level words or hash outputs have pseudorandom marginals. The point carrier has a different issue: its publicly extractable target must be known at setup and cannot stand for all possible future ORIGINAL evidence. No full public simulator or arbitrary hard-TRUE extraction theorem for a source-constrained multi-leaf correction carrier follows from either case.

Next equation: find a witness-free, serialized classical-PPT coupling of the two public state evolutions with a common *unexposed* accepting mask M, such that every original source path reaches a pair with F(a) XOR F(b)=M, while the joint keys and all publicly accessible nonqualifying evaluations do not reveal M. Alternatively construct path corrections whose joint security can be established from an independently justified hash primitive, not an assumed WE-equivalent correction evaluator. In either case a straight-line or otherwise valid QPT full-view recovery argument must cover all auxiliary data and sibling capsules; a single-key DPF simulation is insufficient. Do not enlarge a point-function fixture or sweep correction widths absent a new mechanism. This preflight does not assert an impossibility for all tree carriers, FSS or hash-only WE.

All original challenge branches, exact claim and source relevance, mature authenticated ancestry, finite burn refutation and tag-fault carrier typing remain intact. No changes to source or maturity policy are proposed. R316 remains a coverage regression; R225 slot-global versus activation-bound endpoint, useful one-honest N-of-N setup, all-contribution release, malicious source randomness retention, exact native same-message security and related-capsule exposure remain unaddressed. No native signature or actual source Build/Open was constructed; preserve the failed candidate only. No notification-gate claim.
