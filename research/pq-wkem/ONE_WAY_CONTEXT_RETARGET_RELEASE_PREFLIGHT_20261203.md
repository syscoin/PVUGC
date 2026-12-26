# Non-reversible whole-context garbling retarget — preflight, 2026-12-03

NONQUALIFYING. Static construction/repair iteration; no ORIGINAL-source Build/Open, full-public QPT security or native forgery reduction. No ordinary PR comment.

## Selection and provenance

Actual PR #1 head at start and pre-write recheck: 93d768b1ce43d6ce75759890a9f45e242eeb6983, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments R176/R177/R225, exact head commit metadata and JOINT_TREE_CONTROL_RELEASE_PREFLIGHT_20261203.md (blob 2e99a173e03ae319ac8a728736f0d322f15dd32b), plus exact-version COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md and PAIRED_CORRECTION_SOURCE_RELEASE_PREFLIGHT_20261203.md. A narrow commit search for "branching program" returned no matches; not an archival novelty claim. New destination absent (404). No external literature, web, new Core claims, agents, or executed checker. The algebra and restricted QROM experiment below are analytical, not a measured security experiment.

Missing original operation: witness-free serialized classical-PPT Build(x,S), public Open(C,w)=S for every qualifying ORIGINAL certificate, one frozen native cancellation capability. The mathematical change relative to R289 occurrence splicing and reversible context frames is to bind all input and intermediate labels to ONE entire canonical original witness context t=H(ctx,w) using a non-invertible hash transformation, and require public retargeting of the garbled gate ciphertexts without exposing their base labels. A row from one t cannot simply be translated into another by undoing a public affine frame. This is a candidate operation, not an assumption that source-derived labels already exist. The previous two-tree correction experiments sought a common final pair; this experiment instead tests a whole-context retargeter at the first nonlinear gate, then attempts to remove the retarget equation using row-defined labels. Reject any repair that merely publishes the original labels or independent context keys. Preserve the whole original verifier, including the three independent OR branches and source relevance/maturity.

## 1. Exact gate interface and proposed hash-only retarget

For one garbled row with lambda-bit input labels a,b and output label o, choose independent uniform labels in this diagnostic, and distinct hash domains for roles and pad types. Publish the base row

    C0 = o XOR P(a,b).

A fixed gate row identity and full claim context are implicitly in every domain. Public commitments to a,b,o may also be included. For t chosen after Build, use one-way labels

    A_t = F_a(t,a), B_t = F_b(t,b), O_t = F_o(t,o).

The target contextual row is

    C_t = O_t XOR Q(t,A_t,B_t).

Open can compute O_t from C_t with both correct contextual input labels, but not by simply translating reversible base frames. Build does not know all future t; it must serialize a helper R that produces the actual C_t when needed. A diagnostic retarget algorithm taking C0, t and even the correct A_t,B_t is stronger than one given only C0,t. The base row could instead be public AEAD, but correctness of the explicit XOR row is the test here.

This equation is at the gate level; granting A_t,B_t does NOT establish that they are available only from actual ORIGINAL evidence. Moreover t=H(ctx,w) alone is not an authorization mechanism: a malicious evaluator can choose any t. Ultimately every gate label delivered under t must derive from one valid source transcript and the final S must be a common value across all qualifying t. That full compiler and source-based input-label issue remain separate and unsolved.

## 2. Restricted QROM retarget test (not a source-security theorem)

Try the minimal actual helper R=(C0, commitments) with no secret-correlated hints beyond the base row and hash commitments. Fix one public t independent of setup labels and grant A_t,B_t and the pad Q(t,A_t,B_t). Use independent ideal lambda-bit random oracle domains; lambda-bit a,b,o uniform independently. For roles with multiple occurrences use disjoint input domains. Even with correct contextual inputs given, a public retarget algorithm that makes q coherent queries cannot reliably compute C_t in this diagnostic.

Proof by explicit sampling/hybrid. Sample a,b,o,C0,Z,A_t,B_t and the three commitment outputs independently uniformly; sample all ideal oracles independently. In the real experiment program P(a,b)=C0 XOR o, F_a(t,a)=A_t, F_b(t,b)=B_t, F_o(t,o)=Z, and each commitment domain at its own hidden label to the corresponding public commitment. This samples the correct joint distribution: independent random-oracle outputs at distinct role-domain inputs, with the base ciphertext exactly as defined. Q is an independent unchanged domain, and its public pad can be evaluated or granted in both experiments. In the comparison experiment do not program those seven points, but give exactly the same public values and target Z. Every hidden query location is independent of the ideal query state, including its dependence on the public pad, sampled public values and arbitrary independent nonuniform advice. Each location has maximum input probability 2^-lambda (the pair location for P has 2^-2lambda). Thus the expected squared query amplitude on the modified set is at most 7*2^-lambda for every ideal query state.

For each fixed oracle pair, telescope the q oracle applications using the ideal prefix state and real suffix operations. The state-norm difference contributed by one query is at most twice the norm on the modified input set. Jensen's inequality and averaging give trace-distance upper bound min(1,2q sqrt(7*2^-lambda)) for the joint experiment (include the sampled hidden values as classical registers if measuring correctness). In the unprogrammed experiment Z is independent of the entire adversary view and output, so exact success for C_t=Z XOR Q(t,A_t,B_t) is 2^-lambda. Hence real success is at most

    min(1, 2^-lambda + 2 q sqrt(7*2^-lambda)).

The estimate uses no classical rewind or adversarial query log. It is only a correctness obstruction for this particular minimal serialized retarget helper in an ideal independent-domain QROM with independent labels, fixed fresh t and independent auxiliary advice. It is not a concrete SHA theorem, a general hash-only WE impossibility, or a claim about adaptively correlated/source-derived labels, additional setup hints, sibling capsules, or the user's source relation. The positive result would require such extra correlations and their joint simulation. Publishing a base input pad or base a,b lets the adversary recover o from C0 and generate its labels for all t, reviving the context-switching problem unless an independent original-source mechanism protects that base access. Publishing the base o directly is equally inadequate. No retarget fixture or parameter sweep is warranted for the minimal helper.

## 3. Repair attempt: define the contextual output by the row, rather than retarget a hidden base output

Change the equation, not the hash placement: sample an independent seed k_r for each gate row r and publish it; let D_r(t)=H(ctx,row r,k_r,t). Define the actual output label by

    L_out(t,r,A,B) := D_r(t) XOR Q(ctx,r,t,A,B).

This is a serialized classical-PPT row evaluator for any t, no hidden base o or retarget algorithm. It avoids the preceding QROM correctness obstruction entirely because O_t is no longer a prescribed fresh hash of a hidden label. For a fixed supplied consistent path, Build needs only a polynomial number of public row seeds; Open can compute the successive output labels. The problem is now that each row/trajectory defines its OWN output label. Two different rows with the same output bit generally no longer have a single shared label. A downstream gate with independent row seeds accepts arbitrary bit-labelled histories if there is no cryptographic normalization/typing, so the original splice is not ruled out by merely evaluating with a shared t.

A concrete consistency check: take a read-once OR chain, with public input labels I_i(t,b_i), independent across positions and values in the diagnostic. Give the evaluator the semantic prior bit and index r=(previous semantic bit,b_i) for each stage (this is a generous interface, not a secure garbling). Start with a fixed L_0. Compute

    L_i = D_{i,r}(t) XOR Q_i(r,t,L_{i-1},I_i(t,b_i)).

For two distinct bit histories at the same depth, until the first collision of labels in a given layer or of the relevant input labels, the hash inputs at the first diverging bit differ (row index differs), and they continue to differ at later layers (either row or previous label differs). Condition on fixed D seeds, the public inputs, and no previous collision; each newly explored fresh Q_i point gives an independent uniform label. There are 2^n-1 accepting histories at depth n for the OR chain. For n small enough that the number of distinct explored edges/labels is much less than 2^(lambda/2), the ordinary birthday union bound implies all those terminal labels are distinct with high probability. For an explicit upper bound, at most 2^(n+1) generated edge labels gives collision probability at most 2^(2n+2-lambda), plus any input-label collisions if they were sampled rather than made distinct. This is an illustration of the changed label semantics, not a lower bound for all succinct normalization algorithms. A canonical table mapping every accepting label to a common hidden pad would require one entry per distinct reachable accepting label in this particular explicit-table repair; it cannot be presumed PPT for the full original verifier. A public routine that simply takes the semantic success bit and returns the setup pad again exposes the pad in its description or presupposes the missing gate.

One possible further direction is to make the public row seeds correlated across all predecessor histories so that their distinct pads cancel at authenticated joins while preserving a non-invertible context transform. The exact required equation at a binary join of two valid upstream histories is

    D_{r1}(t) XOR Q(t,A1,B1) = D_{r2}(t) XOR Q(t,A2,B2)

for common output semantics, or an explicitly constructed hidden normalization with the same effect. The independent public row seeds above do not satisfy this equation; allowing D to depend on the actual input labels in a public routine might provide equality but must not make the common pad public. This is a concrete repair target, not a supplied oracle or a claimed construction. Do not simply add a source-verifier if-check or permit local row labels to be mixed across contexts. The full joint view has all row seeds and all public source checking data, not an isolated honest path.

## 4. Handoff and limits

The diagnostic minimal retargeter fails correctness even with its correct context labels granted. The modified row-defined evaluator has actual polynomial local evaluation, but no hidden common semantic label, no final common capability and no cryptographically original-source-controlled input or join. No full-public simulator or recovery-to-ORIGINAL extraction for either architecture. This iteration made an explicit independent-label QROM modeling choice only for the first diagnostic; it is not an independent source-dependent security assumption. Next attempt, if pursuing this direction, must give actual non-reversible contextual row transfer or correlated join with both witness-free generation and a joint simulator; no additional independent-label lemma or gate test alone qualifies.

Keep original greater exact cumulative BTC work, finite authenticated burn refutation, and mature relevant Syscoin inconsistency/tag-fault branches independently sufficient. No changed source claims or LC maturity; R316 remains a coverage regression. R225 slot-global veto vs activation-specific native message, one-honest N-of-N erasure and useful setup, exact cancellation safety, source-coin retention, auxiliary/multi-capsule correlations, selective opening and same-message native forgery remain unresolved. No native signature, production or deployment claim. Publication preserves a failed constructive attempt only, not notification-gate progress.
