# Fixed-view completion preflight — 2026-12-04

NONQUALIFYING. Static construction-selection iteration only; no completed hash-only WKEM, new consensus claim, native signature, test execution, or general impossibility result.

## Continuity and selection

Read PVUGC PR #1 actual metadata: open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 0d7c760ad4aabbe3114bd60d6500ad54657f754c. Read recent substantive discussion (R153/R176/R177/R225), head commit's file name and exact SPLIT_CHALLENGE_RELEASE_PREFLIGHT_20261204_b0dd8a1.md, blob 8f08819e9a5f24d3748994d610b2ca8637141853. Rechecked unchanged head and absence of this new file (contents API 404). No external web, other repositories, source changes or agents.

The missing ORIGINAL operation is Build(x_W,S) before future admissible source evidence exists, followed by public Open(C,w)=S for every qualifying ORIGINAL w, with full-public FALSE and hard-TRUE QPT security and native forgery reduction. Preserve all three OR grounds, actual source rules, context, timing and R225 endpoint scope. Do not reinterpret the source relation as a fresh puzzle.

The previous note considered two challenges to independent commitment vectors and extracted the wrong branch. Try a different mathematical change: use ONE fixed vector of hash commitments to complete simulated MPC views, and recover a secret from completion of a globally consistent view of a JOINT relation. Unlike partial garbled-label assembly, an accepting complete view would bind its entire occurrence trace; unlike independent OR special soundness, the native and source alternatives occupy the same simulated execution. Test alternate-witness completeness before spending resources implementing it. This is a preflight for ordinary binding-commitment MPC-in-the-head, not a claim about every possible MPC construction.

## Candidate and exact completion equation

Fix a deterministic Boolean circuit V(u) for an OR of the original complete source verifier and a native-capability verifier (native fixed message and VK, plus a context-domain hash t=H(ctx,S)). Use a fixed injective padded input encoding u_s(w)=(0,w,0), u_n(S)=(1,0,S). V accepts either satisfying branch. All public inputs, including the claim, are fixed. The native verifier is a research relation, not assumed deployed.

In a simulated n-party XOR-sharing protocol, setup uses u_n(S), generates input shares a_1,...,a_n with XOR_i a_i=u_n(S), random tapes, messages and local views v_i. Commit c_i=H("view",ctx,i,r_i,Encode(v_i)); the encoding includes each input share, tape and complete local transcript and is injective. Publish n-1 opened views, all commitments, and the relevant public output consistency conditions. Hypothesis: a source witness supplies the final hidden view with its opening, which would recover the native input, hence the fixed S. This tries to replace independently mixable gate labels with a single global consistency binding. The simulator would have to generate the exact same public distribution without S in its hidden view, yet enable source-dependent completion.

Let j be the missing view and A=XOR_{i != j} a_i, which is public. For source completion the hidden input share is uniquely forced:

    a_j^s(w) = A XOR u_s(w).
    a_j^n    = A XOR u_n(S).
    a_j^s(w) XOR a_j^n = u_s(w) XOR u_n(S) != 0.

Even one valid source witness changes the hidden input share (branch bit alone suffices). An opened view v_j^s with this input share cannot be the setup view v_j^n. To match c_j its encoded commitment input must be distinct from the setup opening. Thus an honest public completion algorithm that produces a valid opening from w yields a collision in H when paired with honest Build's retained test coins. This is a straight-line classical correctness contradiction with collision resistance on the actual joint distribution, not a reduction for arbitrary QPT attackers, and not a proof against schemes without these fixed bindings. The honest test can retain setup coins solely for the collision experiment; operational erasure does not make a collision-resistant commitment equivocal. If Build has no actual native view opening in the first place, this particular argument no longer applies, but simulated construction of a commitment with the required future source opening is then the new missing algorithm.

Also, keeping the opened shares fixed and completing with u_s(w) recovers only u_s(w) from the reconstructed input, not u_n(S). Even removing the hidden-view commitment would not by itself fix this second, independent correctness failure. To obtain S from the difference of two input shares requires both a_j^s and a_j^n (or equivalent correlated secret). The former is publicly determined by w and A; the latter contains the missing capability. The algebra does not supply the latter. A public OR output bit of one is not that correlation.

This is not the same as changing the challenge bit in the previous construction: the two alternatives here are complete views in one committed execution. The global binding proposed to prevent occurrence splicing also forbids honest alternate-input completion. Reject this candidate before implementation; increasing parties, rounds, salt lengths or repetitions does not change the fixed-share equation.

## Repair attempt: commit to preprocessing, not input-dependent views

Remove input shares and messages from the fixed commitments. Bind only witness-independent preprocessing/random tapes. Permit evaluation-time views to depend on original w. This removes the direct collision contradiction above; it also removes the very full-view binding that the candidate used to enforce occurrence consistency. What would have to be built now is a secret-correlated *output share*, not an alternate opening of an ordinary fixed view.

A concrete online arithmetic sketch illustrates the missing operation without assuming that all such repairs fail. Over F_2, let s denote one bit of S, b=V_s(x,w). Share s among simulated parties and compute a shared product z=b*s using fresh Beaver triple (a,c,d=a*c); public masked openings e=b+a and f=s+c give

    z=d+e*c+f*a+e*f.

This is an ordinary correctness identity; use a separate triple per bit. If all operands are reconstructible publicly, a is recoverable from e and the known b, and c from the available preprocessing, revealing s=f+c. Even if f is never opened, a public evaluator exposing the whole secret-bearing computation is not a release proof. Conversely, with hidden shares of c,d, the corresponding contribution to z is not publicly computable from ordinary preprocessing commitments. Treating b as an untrusted externally supplied control bit makes any evaluator for this multiplication directly callable on b=1 even with no evidence. Computing b in honest outer code does not cryptographically bind this call. One needs the private-output-share evaluator to depend on the whole authentic w with global occurrence consistency, not on a bare verification bit. This is a failure of this ordinary public-simulation sketch, not of MPC in general. No claim that every possible public preprocessing scheme leaks s.

## Exact handoff

The promising change, if realizable, would be a **witness-independent committed preprocessing state with source-dependent output completion**, with explicit algorithms

    (P, C) = Prep(x_W,ctx,S;rho)
    (w, P, C) -> complete output share Z
    Combine(Z, public_share) = S

where for every valid original w, Z is evaluable publicly, and recovery or accepted native forgery on arbitrary public inputs reduces to an admissible original certificate or independently justified break. The proof must jointly simulate P,C, commitments and native VK/message/context; include auxiliary/source-coin retention, sibling capsules and arbitrary QPT coherent use. No log or volunteered transcript may be assumed. Output completion cannot just mean an ordinary MPC party retaining a secret tape; that is an online authority. It cannot just mean committed input-dependent views; the correctness obstruction above applies. Do not test another fixed-view commitment system without a concrete change to these equations. Do not add public multiplication/label tables unless their joint distribution solves the original source-dependent gate, rather than reinstating R289/R327.

No serialized Build/Open or simulator constructed. No checker executed; derivations static. No change to source admission, maturity, deadlines, one-honest setup, safe cancellation or native endpoint assumptions; these remain additional obligations. Nonqualifying, no ordinary PR comment.
