# Committed MPC tape completion: source-dependent missing view preflight

2026-12-30. Actual start: syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 6756f7126343037653dc3833c5bbfc7c3252fcec. Read PR metadata, latest substantive discussion R153/R176/R177/R225, single head commit filename and exact WITNESS_GUIDED_NONLINEAR_INVERSION_PREFLIGHT_20261230_860e90d.md (blob 8298885fb2c0b4e9007c977838dfddc28e320f35), SESSION_REKEY_COUPLED_GATE_PREFLIGHT_20261229_8c3c19f.md, OR_PROOF_NATIVE_WITNESS_SWITCH_PREFLIGHT_20261229_3d0cd1d.md, FSS_LATE_CANCELLATION_PREFLIGHT_20261229_73dbb54.md, and PLANTED_INSTANCE_TRANSPORT_PREFLIGHT_20261229_23f4681.md. Destination absent (404) at start ref; PR head reconfirmed. No external web or new Core source facts.

## Selection before implementation

Missing operation: recover one sender-known native cancellation pad from a missing, globally committed MPC-in-the-head execution view using any original source certificate, not using a native proof witness, a choice among reusable wire labels, or a known source witness at Build. Mathematical change: use the deterministic completion of input-dependent secret shares and opened multiplication masks, rather than a hidden polynomial coefficient evaluator or a separately issued label for each wire. The sender would prepublish the open-view tapes; a future holder of w would complete the missing view by running the unchanged original verifier on w. The output of the missing view must contain secret-bearing data correlated with Build, not merely a valid source transcript. A whole-view digest binds one tape, not independent local labels. This preflight checks whether the share completion itself supplies the desired correlation, before implementing a large verifier or any circuit.

Let R(x,w) be the unchanged three-ground original relation, and ctx bind the full claim, capsule and exact fixed native message/VK. Work over F_2 (the identities below also work with subtraction over any finite field). This is an arithmetic bookkeeping model of MPC with multiplication preprocessing, not a claim of a public secure MPC protocol or a new source verifier. Encode the bounded source certificate as an injectively framed bit vector.

## Concrete completion equations

Use three additive shares of each wire v. Build can choose two input-share vectors u0,u1 without a witness. Given w, Open completes u2=w+u0+u1. At each multiplication gate with inputs x_g,y_g, let a,b,c be preprocessing masks with c=ab. Let d=x_g-a, e=y_g-b be the opened masks. Standard share completion for z=x_g*y_g assigns the public d*e term to party 0:

    z0=c0+d*b0+e*a0+d*e
    z1=c1+d*b1+e*a1
    z2=c2+d*b2+e*a2.

Summation yields c+d*b+e*a+d*e=(a+d)(b+e)=x_g*y_g. Suppose the sender chooses and publishes (a0,a1,b0,b1,c0,c1,d,e) for every gate; for this attempt allow even arbitrarily correlated sender sampling of those values. No private oracle is needed for the following completion:

    a2=x_g-d-a0-a1
    b2=y_g-e-b0-b1
    c2=(x_g-d)*(y_g-e)-c0-c1
    z2=x_g*y_g-z0-z1.

Thus a witness holder can reconstruct the entire hidden share transcript for all gates given a public full execution trace. The formulas use nonlinear multiplication, not interpolating a hidden low-degree coefficient or independently selecting garbled labels. However, the same algorithm works for every trace of the public verifier, including a rejection; even arbitrary alleged wire values can be inserted locally. A public hash of the entire completed tape can prevent mixing distinct *tapes that have a fixed commitment*, but Build has no such commitment to a particular future trace. It cannot get a secret merely by checking R before executing these public equations.

Investigate the fixed-output wire instead. On R=1 the final wire equals one. Its visible shares z0,z1 are determined by the published tape. Consequently the missing output share is exactly 1-z0-z1. Anyone can compute it without the certificate. The same conclusion holds if the output is any known public constant, or a public vector of expected verifier outputs: it follows coordinatewise from additive reconstruction, not from any assumption on polynomial degree or the distribution of the preprocessing. Padding the tape with additional gates whose inputs/outputs are all fixed public values does not remove this defect. If the native pad is a hash of that missing output share, it is public; if it is a hash of the whole hidden view, it is in general witness-specific, not a sender-known constant. Do not promote MPC-in-the-head soundness or commitment binding to an encryption theorem.

## Repair attempt: keep a common hidden multiplication mask, reveal only witness-specific openings

Change the missing view: choose a secret preprocessing mask A independent of the original evidence, and derive the native pad from A. At a gate with full witness-dependent input x_g(w), the opened mask must satisfy

    D_g(w)=x_g(w)-A.

The proposed repair is a correlated Build tape T and public source-driven opening-message algorithm Msg(T,x,ctx,w) that generates this D_g(w) without exposing the secret preprocessing before a qualifying witness. In the above completion equations one can now recover A=x_g(w)-D_g(w) after a genuine challenge, and use a fixed native mask. This differs from the earlier fixed opened-mask tape: the hidden mask is common, the opened messages are variable; it is an explicit target for the missing operation, not an assumed secret evaluator.

For a fixed public d, exact correctness for every valid w requires x_g(w)=A+d for every valid w. If that wire is a known constant, A is public. For a varying witness wire, a fixed d cannot satisfy two different x_g values. For a proposed evaluator of variable D_g, any input on which its emitted message obeys the same affine identity reveals A to the evaluator by subtraction. In particular, implementing the sender's ordinary online MPC message generation on all inputs (including invalid ones) gives public recovery by running one invalid input; attaching a public R-check before that generator does not gate the arithmetic. If the generator instead returns unpredictable, noncorrelated messages on invalid inputs, this is the actual missing source-dependent secret operation and must be implemented, not called an MPC protocol. The local-mask candidate with exposed messages is rejected before tests. This is not a claim about all MPC-based constructions.

One can try a globally committed proof of valid tape completion as the guard on Msg. A digest of T binds already committed sender data. A digest of a future completed view binds a value computed later from w; it does not give the sender the corresponding future opened masks, and public verification does not protect bytes or code that already implement the subtraction identity. If the verifier checks membership in a sender-committed table of opened messages, the sender must generate that table across all possible valid traces; a table keyed to one concrete trace would not meet every-witness completeness. Neither a simulated view commitment nor an accepting MPC-in-head proof provides an algorithm to recover an independently sampled A.

## Simulator test and next equation

The only remaining candidate of this type worth investigating is a joint preprocessing sampler for a hidden common tape and a *source-authenticated* masked-message mechanism, with no locally available mask-opening arithmetic on arbitrary traces. Required equations for a fixed hidden A:

    (T,D) <- Build(x,ctx,sigma_cancel; A,r)
    Msg(T,x,ctx,w) -> m_w
    x_g(w)-m_w = A  for every qualifying original w
    D XOR H_expand("native",ctx,A) = sigma_cancel.

A solver must implement Msg from serialized public data and actual original w, while giving a joint simulation/reduction for the full public view. An assumption of exactly this masked-message functionality is not an independent primitive. Multiple gates/messages sharing A or correlated masks, related capsules, malicious source coins, selective openings and native VK/M all belong to one security experiment; an isolated privacy theorem for one unobserved MPC party is insufficient when the adversary has the entire public encoding. Any extraction must address arbitrary QPT recovery/accepted forgery, without private state or volunteered transcripts. No QROM-to-SHA transfer is asserted.

This symbolic construction/repair preflight stops at the missing correlated preprocessing message algorithm. No implementation or executed numerical checker: the initial tape completion is exact algebra, and the repair has not instantiated the source-dependent secret operation. No agents invoked. No claim of archive-wide novelty, generic impossibility, actual original-source admission, native signature, full-public security or practical Build/Open. No alteration to R289/R303/R327 regressions, R316 correction, R225 endpoint scope, the three independently sufficient original grounds, malicious setup, or network conditions. Do not pursue larger MPC tape fixtures or local-view security proofs absent a new concrete Msg mechanism. No ordinary PR comment.
