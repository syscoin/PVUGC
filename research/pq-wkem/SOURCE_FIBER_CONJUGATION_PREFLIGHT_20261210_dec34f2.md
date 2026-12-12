# Source-dependent randomized decoder fibers — 2026-12-10

Research-only construction/repair preflight; not a qualifying advance. No ordinary PR comment.

## Continuity and selection

Actual PR #1 head dec34f2b82a4114063aeddb3cee70e349732aa01, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata and latest substantive discussion through R225, exact head SOURCE_CAPABILITY_ROUTING_PREFLIGHT_20261210_4172008.md (blob 47c9503f37f6b367eb3a988c5d07c80c43a5f7d1), plus exact predecessor global MAC and proof-switch notes. One initial fetch_file call used the wrong repository field and failed schema validation; corrected read succeeded. Re-read unchanged PR head and confirmed this new path was absent (NOT_FOUND/404) before writing. No external research, new Core source claims, agents, fixtures or historical sweep.

Missing original-source operation: public evaluation on any complete qualifying ORIGINAL certificate must actually deliver the same hidden native capability, not merely attest qualification. The preceding routing note identified a common-terminal-seed obstruction: multiple certificates need identical hidden seed or path-specific secret corrections. Change the mathematics to a *many-to-one nonlinear decoder* with exact, efficiently rerandomizable fibers. Rather than making different source executions arrive at the same hidden seed or a polynomial catalogue of usable tokens, let their terminal states vary over an entire decoder fiber. This avoids the specific distinct-hash-input/equal-final-seed correctness constraint and does not introduce independent occurrence labels. Test whether a hidden logical state can be transported in these fibers and its decoded value changed by an authentic whole certificate, using only public classical algorithms.

## A. Actual hash-only fiber encoding and exact simulation of the initial frame

Use lambda-bit words, XOR, two domain-separated hashes F_ctx,G_ctx (output lambda bits), and a domain-separated payload expansion. Fix ctx with all original claim, source, scope, deadline, replay, capsule and native message/VK bindings. Let D(L,R)=L XOR F_ctx(R). The public decoder has a fiber of size 2^lambda for each output. Define
    E_b(L,R) = ( L XOR F_ctx(R) XOR F_ctx(R XOR b), R XOR b ).
Then D(E_b(L,R))=D(L,R) exactly, for every F, and E_c(E_b(L,R))=E_(b XOR c)(L,R). E_b is an involution. These are algebraic identities, not hash assumptions. In particular, arbitrary witness-dependent rerandomization of R need not preserve the same hash input or seed. The decoder is not required to know b, and distinct terminal states can decode to exactly the same value without a collision.

Try to hide the native pad in a private logical register s while making the initial encoded state public. Build samples s,b,q0 independently uniform lambda-bit strings; K=G_ctx(s); Y=sigma_cancel XOR Expand(ctx,K). Define logical S0=(q0 XOR F_ctx(s),s) and serialize
    U=E_b(S0)=(q0 XOR F_ctx(s XOR b),s XOR b).
This has an exact initial-frame conditional sampler: given q0 and any s (and hence its correlated K,Y), sample r uniform and emit U=(q0 XOR F_ctx(r),r). For each fixed s, even with fixed F and G, r=s XOR b is uniform. Thus the frame itself contributes no information about s beyond the independently given public data (provided b is independent and not subsequently exposed). This is not simulation of the complete capsule, and no claim about Y given native VK or other capsules is made. It does establish that preserving an entire nonlinear fiber need not leak the hidden logical R coordinate or require a common terminal encoding.

A fiber-preserving rerandomizer alone cannot release the pad: D(U)=q0 is publicly known. Making D(U)=K at initialization immediately releases K. The goal is instead an actual source-controlled *change* of the quotient D.

## B. Exact desired whole-certificate transition

Let A=R_x(w) be the complete bounded original verifier with its three independent OR grounds, not a weaker relation or an independent artificial witness. Let h_ctx(w) be a domain-separated hash of the canonical entire original certificate. The proposed logical update from (L,R) = S0 is
    R' = R XOR h_ctx(w)
    L' = (A ? G_ctx(R) : q0) XOR F_ctx(R').
Then D(L',R') equals K for all qualifying w, q0 otherwise. Use the SAME hidden mask b on the new frame, so Open can compute r'=U.R XOR h_ctx(w) without knowing s or b. A complete Open would serialize
    U'=(Q XOR F_ctx(r'),r')
    Q = A ? G_ctx(U.R XOR b) : q0
and return Y XOR Expand(ctx,D(U')). Thus variable terminal states and common capability correctness are algebraically resolved *if* Q can be computed with public capsule material. There is no need to force equality of h_ctx(w) on distinct witnesses or to compare their terminal hashes. The original evidence is not yet cryptographically controlling Q, however; this is a logical specification, not a serialized evaluator.

The exact missing original-dependent operation is Q(C,w) on the accepting case. The ordinary public verifier computes A but cannot compute G_ctx(U.R XOR b) with hidden b. Publishing b discloses s and K, independently of A. Publishing the hash G_ctx(s) rather than b also discloses K. Placing either literal in readable code below an if A is not a repair. Unlike the prior common-terminal attack, this obstruction is not an accidental collision or terminal enumeration: the decoder works for every independently varying R'. It is the secret-dependent quotient-changing transition that is missing.

## C. Repair attempt: allow nonlinear state masks, keep the quotient update fused

The preceding E_b is a nonlinear state mask, so try conjugating an actual update by independently selected E_b,E_c and publish only the fused encoded transform. For a logical transition T_w(L,R)=(L XOR g_w(R),f_w(R)), write d=D(L,R), r=R XOR b. The exact encoded transition is
    r' = f_w(r XOR b) XOR c
    d' = d XOR g_w(r XOR b) XOR F_ctx(r XOR b) XOR F_ctx(f_w(r XOR b))
    L_enc' = d' XOR F_ctx(r').
All occurrences of F are the fixed public hash, not a new algebraic primitive. Choose f_w(R)=R XOR h_ctx(w), c=b, and
    g_w(R)=F_ctx(R) XOR F_ctx(f_w(R)) XOR J_w(R).
The nonlinear masks cancel in the quotient: the public coordinate r' is computed directly and d'=d XOR J_w(r XOR b). Taking J_w(R)=A*(q0 XOR G_ctx(R)) (bit-controlled XOR) gives exactly the intended change at the initial state. This is a *fused* word transformation with no public terminal catalogue and no separate bit-label interface. It permits arbitrary source certificate paths and does not depend on an additive private-coefficient evaluator of the source trace. But the only remaining nonpublic term is still J_w at a hidden shifted input.

Try supplying a public hash-based shifted correction routine for J using setup-generated masked values, rather than publishing b or K. A concrete candidate is a helper evaluated at a public whole-certificate tweak t=h_ctx(w):
    M(t)=G_ctx(s XOR t)
    B(t)=K XOR M(t).
If both helpers are public for a common known tweak, XOR of their outputs gives K immediately. No valid source input, source hash inversion, native forgery or adversary trace is needed. If only M is published and B is computed on demand, Build cannot publish B for all arbitrary future tweaks in a table; its evaluation must contain the missing K-dependent correlation. Restricting one helper to the original accepted set would remove that direct query attack only if an actual cryptographic source-restricted public evaluator is supplied. A conventional public helper followed by a Boolean validity check is not such an evaluator. The same reasoning applies if the helpers are combined into a public transition but their independently usable values remain in its ordinary readable implementation. This is a rejection of this specific cancellation helper, not of all possible fused transforms.

An alternative public helper omits the pad point of a shifted PRF: grant an ideal constrained evaluator for M(t) at t!=0 while withholding M(0)=K. Mapping every qualifying original w to t=0 leaves precisely the unavailable evaluation at the puncture. Mapping to nonzero t and exposing M(t) alone supplies different values, not the precommitted common K. A public XOR adjustment to map these values back to K reintroduces the preceding joint-helper problem. This alternative is rejected before tests; it would recycle the constrained-PRF repair without a new source-authenticated quotient update. No claim of constructing a hash-only shifted/constraint key is made.

The algebra above does not rely on a fixed low-degree expansion, fixed trace rank, independently selectable occurrence labels, shared terminal seed or constant correction across distinct hashes. The direct missing equation is now a source-gated change of the public quotient, not rerandomization inside its fibers. Further work on fiber size, Feistel round count, masks, hash choice, public permutation conjugation or terminal distribution alone would not close it. In particular the known public reversible-frame/fixed-probe regressions still reject any implementation that exposes the quotient-changing control or an independently callable unrestricted native-key branch. Do not build those variants or enlarge fixtures.

## D. Joint security and handoff

The exact initial-frame sampler in A is valid even conditioned on the secret seed, but it says nothing about correction material dependent on s,b,K. A complete simulator must jointly sample those fields, Y, native VK/message, ctx, original source commitments, auxiliary inputs including retained source coins, related capsules and selective openings. Revealing b invalidates the conditional hiding argument. A QROM hybrid of two independent hash domains does not supply a simulator for a secret-dependent public J. No concrete SHA or QROM reduction, arbitrary QPT hard-TRUE recovery to original certificate, FALSE security or accepted-native-forgery reduction is proved. No source-authenticated release or honest native signature was executed. No new source claims; preserve the R225 endpoint scope choice, R316 coverage correction, and all three original grounds. Malicious setup, capsule correctness, preauthorization, actual admission, concrete parameters and full-public joint security remain unimplemented.

Next candidate must actually implement the quotient-changing operation with a source-dependent correlation that does not expose both helper outputs, hidden mask or native branch and that admits an independent joint simulation/reduction. The fiber transform may be useful only in combination with such an operation; it is not itself WKEM. All results here are symbolic derivations, no tests invoked. No qualifying notification.
