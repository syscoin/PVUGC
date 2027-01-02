# Offline Beaver-response preprocessing preflight — 2027-01-02

Nonqualifying symbolic construction screen. Start: syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918, 3e2189e70a7583f85351446ab7669466447ece07. Read actual metadata, recent substantive comments through R225, exact head commit metadata and COMMITTED_OR_PROOF_TRANSCRIPT_TRANSFER_PREFLIGHT_20270102_ad21253.md (blob 6b1b4cd6868e5763e70ae2e79767649040cf8959). No new Core facts; no external search. Supplied R289/R303/R327 and corrected R316 remain regressions. No claim of archive-wide novelty.

## Selection and intended construction

Missing operation: replace the interactive private sender of a two-party conditional computation by a classical-PPT serialized preprocessing string, so an arbitrary original source witness w, not known to Build, supplies the receiver's input and yields the same fixed native capability. The candidate changes the mathematical representation from local garbled labels / low-degree private-coefficient syndrome evaluation to offline multiplication correlations, with an entire source-dependent receiver transcript as the intended selector of sender corrections. No per-wire input label issuance, and no reliance on mixing labels or polynomial interpolation of invalid traces. The global transcript selector must cryptographically bind to actual evidence, not merely to a computed accept bit. Test whether the hash-only preprocessing can eliminate the sender without publishing private shares. If it fails, reject before circuit implementation.

Write V_x(w) for the unchanged three-OR original verifier. Model each bit S of the frozen signature by Boolean computation F_S(w)=S AND V_x(w); the public receiver must derive the same S on every accepting original input and no unauthorized accepted signature. A full interactive secret-sharing evaluation would require the private party to remain online; that is expressly forbidden. Try to replace its messages by a finite offline response table, and use one whole-transcript hash to address responses. This is a concrete attempted compiler, not an assumption of an available private evaluator.

## Derivation at the final nonlinear release gate

Over GF(2), let u=V_x(w), and use XOR input shares (S,0) and (0,u) for parties P0 (private sender) and P1 (public receiver). Generate random Beaver masks A,B, C=A*B, with shares A=A0 XOR A1 etc. P0 knows share 0, P1 knows share 1. The masked public openings are
    D0=S XOR A0; D1=A1; D=D0 XOR D1.
    E0=B0; E1=u XOR B1; E=E0 XOR E1.
The multiplication output shares can be
    Z0(D,E)=C0 XOR (D*B0) XOR (E*A0),
    Z1(D,E)=C1 XOR (D*B1) XOR (E*A1) XOR (D*E).
Then Z0 XOR Z1 = C XOR D*B XOR E*A XOR D*E = S*u, by expansion with D=S XOR A and E=u XOR B. In an interactive setting this calculation uses a privately retained sender share and only one response for the actual masked receiver input. This preflight grants the arithmetic correctness, not a QPT security theorem for interactive computation.

For serialized preprocessing, D0 and E0 are fixed sender messages and can be published. Receiver knows its mask shares and computes D without any source witness. To support both possible u values without further sender messages, the natural response table contains T0=Z0(D,0) and T1=Z0(D,1). These are prepared by Build with its actual private masks. For valid w the receiver could execute the source circuit, compute E, select T_E, combine with Z1 and obtain S.

But the full public response table gives
    A0=T0 XOR T1,
    S=D0 XOR T0 XOR T1.
This requires no witness, no representation extraction, no collision, no low-degree private syndrome oracle, and no intermediate label splicing. D is fixed, so even a two-entry table, not a four-entry table for all masked opening pairs, fails. It works for a FALSE original statement as well as a hard-TRUE one. Applying the bit construction to the frozen native signature reveals its exact bytes if it is correctly serialized. Committing to the table authenticates these public values and does not hide them. The closest earlier split-mask result is not needed for this direct preprocessing disclosure.

## Attempted whole-transcript repair

Avoid publishing readable T0,T1. Suppose Build uses pads K_i derived from a whole receiver transcript tau_i, publishing U_i=T_i XOR K_i with K_i=H(ctx,cid,canonical(tau_i)). Let tau_i consist of the circuit/claim ID, authenticated public preprocessing, D, E=i and any additional receiver messages determined solely by public shares and the selected bit. Then both tau_i are public-computable without genuine source evidence. The same equation becomes S=D0 XOR U0 XOR U1 XOR K0 XOR K1. Binding all fields (including the source commitment and native message) does not prevent computing these two pads.

Alternatively include the entire original w or an actual proof transcript whose construction depends on that original w in tau. This does remove the public two-pad calculation if those transcripts are genuinely inaccessible, but a serialized classical Build then has to prepare U_i without knowing which future tau will occur. In particular, for a fixed i and bit response T_i, every qualifying witness whose transcript has selector i must recover T_i from the same preprocessing. If using the single masked string U_i above, correctness implies H(ctx,cid,tau(w))=U_i XOR T_i for all such witnesses (or the corresponding equality after any expansion). Distinct canonical transcripts do not have a justified common pad. In a QROM they are distinct oracle inputs; concrete SHA collision security is not a normalization algorithm. Publishing witness-specific correction strings would require a different construction, not justified by a polynomial table of final selector bits. A public algorithm correcting all arbitrary transcript pads to the sender's same response only on valid original inputs is precisely the missing source-dependent public transfer, not a feature supplied by multiplication triples.

The source verifier may instead be evaluated entirely inside a shared circuit. The above final-bit reduction then no longer models the receiver's local knowledge of all source wire shares, so it is NOT a proof that every noninteractive MPC encoding or every hash-only randomized encoding fails. However a public receiver cannot call an online P0 at intermediate gates either; replacing those messages with tables needs independent proof that the full public tables do not permit extraction of private mask shares. No generic claim is made from this one gate. No test of different triple dimensions or of larger fixtures is warranted.

## Joint simulator and handoff

An interactive simulator for one prescribed receiver transcript cannot simulate the serialized pair of sender responses: the recovery identity already distinguishes exact payloads in the full public view, even before adding the native VK, message, malicious source coins, other capsules or selective openings. A proof that merely checks the public transcript or proves correctness of an MPC evaluation does not convert that simulator to the needed jointly accessible distribution. This is a symbolic rejection of the proposed compiler, not a new security claim about the original LC, source rules, or all possible MPC-based schemes.

Next direction must change the public response generation itself: either devise a hash-only preprocessing in which no source-independent pair of receiver choices yields the hidden mask, and show exactly how every original witness derives the needed correction from serialized bytes without the sender; or abandon this family. Do not repeat with fresh Beaver masks, field size, extra parties, table commitments, or hashing public challenges. A full-circuit alternative would need an actual different noninteractive protocol and its joint simulator; do not posit a hidden P0, an OT functionality, or a source-certified response-transfer oracle as the solution.

No implementation or checker invoked; equations expanded symbolically and candidate rejected before implementation under the anti-spinning rule. No malicious setup, graph/capsule/DA, endpoint or network closure. No ordinary PR comment or schedule change. Path checked absent at start head (404), PR head re-read immediately before preservation. Publication only preserves the attempt, not progress.
