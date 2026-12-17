# Nonlinear Boolean-state frame preflight — 2026-12-07

NONQUALIFYING. Research-only symbolic construction and adversarial preflight. No ordinary PR comment.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged; branch research/pq-wkem-validation-20260918, initial and rechecked head 6083531364211de1c685df8fe38a4ae5350deb26. Read exact head SOURCE_SINGULAR_INTERTWINER_PREFLIGHT_20261207_cc43ddf.md (blob b8005280d9aff0d2d46eefabbeed5b90e842058e), exact SOURCE_WORD_PRODUCT_PREFLIGHT_20261207_34ec163.md, SOURCE_REVERSE_JOIN_PREFLIGHT_20261207_7a117c6.md and SOURCE_PUBLIC_PAIR_FSS_PREFLIGHT_20261207_0503552.md. Recent substantive PR discussion through R225 consulted. Exact destination lookup at unchanged head returned NOT_FOUND HTTP 404. No claim of branch-wide novelty, no external web/literature, new Core source claims, agents or executed source/fixture tests. Symbolic proof only.

Missing operation: statement-only classical-PPT serialized Build of one safe native capability and Open on EVERY qualifying ORIGINAL certificate, plus false and hard-TRUE full-public QPT recovery/accepted-forgery security. The explicit change from the preceding singular-intertwiner candidate is to replace linear word products on a polynomial-dimensional vector space by nonlinear state updates on an exponentially large Boolean state domain. Each public transition is a compact degree-at-most-two polynomial map, not a table or linear matrix on all states. There is a single sequential register state, and each original witness bit is loaded just once, so no independently selectable occurrence labels to splice. All work bits are uncomputed before the final release, yielding the same endpoint for every accepted witness. No opaque program-composition assumption, discrete-log or lattice foundation. Finite-field arithmetic below is Boolean circuit arithmetic. Preflight whether publishing the polynomial maps themselves allows a different public attack. The preceding linear matrix-intertwiner equations do not apply unchanged to these nonlinear maps; lifting arbitrary Boolean state maps to indicator matrices would require exponential size.

## 1. Explicit serialized candidate

Let R_x be the complete bounded ORIGINAL verifier, including all three OR grounds and claim/authentication/LC depth/relevance rules, on a canonical fixed-length padded original witness w. The verifier can be compiled to a Boolean circuit of polynomial size. This is a mathematical compiler for the original relation, not an executed source verifier. Compile its gate computation reversibly into fresh zero work bits using NOT, CNOT and Toffoli gates. Specifically, a Boolean AND of two distinct bits writes their product into a fresh zero target by XOR; XOR uses two CNOTs, and NOT of a bit writes its complement into a zero target using NOT and CNOT. Repeated input controls can be simplified or copied to distinct registers. Keep all intermediate bits until the acceptance bit a is computed. Introduce a fresh output bit o=0 and an independent constant c=1 (initialized at setup, not a new witness condition), neither of which is used by the reversible verifier itself.

Use the following public sequence of unmasked maps M_i on D Boolean registers:
1. Initialize public state z_start with c=1 and all other bits zero.
2. For each witness bit j, load it into its own fresh register by a choice between identity and XOR of e_j. Load each bit exactly once; there are no per-gate witness choices later.
3. Apply the reversible verifier circuit, computing a=R_x(w).
4. Copy a into o by the single Toffoli map T(z)=z+e_o z_a z_c, where a,c,o are distinct registers.
5. Undo the reversible verifier in reverse gate order, leaving o and c unchanged.
6. Reset each witness register to zero, reset c to zero. No remaining operation reads or modifies o.

Consequently the total unmasked state is R_x(w)e_o for EVERY w. All genuine accepted certificates end at the same e_o. No canonical witness is required. The number of maps and D are polynomial; state domain has size 2^D.

Build samples independent uniformly random invertible binary D-by-D matrices L_i and independent uniform offsets v_i. Define F_i(z)=L_i z+v_i. Publish the start state F_0(z_start), and for every fixed transition (both options for input loading) the complete coefficient list of the Boolean multilinear degree-at-most-two map
  A_i(y)=F_i(M_i(F_(i-1)^(-1)(y))).
These coefficient lists are constructible by ordinary affine substitution into the elementary degree-at-most-two gates and reducing y_j^2=y_j. Size O(D^3) bits per map, not exponential. The matrices can be sampled by rejection (success probability bounded below by a constant, truncate with negligible abort as a function of security parameter and number of frames). Choose target Y=F_L(e_o), derive K=H(key,ctx,Y), and publish E=sigma_cancel XOR XOF(payload,ctx,K) of exact capability length. Publish full original statement, map ordering and context/native checking data; erase frames per eventual setup policy. Domains bind chain, claim, native message and capsule/replay data.

Open with an arbitrary ORIGINAL certificate loads its bits via the corresponding public options and evaluates all remaining published maps in order. Exact cancellation of consecutive affine frames yields Y for every accepted witness. It then hashes Y and unwraps the exact same capability. Thus this is serialized classical-PPT correctness, with no honest-code if-check required after unwrapping. No native graph or malicious setup instantiated.

## 2. Full-public differential attack on the nonlinear representation

Let i be the public copy-to-output transition in step 4. Write F_(i-1)^(-1)(y)=B y+d for B invertible. Its public map is
  A(y)=L_i(B y+d)+v_i+L_i e_o * ((B y+d)_a (B y+d)_c).
Use finite differences over F_2. For arbitrary u,v,y, compute
  Delta_u Delta_v A(y)=A(y)+A(y+u)+A(y+v)+A(y+u+v).
The affine terms cancel. Expanding the single product shows EXACTLY
  Delta_u Delta_v A(y)=L_i e_o * ((Bu)_a (Bv)_c+(Bu)_c (Bv)_a).
The offset and y cancel, too. The scalar is the determinant of the two independent uniform two-bit vectors obtained by projecting Bu,Bv onto a,c, when u,v are sampled uniformly. Since B is invertible and a,c are distinct, this determinant is 1 with probability (3/4)*(2/4)=3/8. The public nonzero difference, when it occurs, is exactly the masked output-toggle direction d_o=L_i e_o. No hidden frame, trace, or qualifying certificate is needed. O(lambda) independent trials give negligible failure; alternatively query standard-basis pairs deterministically, at most D(D-1)/2, since the independent row vectors B_a and B_c have a nonzero 2-by-2 minor. This is a classical polynomial-time arbitrary-public-representation attack.

Now select any padded original input w_0 (not necessarily a valid certificate), compute its verifier result b=R_x(w_0) and evaluate the public maps through the copy step on w_0. Let y_i be the resulting state. If b=0 replace it by y_i+d_o; if b=1 leave it unchanged. Algebraically the perturbed state is F_i(z_i+(1+b)e_o), where z_i was the honest copy-step state. All subsequent unmasked operations ignore o and leave it intact. They therefore correctly undo the verifier and reset the witness and c registers even on the modified state, producing unmasked e_o. Their public conjugations yield precisely F_L(e_o)=Y. Hash and unwrap E to get sigma_cancel exactly.

No hash inversion/collision, native forgery, actual source coin, source witness, internal attacker-state access, or assumption about a QPT query log. The attack works even on FALSE instances and on hard-TRUE whenever they arise, regardless of any context or native checking-key correlations or sibling capsules: exact pad recovery for this capsule suffices. It is not an occurrence-label splice or the preceding linear intertwiner calculation; it exploits the observable nonlinear differential direction of an otherwise globally consistent state machine and injects a modified state at a public boundary. This falsifies any proposed full-public simulator/security theorem for these precise algorithms. There is no conclusion about all nonlinear carriers.

A simpler leakage may arise when the last public map has range of size two; this proof does NOT require such a range. Each individual reset map has image of dimension D-1, and the argument uses a single copy-gate differential even if the resets are dispersed. D can be large, and no enumeration of the exponential state space is used. No fixture or parameter sweep is warranted after the exact proof.

## 3. Repair preflight and next missing equation

The change made here removes the linear-word-product representation but leaves the set of publicly callable transition inputs unrestricted. Increasing the degree of a hash applied only to Y, or replacing the AND copy gate by multiple reversible elementary gates, is not an implemented repair: if there remains an isolated public Toffoli writing the eventual retained output bit, the same differential attack applies. Similarly a fresh secret affine frame at every boundary is already present. Do not implement more such variants.

A genuinely nonlinear secret frame F_i could hide the affine toggle direction, but merely publishing the composition as a circuit explicitly containing F_i, M_i, F_(i-1)^(-1) exposes the unmasked state and enables direct injection. Publishing a full truth table is exponential. A compact nonlinear representation not revealing its constituent frame circuits would require actual Build and public evaluation with a joint simulator. One possible mathematical direction would require a public transition format where a perturbation that changes the eventual retained acceptance bit can be computed only from a complete original certificate, not from unrestricted probes or by normalizing the circuit. No such representation or independent hash-only argument has been constructed. Do not call this requirement an assumed primitive. Neither a hidden evaluator nor a public post-check after recovery satisfies the target.

The exact unresolved operation is still original-source-dependent secret endpoint transport with *arbitrary-public-input* robustness and a full-public QPT recovery/forgery reduction. The current carrier gives explicit correctness but fails even classical security before native/setup composition. No impossibility claim for other source-specific constructions.

## 4. Retained scope

All three independent ORIGINAL grounds unchanged: qualified relevant same-anchor strictly greater exact cumulative BTC work, finite authenticated missing/invalid burn authorization, qualified SYS inconsistent histories/tag fault at actual LC depth. No extra source quorum, greater SYS work, fake work, independent puzzle, online issuer or proof of no future fork. Preserve full authenticity/relevance, claim/replay binding, maturity, carrier/tag typing, windows/reset, DA and network assumptions, R316 stale-reference correction and R225 slot-global veto versus genuinely activation-bound native message. No actual native signature, malicious setup/abort/pre-funding correctness, one-honest graph erasure, all-contribution opening, full-public QPT proof, accepted-forgery theorem, or production change. No qualifying advance.
