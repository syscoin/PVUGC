# Committed-vector transfer for original-source garbling — 2026-11-30

Nonqualifying static construction/repair preflight. No new consensus claim, completed WKEM, or deployment claim.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 5ea96846705f11ec83ed7c2835d747fe092bdba8. Read metadata and recent substantive comments R153/R176/R177/R225; exact head SOURCE_PROOF_ENSEMBLE_CLASSIFIER_PREFLIGHT_20261129.md (blob be3430579d8c597fe931143736930e10953ba957) and SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md. Rechecked unchanged head and this path returned NOT_FOUND/404. No web, external literature, other repo, new Core source claim, executed cryptographic test or subagent.

Missing operation is an offline classical-PPT Build(x,sigma_cancel) and serialized public Open(C,w)=sigma_cancel on EVERY qualifying original certificate, with a joint full-public QPT security argument. V(x,w) denotes the whole original source and claim relation, not a proof of a replacement hash puzzle.

Mathematical change to investigate before implementing: replace independent per-bit releases by one committed-vector transfer with an input-consistency binding covering the ENTIRE original evidence, including the verifier's intermediate hash computation. The closest known failure is mixing individually available labels in a garbled correction. The intended repair does not rely on the verifier subsequently spotting inconsistent independently obtained labels. It must instead make the entire vector of transfer masks cryptographically dependent on the same accepted evidence. Examine whether a standard hash-seed expansion and a commitment-bound correction can realize this correlation without online transfer or a hidden evaluator.

## 1. Exact batch-transfer interface

Let L_i^0,L_i^1 be independently sampled lambda-bit input labels for a one-use garbling of a bounded full source verifier with terminal capability sigma_cancel. Grant single-valid-encoding garbling security provisionally; do not assume it under exposure to both input labels. For fixed canonical n-bit input w, the desired public transfer returns exactly (L_i^{w_i}) for all i simultaneously. The selector may be extended to all original evidence and deterministic trace bits, but the complete trace is one vector.

A first attempt samples uniform seed pairs k_i^0,k_i^1 and serializes

    E_i^b = L_i^b XOR H_mask(ctx,i,b,k_i^b).

A global commitment u = H_commit(ctx,w,r) and a proof of V(x,w)=1 could authorize the receiver to choose a vector. But u and its proof are computed after Build, and have no effect on the bytes E or the mask keys. Publishing both seed families lets any evaluator decrypt both labels before computing any commitment or proof. An honest-code gate that only returns a vector after checking the proof changes no information in the public view. Thus the old mixing regression applies unchanged; reject this variant before running a fixture.

This is not just an issue with how the proof binds the committed vector. Even grant a proof with unique witness binding and arbitrary-QPT extraction. It authenticates a transcript, not the decryption of publicly accessible masks.

## 2. Attempted repair: single receiver seed and a vector correction

Remove the independently disclosed seed keys. A receiver derives one s_w = H_seed(ctx, canonical(w)) from the entire evidence; all positions use this SAME session and a separately domain-separated expansion G(s_w,i,b). Let Build publish E_i^b as above with private uniform pads P_i^b in place of H_mask outputs, plus a compact public correlation description A. Honest evaluation would be

    z_i(w) = G(s_w,i,w_i)
    q_i(w) = Eval(A,x,w,i)
    L_i^{w_i} = E_i^{w_i} XOR z_i(w) XOR q_i(w).

Here A must be concrete serialized bytes generated offline. The exact correctness equation is

    q_i(w) = P_i^{w_i} XOR G(s_w,i,w_i)

for every accepted original w and all i. In contrast to the first version, a bare list of label tokens from different inputs need not give the correction for a common session seed. A genuinely secret-dependent compact Eval would avoid that particular syntactic independent-seed construction. Its existence, however, is not a consequence of G or proof binding.

One executable attempt chooses a common correction word a_i^b per position and bit, setting q_i(w)=a_i^{w_i}. For two accepted witnesses w,w' with w_i=w'_i=b and distinct session seeds, simultaneous correctness then requires

    G(s_w,i,b)=G(s_w',i,b).

For distinct fresh inputs in the independent-oracle diagnostic, after fixing their names and the setup words independently of these outputs, this has probability 2^-lambda. If Build knows one such input and uses its output to set the word, the second fresh output still matches with probability 2^-lambda. This is a conditional correctness diagnostic, NOT a QPT security proof or a statement about arbitrary adaptive witnesses. The algebraic equality is exact. No degree or seed-length sweep is warranted.

A second executable attempt makes the correction session-specific through a public expansion, q_i(w)=a_i^{w_i} XOR G(s_w,i,w_i). Now the session term cancels exactly, so Eval can obtain L_i^b = E_i^b XOR a_i^b for BOTH bits without a witness. No collision, forgery, or proof transcript is needed. This is an exact regression for the proposed cancellation repair; not a general impossibility result. In particular, using a hash of a commitment to session randomness in both terms has the same cancellation if both terms are publicly calculable.

Even an Eval which enforces consistent sessions for its honest outputs must address recovery from arbitrary public bytes. If each L_i^b is a global fixed label and genuine but different witnesses are opened, all legitimately recovered labels can be combined. In the bridge game one genuine qualifying witness already authorizes this exact cancellation, so that observation alone does not demonstrate an unauthorized recovery attack. The actual security issue is whether the public evaluator makes any useful labels available from NONqualifying vectors or internal states, or allows related capsules to supply compatible labels. A native capability check at the end does not solve either.

## 3. What would be needed from original evidence to implement the correction

Try using an actual authenticated source commitment u (not an invented OTS key) whose preimage p is supplied inside original evidence. Can a receiver compute H_mask(ctx,p) while the offline builder can construct E using only u? If u is H_commit(p) and H_mask has an independent domain, a classical setup that has never queried H_mask at p has no oracle value there. Conditional on the fixed fresh input and the setup transcript, the value is uniform; a mask prepared without it cannot equal it except with probability 2^-lambda. This diagnostic does not hold if p is known to Build, the two domains are deliberately correlated, or an actual encrypt-to-preimage primitive supplies additional structure. If the mask is instead a public function of u, it is available before any evidence. Giving the builder p from the already public baseline does not create a hidden receiver key either. An independently justified encrypt-to-preimage primitive would itself need a real serialized implementation, not a renamed SourceOpen.

For future-source branches, Build additionally cannot rely on knowing the future authentic commitments, nor restrict all qualifying original witnesses to the preimage of one setup-chosen u. The three OR grounds remain independently sufficient; no such common preimage is assumed. A commitment/proof of vector consistency is not a mechanism for evaluating the unknown pads.

## 4. Handoff

The proposed mathematical change was whole-vector, session-bound transfer rather than a label-at-a-time gate. Both executable correction choices fail: one does not normalize across accepted sessions, the other publicly cancels the session binding. The independent-label first version is rejected by the existing mixing regression, not reimplemented. The preimage-based attempt does not produce the required correction from actual source commitments. No new garbling or OT primitive assumed. No generic black-box impossibility claim.

The precise remaining task for this direction is to generate A and a public Eval, jointly with a full-public simulator, that realizes the above correction on every qualifying original certificate without disclosing the pads or their equivalent through nonqualifying evaluations. Avoid per-position independent tokens, cancellation of public session hashes, public proof-only gating, and hidden sender-side OT response generation. A different scheme may abandon the fixed-input-label approach altogether. Even a correct vector-transfer primitive would require proof of composition with native VK/message, context, arbitrary QPT attack, related capsules, malicious setup, erased honest contributions and complete original source relevance. R316 coverage-only correction, R225 endpoint scope, network/deadline and all three challenge obligations unchanged. No qualifying result or ordinary PR comment.
