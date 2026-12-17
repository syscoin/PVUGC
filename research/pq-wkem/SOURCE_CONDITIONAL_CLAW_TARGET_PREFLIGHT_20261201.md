# Source-conditioned claws versus target transport — preflight, 2026-12-01

NONQUALIFYING. Static construction/repair attempt, rejected before implementing; no source checker, native signature, or practical WKEM produced. No ordinary PR comment.

## Selection and provenance

Actual start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, befeb972cfcabdaef939db04d7f00b2580b4d038. Read PR metadata, recent substantive comments (including R225), exact head commit metadata and SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md (blob a17745431b89cfa9beb258845c3c452e3b02fd76). New destination checked absent (404). No web, external literature, Core source claims, or entire PR diff.

Missing operation: public classical PPT Build_inc(x_W,S) before arbitrary future original certificates, and public Open_inc(C,w)=S on every qualifying original w. Need full-public false/hard-true recovery and native-forgery reduction. The last OR-transcript preflight needed a response at a fixed commitment. This iteration changes the representation: use a global source-conditioned claw in a public hash function, and attempt to transfer the claw to a randomly chosen ciphertext target. No local reusable wire labels (R289), degree-limited additive evaluator (R327), or source proof transcript transport. All three original OR branches remain in R(x,w). The construction must do more than permit finding an arbitrary claw.

## 1. Candidate: source-conditioned claw KEM

For preflight, allow a uniform lambda-bit salt z and independent ideal random oracles H:{0,1}^lambda -> {0,1}^ell, G:{0,1}^lambda -> {0,1}^L, and H_bad over encodings of (w,u). These are separate ideal domains from original source validation and native signing. This is not a theorem about concrete SHA. L is the frozen native signature length. Let x contain all necessary claim and native-message binding.

Build chooses z uniformly, c=H(z), B=S XOR G(z). Serialize x,c,B, native verification context, and the following public claw function (the relation checker is public):
 
    F(0,u) = H(u)
    F(1,w,u) = H(u) if R(x,w)=1 else H_bad(w,u).

A genuine original witness provides a claw at every KNOWN u. A more general switch substitutes a public witness-derived permutation P_w of the salt space:
 
    F(1,w,u) = H(P_w(u)) if R(x,w)=1 else H_bad(w,u).

A valid witness now converts a first-branch input v into a second-branch input u=P_w^(-1)(v). This has global witness checking, no common original witness, and no exponential table. It is not yet target transport.

The intended Open computes a second-branch preimage (1,w,u) of c, then uses G(P_w(u)) to recover S. If P_w(u)=z, correctness follows and every witness yields the same exact capability. The exact missing operation is finding u for a ciphertext target c chosen before w exists, without disclosing z to the public. The existence of a claw at every known input does not provide this.

Publishing z, or a public salt-recovery procedure, immediately exposes B XOR G(z) without R. Publishing only c leaves a chosen-target hash preimage problem even for a valid source holder. A witness-specific permutation does not transfer a claw to an unknown input: a chosen-target claw algorithm is already an inverter for H on c (unless it uses a collision). An arbitrary known-input claw is not a chosen-target claw. No extra labels or pads are implemented to hide this distinction.

## 2. Joint QROM check of this precise candidate

The following is a rejection of the proposed encapsulation, NOT a general no-go theorem. Grant the opener a genuine valid original certificate; consider a source execution independent of the newly chosen private salt, except for public capsule fields. For a fixed independent witness this suffices; alternatively a source sampler can use public fields and independent original-source coins, and its access to the salt domains must be counted in q. No claim is made about a source witness that encodes the hidden setup salt itself. That would change the original evidence premise. Native signing and independent public auxiliary data A may be correlated with S, x, and each other but are independent of the fresh salt domains and z.

Set N=2^lambda. Sample z uniform, c,p independently uniform of lengths ell,L. Sample independent ideal oracles H0,G0 and define H1,G1 by replacing their values at z with c,p. (Other oracle domains unchanged.) Serialize the same (x,c,B=S XOR p,A) in both games. With H1,G1 this is exactly the real joint distribution of Build: sampling then exposing a random oracle value at z is identical to sampling that value first and overwriting the entry of an independent random oracle.

In the baseline with H0,G0 the hidden z is independent of the full public input, oracle and source witness (under the independence premise above). For any q-query QPT algorithm, compare its final states in the two games by the usual query-by-query telescoping hybrid with BASELINE prefix and reprogrammed suffix. At a baseline query, let a_z be squared amplitude on a query to either modified domain at salt z. Its expected value over z is at most 1/N, including an arbitrary auxiliary workspace. The norm change from replacing the query oracle is at most 2 sqrt(a_z), so its expected value is at most 2/sqrt(N) by Cauchy-Schwarz. Unitary suffixes preserve norm; sum over q queries. Purify classical randomness or average over it. The expected trace-distance bound is at most 2q/sqrt(N). This argument is a direct hybrid for the ideal domains with an independent random hidden address, not classical extraction, a logged-query assumption, or a theorem about reprogramming a concrete hash.

In the baseline, probability of outputting z is 1/N at most, hence in the real game success at most 1/N+2q/sqrt(N). Even if the candidate Open is permitted to use any second-branch preimage whose H value equals c, the probability that a second salt v != z with H1(v)=c exists is at most (N-1)2^-ell by the union bound. Thus for ell >= 2lambda, finding any preimage of c remains negligible for polynomial q. The permutation P_w and the complete original verifier can be run coherently or classically and their calls to the changed domains counted; they do not change this result. This rejects the explicit chosen-target Open even for a true source instance. It does not require false-instance splicing or representation-only extraction.

A stronger scoped check rules out bypassing preimage recovery for this capsule format by directly outputting the correct S. In the baseline, B is an independent uniform one-time pad ciphertext, c is independent uniform, and the salt-domain oracles are independent of S. Recovery probability is consequently bounded by the best recovery probability of S from (x,A,w) and independent randomness/oracles, plus 2q/sqrt(N) in the real game. For a fresh native key independent of the original witness, no auxiliary signature leakage, fixed context and previously unsigned native message M, output of S in that baseline is an accepted forgery and would contradict suitable QPT native EUF under that setup. The reduction samples c,B uniformly without needing S. If public A contains an exact hash commitment to S or other correlated secret-dependent data, baseline secrecy needs an independent justification; ordinary EUF alone need not simulate that extra data. The chosen-target preimage rejection above does not need native EUF. If the setup already reveals S, the target secrecy is trivially lost. These are scoped checks, not full-public security of a working system.

## 3. Repair selection: target transport rather than more claw domains

A natural repair is to add a public transform T_x generated during Build that maps (c,w) to a claw at c. It could return u, or directly evaluate G(P_w(u)) without returning u. The former supplies a target H preimage with substantial probability; the latter supplies the pad. For the independent-salt capsule above neither exists with completeness and the specified independent hash assumptions. In particular, appending any polynomial-time public function of (x,c,B,A) does not help (fold its evaluation into the adversary/opener); appending public verifier proofs or a witness-randomization seed from those fields does not change the hybrid.

A substantively different Build could append a new salt-dependent field D_x(z) not simulatable from (x,c,B,A) and independent random coins. The present hybrid no longer applies to such a field: its distribution may correlate with the hidden address. This identifies exactly what must change. Do not claim a barrier against all such fields. A next construction must serialize D_x(z) and exhibit its joint simulation/recovery proof; merely defining a source-controlled trapdoor inverter or a chameleon hash whose trapdoor is ANY original witness does not construct it. A standard binding hash commitment has no such trapdoor. A public OR condition that bypasses an opening check when R=1 does not recover the original opening or frozen pad. Arbitrary claws, equivocable acceptance and chosen-target transport are different capabilities.

No more trials of permutations, longer salt/pad parameters, arbitrary-claw fixtures, public verifier changes, or unrelated preimage puzzles. This iteration has no qualifying advance. It preserves the original source relation, not a simpler registered-credential version. A different route would need actual source-dependent correlation (before unknown witnesses), not a native transcript, witness-dependent labels that cannot be generated, or hidden evaluator.

## 4. Remaining composition requirements

The three original OR branches, actual LC depth and claim prefix, authenticated complete carrier for tag faults, finite burn refutation and exact same-anchor work remain unchanged and unimplemented here. No Core consensus or deployment claim. Binding of claim/outpoint/chain/window/amount/recipient/cancel context, R225 slot-global versus activation-specific decision, malicious one-honest N-of-N setup/correctness/erasure/abort, source-coin retention, related capsules, selective openings and same-message native forgery are still open. The independent salt-domain hybrid is not a simulation of correlated source labels and makes no security assertion about a proposed future D_x. No code run, no production changes, no qualifying report.
