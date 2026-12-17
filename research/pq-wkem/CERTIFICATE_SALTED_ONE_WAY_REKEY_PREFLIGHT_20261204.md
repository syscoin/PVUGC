# Certificate-salted one-way rekeying — source release preflight (2026-12-04)

NONQUALIFYING; no ORIGINAL-source release or full-public QPT security proof. No ordinary PR comment.

## Provenance and selection

Actual syscoin/PVUGC PR #1 is open, draft, unmerged, branch research/pq-wkem-validation-20260918, start and pre-write head 9cb02a2d0a9e765b58b1ab025169fc25ab87aaff. Read PR metadata, last five returned substantive discussion comments through R225, exact head ORDERED_PERMUTATION_SOURCE_RELEASE_PREFLIGHT_20261204.md (blob 53be4eac188b3f42338eafc89ebb6be10a81c6f0) and MPC_PREPROCESSING_TRANSCRIPT_BOUND_RELEASE_20261204.md at this same head. Exact new destination lookup returned NOT_FOUND/404. No external web/literature or Core read; no new source-consensus claims.

Missing operation: serialized witness-independent classical-PPT Build(x,S), public Open(C,w) = S for EVERY qualifying ORIGINAL source certificate, with S the same frozen safe native cancellation capability. Keep the three independently sufficient original OR grounds, actual source admission, claim relevance and LC maturity, full context and native binding. Use V_x only as notation for the actual bounded verifier, not as a substitute easier relation.

Candidate mathematical change: instead of public invertible transcript refresh (previous MPC preflight) or a freely selectable ordered product (head preflight), use a noninvertible hash transformation of each original garbled label under the commitment to an entire original certificate. The hope is that label occurrences from different certificates cannot be combined because their transformed labels inhabit different digest domains. Closest regression R289: incompatible local witness fragments collectively open a false circuit. Before implementing, check whether the one-way transformation actually removes the adversary's ability to forward-transport such fragments to a single selected domain. Noninvertibility alone only prevents transporting backwards.

## Serialized candidate and forward transport

Let ctx be an injective encoding of claim, capsule, source anchors and frozen VK/message; let d(w)=H("full-certificate",ctx,encode(w)) for canonical witness bytes. Suppose a base encoded computation C_0 has labeled wires indexed by i and value b, labels L_(i,b), and public gate evaluation. Let L_* denote its accepting output label. This is the usual two-label abstraction; the argument extends to occurrence-indexed and multi-symbol labels. No independence of source-derived labels is assumed.

Build samples the base labels and garbled tables before any future w is known. Try public per-domain rekeying

    T_(d,i)(ell) = H("rekey",ctx,d,i,ell)
    L'_(i,b,d) = T_(d,i)(L_(i,b)).

The desired public algorithm Rekey(C_0,d) outputs C_d whose gate operation commutes with label transport on each originally allowed local row: for a gate G of inputs i,j and output k,

    Eval(C_d,G,T_(d,i)(L_(i,a)),T_(d,j)(L_(j,b)))
      = T_(d,k)(L_(k,G(a,b))).

This equation is required for the simple rekeyed-garbling approach, not a theorem that arbitrary garbling supports it. Grant it provisionally to test the intended repair. Open computes d from the actual witness, obtains active input labels, evaluates C_d, and derives S from the transformed accepting label.

Suppose unauthorized public local-fragment processing can obtain a collection of base input/occurrence labels that has a relaxed evaluation yielding L_* although no supplied full original certificate is qualifying. Pick ANY w_0 (it may be invalid), compute d_0=d(w_0), then apply T_(d_0,i) to every exposed label in that collection. By induction on the original relaxed evaluation, every gate result is the correctly transported label for its local row. The same relaxed evaluation yields T_(d_0,*)(L_*). No hash inverse, collision, equivocation in d_0, same-digest alternate witness, secret coins or gate representation from an arbitrary adversary is needed. The attacker chooses one digest throughout. The proof applies even if T is a random oracle with distinct domains and arbitrarily large output length. It is forward transport, not the previous public inverse-normalization argument.

The relevant condition is exposure of the locally needed labels, not publication of ALL labels. For example, abstractly consider two occurrences of a single bit with predicate x AND NOT x, each exposed active label obtained from a different locally accepted assignment. Any original relaxed sequence using value 1 for the first and 0 for the second reaches L_*; forward transport preserves both occurrence choices in one chosen d_0. This is a synthetic illustration of R289, not a claim that an actual BTC/SYS FALSE instance has been instantiated. The general transport implication is conditional on the original splice being available; it is not an attack on every possible source encoding.

## Aligning output without a new secret evaluator

Even granting public Rekey, Build must align the accepting transformed label in every certificate domain to the SAME S. A single fixed pad D=S xor H_L("out",ctx,L_*) cannot in general be decrypted by H_L("out",ctx,d,T_(d,*)(L_*)); these are distinct inputs in the QROM idealization. Publishing a public adjustment A(d) with

    D xor A(d) xor H_L("out",ctx,d,T_(d,*)(L_*)) = S

or equivalently a public per-domain ciphertext D_d for the same S gives the forward-transport attack exactly the same terminal decoder as honest Open. Conditioning A on the entire w instead of d does not help when A is publicly computable on invalid w and the only source check is an optional honest-code branch. An adjustment table for every admissible domain is not PPT in general. If A genuinely cannot be evaluated without a qualifying original witness, that is an additional protected source-dependent computation, not achieved by hashing the labels.

Try eliminating the base-label interface: only expose a full-witness-dependent label derivation J(C,w,i), never base labels. Require that every successful local input label in a fixed d domain corresponds to a single globally consistent original certificate (and all intermediate labels are similarly bound). A public implementation J=H(ctx,d(w),i,w_i) is insufficient because any party can evaluate the same hash with any b in place of w_i. A hash commitment is binding as a commitment, not an access-control rule for the hash evaluator. Even if a proof of consistency of J with w is supplied, verification of that proof is not an encryption key unless cryptographically enforced by the encoded gate rows.

One might instead use secret labels and make J conditional on proving a preimage of d with the correct bit; then the required operation is a serialized hash-only protected evaluator for that condition, with correlated label output for each i and a compatible gate table for every d. A public program with embedded label constants exposes those constants; encrypting them by H(w) would require Build to know or cover all future witnesses. Hash-based table encryption does not provide a public rekey algorithm by itself: to regenerate a row one needs transformed input and output labels or an independently constructed encryption/update mechanism. Giving all these labels directly defeats the intended gate. No such independent mechanism and full-public joint simulator were constructed here.

## Security and handoff

This preflight rejects the public-transport variant before implementing another fixture, exactly because the closest splice survives. There is no executed checker, no parameter sweep, no claimed novel secure restricted lemma and no generic impossibility theorem. The useful discriminator for the next selection is whether a proposed rekey system **removes** the transport interface and gives actual, jointly simulatable public table regeneration and source-derived input acquisition without exposing base labels; merely making the label map one-way or binding a digest into every row does not do so. A sound proof verifier alone does not implement these algorithms.

No full-public FALSE or hard-TRUE recovery/forgery reduction, no arbitrary coherent-query or auxiliary/sibling-capsule simulator, no malicious pre-funding setup proof, and no same-message native forgery proof. No source-rule change or correction of a previous accepted security claim. Keep R316 as coverage regression only, R225 endpoint choice explicit (slot-global veto or native activation binding), all original grounds and LC depth, no online issuer or source quorum, no change to the original target. No qualifying notification. Contents create action lacks an expected-head lease; head reread and unique new path used, no overwrite or force push.
