# Beaver final gate and public opening — 2026-12-03

NONQUALIFYING static construction/repair preflight. No original-source WKEM, native signature, full-public QPT theorem, or PR comment.

## Selection and provenance

Actual PVUGC PR #1 start and pre-write metadata: 8713138497e57b90aea32e43aa5b435111de6aab, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read recent substantive discussion (R176/R177/R225), exact-head PAIRED_FUNCTION_KEY_DUMMY_FRONTIER_PREFLIGHT_20261203.md (blob 4d991984344836092ba12b8fef003a43f87a4750), REGISTER_REKEY_CONTEXT_MERGE_PREFLIGHT_20261203.md and COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md. Narrow commit searches for proof-carrying, rerandomizable, hash chain release and MPC-in-the-head are not evidence of archival novelty. Destination absent (404). No web, new Core claims, external agents or executed checker. Static field identities below, not benchmark data.

Missing original operation: classical polynomial witness-free Build(x,S), public Open(C,w) for EVERY qualifying ORIGINAL w, producing the same fixed native capability S. Mathematical change from local rekeying, paired FSS, and source/native proof challenge retargeting: separate the entire public source verifier from the native secret, and attempt a single preprocessed **masked multiplication** by its Boolean result. This uses a complete original witness at the source-verification step and has no independent wire labels to mix. Only the final multiplication touches the native secret. Test the complete publicly exposed arithmetic interface first, then a joint correction which never exposes the individual hidden multiplication terms. This is not another coefficient basis, degree bound, label retarget or syndrome test.

## 1. Actual masked multiplication preflight

Let V_x(w) be the full deterministic bounded original verifier, including all three OR grounds and their authenticated relevance/maturity requirements. Embed v=V_x(w) in F=GF(2^ell), and consider a block S in F. (Multiple blocks would need separate or jointly secure masks.) Setup knows S and samples independent a,b uniformly in F. Set c=ab, e=S+b. All arithmetic below is in F. An ordinary Beaver multiplication of v by S uses the openings d=v+a, e and obtains

    P(d) = c + d b + e a + d e = v S.

If Build simply serializes e and the coefficients of the public affine evaluator P, correctness is exact for every w, but the coefficient of d is b+e=S, so this is not a cryptographic capsule. Publishing a table of P at d=a,a+1 with hidden row-selection bits is likewise not a hidden multiplication; the unordered outputs include S and zero. A native capability check can identify the correct result even if S is not otherwise recognizable. The raw release cannot be protected by putting a source proof checker before P.

Attempt to keep a,b,c hidden: publish a masked input generator D(w)=V_x(w)+a, and a hash-encrypted representation of P accessible on the value D(w). Unlike independent-gate garbling, this would expose only one masked output of an entire verification. But if D is total with the stated semantics, any supplied w, including an invalid one, reveals a=D(w)+V_x(w), since V is public. The adversary can then compute the accepting address a+1 without any valid evidence, even on FALSE. Ordinary hash encryption under an address-derived key gives no further restriction. For example, with known field addresses, ciphertexts E_j=jS XOR H(ctx,a+j) for j in {0,1} release at both addresses to anyone who computes a; a Boolean mask and unlabeled row order do not help. Hashing the full source proof before the honest call to the row evaluator is not enforcement. The generator is NOT implemented here; even granting a perfect one with total semantics does not secure this particular interface.

## 2. Joint correction and per-witness masks

Instead take a_w to be independently domain-separated keyed hash PRF outputs (mapped to F), so a chosen rejected input cannot reveal an accepting input's mask through one global shift. Retain b fixed, e=S+b, and c_w=a_w b. The desired formula is

    d_w=v+a_w
    P(w)=c_w+d_w b+e a_w+d_w e.

Open can derive its own mask a_w from d_w and the public v. This is not itself a leak of another input's mask. But a candidate public correction J(w)=c_w+e a_w leaks S on every w with a_w nonzero: J(w)=a_w S. The division J(w)/a_w uses just the exposed values for ONE input, independent of whether it is valid. Neither QROM programming nor secret coefficient interpolation is needed.

Avoid this by never exposing J or d_w b independently. Try instead a single jointly hidden multiplication correction

    G(w) = c_w+e a_w+d_w b
         = a_w S+(v+a_w)b
         = a_w e+v b.

Then P(w)=G(w)+d_w e=v S. This is the actual joint-normalization repair to the above leakage. If an implementation of G and D exposed no internal data, the algebraic view on a rejected input consists of d_w=a_w and G(w)=a_w e, and reveals no extra information about b beyond the public e in the independent-mask idealization. In particular the previous one-input division no longer applies to this joint output. However on an accepting input, G(w)+a_w e=b, which is the same fixed secret across *all* accepted witnesses. The residual public function is exactly

    T(w)=G(w)+a_w e = V_x(w) b.

An actual Build must serialize G,D without revealing b or their hidden intermediates. A hash PRF with the seed public computes the a_w terms but not T; publishing b to make T computable defeats release. Keeping the seed hidden and providing an inaccessible evaluator is not an implementation either. No claim that an efficient joint correction is impossible in general. The ordinary MPC security argument relies on at least one private party and therefore does not provide this serialization when all evaluation parties/tapes are public. In an ideal one-party-private computation of G,D, rejected-query privacy would only be a property of that ideal interface, not the full public capsule.

This reduction also exposes a boundary for a proposed proof-carrying switch. A complete authenticated transcript p for the original verifier can be included in the input to a_w=F_k(w,p). With v computed on the full transcript, the same equations hold. If the native correction is still callable by the masked address alone, a proof check in the caller does not restrict it. If the correction is instead cryptographically bound to the complete transcript and cannot be invoked on an invalid transcript, the implementation must already supply T(w,p) with the above semantics; ordinary commitments or a proof verifier do not generate that secret-dependent term. Granting a private computation of that term only restates the missing operation. No additional small fixture justified.

## 3. Joint simulation target and exact handoff

A useful next candidate from the MPC direction must supply a concrete noninteractive public representation of **the joint pair (G,D)**, or a different joint transcript distribution, not individually accessible Beaver terms. The target simulator must sample the entire representation including e, source commitments, native checking key/message and other capsules; it cannot merely simulate the rejected-output interface with hidden tapes. The fact that the ideal arithmetic rejected outputs add no leakage conditional on e is not a security claim for any serialized implementation, particularly when S is a fixed correlated native signature rather than uniform independent field data. On hard-TRUE instances the simulator/extractor must deal with arbitrary QPT recovery and accepted native forgeries, without volunteered field addresses or queries. A same-message forgery may not be covered by ordinary EUF. Malicious source-coin retention, auxiliary and selective opening correlations, and distributed useful setup remain unaddressed.

No original predicate weakened. In particular three independent OR grounds, exact claim/anchor/window, finite authenticated burn refutation, strict malformed-carrier typing and actual LC depth/relevance remain inside V. R316 remains coverage only. R225 requires slot-global veto or truly activation-bound native message. One-honest N-of-N setup, useful capsule correctness before funding and all-contribution release without online authority remain necessary. No claims about concrete SHA from these exact field identities. No further work on this carrier without a new operation that implements the joint correction without embedding the secret or a retained evaluator. Preservation only; not a qualifying missing advance.
