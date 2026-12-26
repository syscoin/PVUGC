# Offline authenticated-MPC preprocessing as a source release carrier — 2026-11-29 UTC

Nonqualifying static construction/repair iteration. No secure original-source WKEM.

## Selection and provenance

Actual syscoin/PVUGC PR #1 was open, draft and unmerged, with head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start SHA 236ef216abd2e3a9f0ef252bcbad934d361140ea. Read PR metadata, recent substantive issue comments through R225, head commit metadata and exact-version SOURCE_AUTHENTICATED_CUT_TRANSPORT_PREFLIGHT_20261129.md (blob d1b686715e1e3f90560422e3617ba7f68d4d0cd5), SOURCE_DECOY_RELATION_LIFT_PREFLIGHT_20261129.md, SOURCE_EQUIVOCABLE_COMMITMENT_TRANSPORT_20261129.md, SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md, SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md, and SOURCE_SEPARATOR_RECTANGLE_PREFLIGHT_20261128.md. Rechecked the same head and absence of this new path (404). No web, external literature, other repository, agents, new Core conclusions, native signature generation or executed cryptographic tests. Static equations only.

The missing operation is an offline preprocessor that encodes a fixed cancellation capability and enables ANY future ORIGINAL certificate to activate a single, globally authenticated computation, without a private evaluator or a second party online. Consider authenticated two-party computation rather than local garbled row labels: authenticate the entire arithmetic evaluation and its final opening using a secret global MAC key, with all verifier inputs fixed to a single actual source witness. The mathematical change intended to prevent R289's mixing is an authenticated opening of the actual output of one computation, not possession of independently selectable intermediate labels. A public hash commitment to the complete source witness and trace binds the batch. Determine whether the offline sender's preprocessing and final MAC check can be made publicly usable without exporting the release capability or a secret authentication key.

Keep V(x,w) the FULL bounded original verifier, with the three independently sufficient OR grounds and all authentic source, relevance, context, claim, anchor, maturity, deadline/reset predicates unchanged. The arithmetic circuit is just a compilation of V, not a new source relation. The following is a preflight at the cryptographic interface; it does not assume deployed PQ Bitcoin or a new source registry.

## 1. Exact multiplication-opening interface

Work in F=GF(2^lambda), with 0 and 1 embedded as bits. Encode the fixed sigma_cancel via a random field element K and a context-bound hash stream wrap E. Conceptually the release circuit computes v=V(x,w) and the field product Y=v K. Every qualifying w has v=1, so this is exact all-witness common-key correctness. For a rejecting trace the product is zero; it is not sufficient to return a tag asserting a successful check.

In ordinary authenticated MPC each wire z is held in additive shares z_0,z_1, with additive MAC shares m_0,m_1 satisfying m_0+m_1=alpha z for a secret shared alpha. For multiplication of u and z, preprocessing samples a,b,c=ab (all shared and authenticated). Online participants open d=u-a and e=z-b and compute shared

    uz = c + db + ea + de.

The MAC check on public openings uses private authentication shares. The authenticated final opening requires both parties' output shares. In a normal private two-party execution an honest party supplies a share only after a successful check. This is the new interface being investigated, not a claim that standard MPC already gives public noninteractive evaluation.

At the final product u=v,z=K the offline party knows K at Build. It may precompute e=K-b. This really does eliminate one online opening, independent of the unknown source. It does NOT eliminate the source-dependent other opening d=v-a or the sender's output share. The sender's share after fixing e has the form

    y_0(d) = c_0 + e a_0 + d b_0 + delta_0 de,

where delta_0 is a public allocation of the public de term; the receiver's formula is analogous. If the sender serializes all coefficients and enough shares for public evaluation of the final product, the public formula can evaluate it at the input corresponding to v=1. In the variant publishing a and the complete response function, simply choose d=1-a and combine the shares to recover K, without computing V at all. If a stays private and the full product response is published as a function of d, subtracting its outputs at any two distinct d recovers the product slope K. This is an instance of the already-recorded public additive response attack (R327), not a new polynomial-evaluator candidate: reject it before implementation. Do not vary the field, number of masks or polynomial basis.

The precise new repair attempt is to restrict the release of y_0 to a batch-authenticated online opening, NOT to publish this unguarded function or a new coefficient basis.

## 2. Batch-MAC transport attempt with a single full-trace commitment

For a completed actual source trace T(w), publish or compute the commitment

    rho = H("trace",ctx,canonical(w),canonical(T(w))).

The batch check may use context-separated hash challenges derived from rho, full transcript, and declared openings. To avoid exposing a stable alpha tag directly, consider per-wire random offsets beta_i (known to Build) and offset tags

    t_i = alpha z_i + beta_i.

For a fixed session, authentic addition uses public correction beta_k-beta_i-beta_j (with the appropriate signs, which coincide in characteristic two). This is exact when z_k=z_i+z_j. Authenticate the final output v and the d opening in the same batch, not by unrelated per-gate authorization. If the full trace is correct and accepting, the intended release token is the verified MAC of d=1-a tied to rho. This is meant to replace the online party's discretionary response after a correct MAC check.

First consider fixed offsets. If public input delivery/evaluation makes the two tags for one wire's distinct field values available from any two chosen traces, then

    alpha = (t_i(z)-t_i(z'))/(z-z').

The offsets cancel. This is not a mixed local-row derivation of an accepting output. It recovers the global authentication key before any acceptance computation, using just the two legitimately generated local authentication tags and their public wire values. For Boolean input tags the difference of the tags at 0 and 1 is alpha. Once alpha is known, one available tag on the target wire determines its offset and allows its arbitrary value tag. Domain binding a public hash challenge to rho does not change these arithmetic identities. The attack requires the specified public tag delivery for different wire values; it does not claim that two complete accepted ORIGINAL certificates exist, nor that every possible MAC scheme has this leakage. In an honest MPC protocol such complete tags are not delivered to either single party.

A proposed repair is to generate independent offsets per full session. Public offset shifts beta_i(rho)=beta_i+H("shift",ctx,i,rho) do not help: subtract the public shifts before taking the differences. Reject that variant by the same equation. Secret offsets beta_i(rho)=H("offset",ctx,i,s_i,rho) for hidden seeds s_i would avoid this particular cancellation, but the honest public evaluator needs the necessary offset corrections for addition, multiplication and final opening at arbitrary rho. Publishing the seeds makes the offsets public; treating the hash of a secret seed as an available public function is invalid. The independently calibrated correction and stable-seed export variants are already addressed by SOURCE_SESSION_REFRESH_PREFLIGHT; do not repeat those experiments.

A nonlinear hash MAC for the entire T, rather than arithmetic tags, avoids the displayed tag-subtraction identity. However ordinary MAC verification requires the MAC key, and a hash commitment to that key does not give a public MAC generator. A public proof that T is a valid ORIGINAL trace can prove the relation without any MAC key, but does not by itself produce the hidden offline output share. This is the remaining online-to-offline authorization problem, not a failure of ordinary MPC correctness or a general impossibility of authenticated computations.

## 3. Explicit attempt to replace the offline party by a proof-guarded public ciphertext

Suppose we avoid all the above arithmetic key leaks and give the opener a public hash-only proof system for the FULL relation including the declared batch opening. Grant soundness and completeness of that proof system as a diagnostic. For an accepting trace let pi(w;r) be a proof that the trace is authentic, satisfies V=1, and the declared final multiplication opening is correct. The proof is public and varies across witnesses and proof randomness.

Try to serialize the sender's final response share under a hash pad keyed by that proof:

    B = y_0(1-a) XOR H("response",ctx,canonical(pi)).

This is a real sender response if Build knows pi; the recipient supplies pi and the same public hash yields y_0. But at Build there is no future ORIGINAL witness. Even a perfect proof verifier does not generate a proof or a shared secret from every future proof. Fix two distinct canonical accepting proofs and independent random-oracle response domain. One fixed B cannot unwrap to the same y_0 for both unless the pads coincide (probability 2^(-lambda) in that restricted independent-proof diagnostic). This is the already-known distinct-source-pad mismatch, so reject it without testing. A public correction for each proof would require a compressed source-dependent common response map, which is the missing original release operation. If instead the pad is derived from the public verifier output ACCEPT, anyone can compute it. An honest-code branch that checks pi before sending an otherwise public share does not enforce this condition against a public caller.

Importantly a publicly checkable MAC failure, commitment binding, or knowledge-sound proof of the source predicate cannot itself withhold data already computable from the capsule. In a private MPC execution a party's withholding of its output share is real; in the desired serialized public evaluator it must be replaced by an actual cryptographic source-dependent recovery. This gap exists even granting a proof of the full original source, not merely of a weaker subpredicate.

## 4. Joint simulator and handoff

Ordinary authenticated-MPC simulation models different private party views and an online opening policy. It cannot be imported after publishing both parties' preprocessing and response information. With unguarded multiplication, the public transcript decodes K; with fixed-offset complete tags, the public transcript exposes alpha under the specified tag-delivery condition; with hidden authentication shares the public response algorithm is missing. A simulator sampling independent hidden MAC keys while also supplying two complete fixed-offset tags must preserve the subtraction relation; a simulator withholding one such tag changes the public interface. Proof-system simulation alone does not implement the missing response encryption. No QPT rewinding/extraction, concrete SHA inference, malicious setup validation or native forgery theorem follows.

A genuinely different continuation of this route needs an explicit **offline sender-share delivery** mechanism, jointly simulated with all authenticated preprocessing, that is computable from any full actual ORIGINAL certificate but cannot be evaluated at an arbitrarily selected output value or forged batch opening. In particular a public MAC or proof verifier is not that mechanism. Do not spend more runs on additive response coefficient choices, static or publicly shifted MAC offsets, stable secret export, proof-hash pads, or an abstract party that checks a proof and releases a share. The missing operation is a real serialized cryptographic replacement for that party, not a larger MPC circuit or a better verifier.

No changes to the native endpoint, source rules or required original OR grounds. R225 slot-global veto versus native activation binding still must be chosen explicitly; R316 remains coverage-only. No qualifying missing advance or ordinary PR comment.
