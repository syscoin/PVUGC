# Whole-session nonlinear garbling rekey — coupled gate correction preflight

Date 2026-12-29 local. Actual start: syscoin/PVUGC PR #1 open/draft/unmerged, research/pq-wkem-validation-20260918, 8c3c19f15ac95013cbd9b2124a38880a295007f3. Read metadata, recent substantive comments including R153/R176/R177/R225, head commit filename, exact PREFIX_DELEGATION_NATIVE_PAD_PREFLIGHT_20261229_c75cc49.md (blob 724707a9e08876a93338bf83d87cdc1439b942ee) and OR_PROOF_NATIVE_WITNESS_SWITCH_PREFLIGHT_20261229_3d0cd1d.md. Head reconfirmed; destination returned 404 at start ref. No external web or new Core source assertions.

## Selection

Missing original operation: issue only globally consistent, secret-bearing evaluation material for a complete future original source witness, permitting one frozen native pad to be recovered without exposing reusable base wire labels. Proposed mathematical change from static R289/R303 garbling: noninvertible, whole-witness-session rekeying of every gate, with a *coupled* correction rather than independently reusable per-wire translations. A label from a different session then cannot be substituted merely by matching a wire/bit identifier. No private additive coefficient evaluation (R327), no prefix signing template, no OR-proof transcript switch. Let R(x,w) denote the unchanged three-ground fully authenticated relation; this preflight is about actual hash-based correction generation, not a claim that R has been newly instantiated. The rekey idea is only worth implementing if the coupled correction can be serialized without a hidden evaluator and the source-label issuance is actually instantiated.

## Candidate algebra

Use injective framing and domain separation. Build chooses independent random base labels L[i,0], L[i,1] of length lambda for every wire of the bounded Boolean verifier. For a binary gate g=(i,j,o,f), base row for (a,b) is

    E[g,a,b] = L[o,f(a,b)] XOR H("row",ctx,g,L[i,a],L[j,b]).

Accepting output label L[out,1] supplies the native pad through D=sigma XOR H_expand("native",ctx,L[out,1]); reject label is independent. Context binds the full claim and exact native M/VK. This static garbling is not a solution. In the repair, derive session identifier d=H("session",ctx,canonical(w)) and noninvertible session labels

    U[i,b,d] = H("rekey",ctx,d,i,b,L[i,b]).

The intended one-session evaluator never receives base labels. Its exact required gate row is

    E_d[g,a,b] = U[o,f(a,b),d] XOR H("session-row",ctx,d,g,U[i,a,d],U[j,b,d]).

The original evidence must cryptographically issue the consistent input U-vector, not merely be checked after public label recovery. To use the same precommitted native secret in each accepting session, add a terminal correction T_d=U[out,1,d] XOR L[out,1] accessible only through the accepting session. The intended Open propagates session rows on the one evidence-derived vector and uses T_d to recover L[out,1], then D. A valid session could disclose its terminal base label because it already opens the fixed capability; intermediate base labels must remain unavailable. Neither the issuer nor T_d is assumed to exist. Source-dependent session naming alone is not admission: an adversary can hash invented bytes.

The precise coupled gate correction is

    Delta[g,a,b,d] = L[o,f(a,b)] XOR U[o,f(a,b),d]
                   XOR H("row",ctx,g,L[i,a],L[j,b])
                   XOR H("session-row",ctx,d,g,U[i,a,d],U[j,b,d]).

Then E XOR Delta = E_d. This equation yields a real sender algorithm for any specified d, without knowing w, but not a polynomial-size public sampler across future unknown d. The whole point of coupling is that Delta is one combined mask, not individually published translations. Supplying an oracle with the base labels would implement it but violate the serialized Build/Open boundary. Supplying Delta for every d entails exponential enumeration at lambda-bit session space (and does not implement evidence-dependent issuance).

## Repair attempts before implementation

1. Public per-wire translation P[i,b,d]=L[i,b] XOR U[i,b,d]. If a receiver gets any session label and its corresponding public translation, it recovers the reusable base label by XOR. The prior cross-session label/occurrence splice then applies to those base labels without any new hash break. Same issue for invertible public tweaks or a public reverse derivation L[i,b]=H(ctx,d,U[i,b,d]). Reject these variants before fixtures. The public terminal translation is different only if genuinely gated by an accepting label; simply placing its plaintext in the capsule with a public accept test is not sufficient.

2. Noninvertible public hash-derived U plus *only* combined Delta, no separate P. Algebraically the previous attack does not immediately recover L from the single combined mask: knowing U and the session-row hash leaves the base output label and base row hash jointly masked. But ordinary SHA does not provide a public algorithm evaluating Delta from E, d, and public metadata. From the displayed equation, the evaluator needs correlated unknown base-label values and the new hash pads. If it were given the relevant base labels to calculate these values, the previous splice would again apply. Merely hashing E together with d produces a public string, not a correctness identity relating the distinct hash inputs. A PRF with its base labels kept in a private evaluator is not a serialization. This is the remaining coupled-rekey candidate, not a proof it is impossible or secure.

3. Try to avoid Delta altogether by reusing the original E with a session-dependent output label defined on the fly: U'[o,d] = E XOR H("session-row",ctx,d,g,U'[i,d],U'[j,d]). This is a public recursive label generator for a single path. At reconvergent fanout the same wire can be needed by several downstream rows and the precomputed ciphertexts have no invariant making these generated labels match the independent session labels used by Build. Most importantly there is no fixed terminal value known to Build for arbitrary accepting w. Defining the terminal correction from the computed U'[out,d] and a hidden L[out,1] is exactly the missing common-pad transport, not a repair. If the output translation is made public via independent per-wire masks, case 1 returns. Reject this as a complete algorithm without a new global invariant and a serialized mechanism enforcing it.

## Handoff

A future rekey attempt must implement a joint classical sampler (C, native-mask) and public evaluation for original evidence that gives the consistent input U-vector, the necessary coupled Delta rows and accepting terminal transport for every qualifying w. It must simultaneously simulate the public correction object and native endpoint in the FALSE/hard-TRUE full-public QPT model, including correlations from all sessions, malicious source coins, related capsules and selective openings. It is not sufficient to assume independent U-labels or a constrained source issuer, publish per-wire XOR translations, or demonstrate an honest-path evaluation given hidden base keys. The unknown coupled correction is an exact algebraic target, not an independent cryptographic assumption or a claimed secure primitive. Do not implement larger static-label fixtures or test hash placements without a new mechanism for it.

Nonqualifying symbolic construction/repair preflight, no numerical checker or agents invoked. No actual original source admission, native signature, QPT reduction or full Build/Open achieved. No change to R316 maturity correction, R225 endpoint scope, three original grounds, malicious setup or network assumptions. No ordinary PR comment.
