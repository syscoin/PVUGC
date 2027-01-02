# Source-correlated MPC preprocessing: public reconstruction preflight

2026-12-29. Actual PR #1 start 1bc27b5266dc2cde9365afadc61251b61974acd0, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments R122A/R153/R176/R177/R225, head changed filename, exact head DUAL_KEY_PREFIX_FSS_RELEASE_PREFLIGHT_20261229_f7ef98e.md (blob c20d438b393ee2eb256230eae2a6b75d76dc279e), exact-current-head PROVENANCE_GRAPH_GAUGE_RELEASE_PREFLIGHT_20261229_c8f7398.md and WITNESS_EQUIVOCATION_RELEASE_PREFLIGHT_20261228_d80dc9a.md. Re-read head unchanged; proposed new path returned NOT_FOUND 404. No web, external literature, new Core source facts, agents, or executed fixtures. This is bounded symbolic construction/repair selection, not archive-wide novelty.

## Candidate selection

Missing operation: convert original evidence unknown at Build into the second participant's input-dependent preprocessing of a secret-dependent evaluation, without an online party or revealing its secret shares in the joint serialized view. Try a single whole-witness MPC input and correlated multiplication preprocessing, instead of exposing alternative wire labels (R289) or a private-coefficient polynomial of invalid trace assignments (R327). The intended change is that a transcript is generated using one canonical complete original input and correlated arithmetic masks; ordinary local-label switching is not the intended evaluation interface. No generic public MPC compiler or secret-evaluation oracle is assumed.

Let V_x(w) be the unchanged original verifier with all three sufficient challenge grounds. Embed the Boolean output b=V_x(w) into a field F of size q >= 2^lambda. Work one field element K of a uniformly sampled symmetric key at a time, with the endpoint capability encrypted under the complete key and claim context. The target secret output is K*b, with no accessible K when b=0. Ordinary MPC for this circuit would be easy with private party state, but our setting publishes a serialized program rather than leaving a party online. The candidate must supply the actual public reconstruction.

## Explicit preprocessing candidate

In additive two-party sharing, a multiplication triple has a=a0+a1, t=t0+t1, c=c0+c1=a*t. For shares K_i,b_i, the opened differences are d=K-a and e=b-t. Correct multiplication shares are

    z0 = c0+d*t0+e*a0+d*e
    z1 = c1+d*t1+e*a1.

Then z0+z1 = (a+d)(t+e)=K*b. The formula is exact over any field; no homomorphic hash is presumed. It uses one multiplication even when V_x is evaluated outside MPC by the original witness holder. It would also be usable per gate in an ordinary arithmetic circuit.

Try the following noninteractive serialization: sample a0,t0,c0 and a secret share K0 at Build; choose K1=K-K0. Derive party 1's triple material from three domain-separated hash expansions of the complete original w and context, denoted A(w),T(w),C(w). Put party 0's state (or its publicly expandable seed) in the capsule, with a public correction J(w) for c1. Then Open computes a1=A(w), t1=T(w), c1=C(w)+J(w). This is not two-key prefix FSS: there is no target prefix encoded, and the unknown input is supposed to provide correlated material for any accepted original witness. To avoid assuming a hidden-party interface, test the equations on this exact serialized view before implementing.

Correctness requires

    J(w) = (a0+A(w))*(t0+T(w)) - c0 - C(w).

If party 0's triple material is public, this correction is computable without any source validity condition. It gives genuine triples for every string, so correlation alone does not enforce V_x. Also the public opened multiplication difference d=K-a reveals K=d+a as soon as the full triple mask a is available. This holds even on an honest execution with b=0; checking output validity later cannot erase the reconstructed K. This is a transcript-level issue, not a polynomial interpolation attack on the source trace. If the secret input shares themselves are serialized in public state, reconstruction is even more direct.

A simulator given only the false output zero and public transcript cannot sample the joint distribution independently of K: the efficiently computed statistic d+a equals K exactly. Ordinary private-channel MPC privacy is inapplicable when all shares and opening differences are in the public view. Encrypting party 0's material under H(ctx,w) would require Build to generate a valid encryption for every unknown qualifying w; using one independently sampled key instead does not implement source-based opening.

## Repair: never disclose party 0's triple mask

Keep a0,t0,c0 hidden; seek a compact correction generator that emits the above J(w) from the original source without exposing those constants. Define J'(w)=J(w)+C(w)-A(w)*T(w), so the required correction satisfies

    J'(w) = t0*A(w) + a0*T(w) + (a0*t0-c0).

This identity is a test of the proposed triple generator, not a claim about arbitrary MPC preprocessing. An implementation supplying these corrections for every candidate string has exactly the reusable affine-mask interface excluded by the anti-spinning rule: it reveals the hidden linear combination in publicly known features. For example, for three values with feature rows (A(w_i),T(w_i),1) of rank 3, Gaussian elimination determines t0,a0,a0*t0-c0. Even without rank 3, no proof of secrecy follows. Do not implement or sweep this repair. If corrections are issued only for authentic accepted w, their generation is the missing original-source operation. A plain V_x branch controlling access to stored constants cannot supply that operation.

One can avoid the publicly opened d by trying to publish masked output shares directly, computing z0 with d,e hidden. But z0 contains hidden products d*t0, e*a0, d*e. A public evaluator must implement those terms in a form that does not reveal the masks or allow evaluation with chosen d,e. Granting such a secret-dependent public multiplication interface would assume the core capability the candidate was meant to construct. Authenticating a purported transcript by a hash or proof of V_x does not by itself evaluate those hidden terms. No claimed reduction for arbitrary public programs follows from these observations.

A future MPC-based attempt must change the preprocessing correlation itself, rather than merely obscure these triples, or rely on private participant state. Specifically it must give classical-PPT public correction generation for *unknown* original evidence and simulate all serialized states, reconstruction differences and correlated native endpoint information together; no ordinary MPC security theorem with one hidden party establishes that. It must provide that correlation without any unrestricted affine interface above, without publicly reconstructible input masks, and without requiring a new online preprocessing exchange. No fixture was warranted after these exact checks.

## Handoff

No practical original Build/Open, joint QPT simulation, arbitrary hard-TRUE extraction/native forgery reduction, or malicious setup result. Preserve every-witness completeness, all three original OR grounds and actual source authentication, R316 correction, full claim/endpoint context and R225 explicit slot scope, malicious source-coin retention, siblings/selective openings, all fixed contributions, no on-chain source verifier and unchanged network assumptions. Do not continue by varying the triple basis, coefficient degree, masks or number of traces. This is a rejected construction/repair, not a new general impossibility theorem or a qualifying user update. No ordinary PR comment or production changes.
