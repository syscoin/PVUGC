# Source-trapdoor equivocation preflight - 2026-12-04

NONQUALIFYING. Construction-selection and static repair analysis, not an implemented WKEM, a new source-consensus claim, a native signature implementation, or a general impossibility theorem.

## Continuity and change selected

Actual PR #1 metadata read: open/draft/unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918, start d71307a9178a00925ad7dc65978da8a7cfe73996. Read recent substantive discussion including R153/R176/R177/R225; inspected the head commit's changed filename and read FIXED_VIEW_COMPLETION_PREFLIGHT_20261204_0d7c760.md at that exact commit, blob 4ae073912ceae34242a3e239e03da48a75e33d7c. Rechecked head and new path absence (404). No external literature, web, other repositories, source changes, agents or executable tests.

The missing ORIGINAL operation is a serialized classical-PPT Build(x_W,S) before the future qualifying evidence is available, and public Open(C,w)=S for every ORIGINAL w, with S the fixed safe cancellation capability. All three OR grounds, source relevance and admission, context and timing, and the R225 endpoint boundary remain unchanged. No claim is made about deployment.

The preceding fixed-view attempt failed because a binding commitment cannot be opened to both the setup's native input and a different future source input without a collision. Instead of another binding transcript or garbled-label layout, change the commitment's *binding rule*: allow a deliberately different source opening at the level of a public function, but only with an authentic ORIGINAL certificate. This avoids the previous collision contradiction because the two branches are explicitly different functions; it neither relies on a low-degree private evaluator nor assembles independent intermediate labels. The question to test is whether source-trapdoor equivocation can be upgraded into recovery of the actual native capability, rather than merely producing a different opening. This is a preflight for this specific construction, not for all witness-dependent chameleon functions.

## First construction: conditional collision, not conditional recovery

Let ctx include all fixed claim and native-message commitments. V_x(w) is the entire ORIGINAL verifier, not an externally supplied acceptance bit. Treat it as the existing required deterministic polynomial-time predicate; do not replace it with a toy predicate or claim an implementation here. Let H_c be a domain-separated hash with lambda-bit output. Define a public partial function with injective typed inputs:

    F_x(0,r)     = H_c(ctx,r)
    F_x(1,w,y)   = y                  if V_x(w)=1 and |y|=lambda
                 = bottom             otherwise.

For any ordinary opening r and y=F_x(0,r), every qualifying w produces a distinct source opening (1,w,y) with the same output. The source opening is constructible even without r. For a FALSE instance, no cross-branch accepting collision exists; ordinary-branch collisions reduce to H_c collisions. For an arbitrary hard-TRUE accepted source-branch opening, the opening itself contains an ORIGINAL certificate. These statements concern F_x's explicit typed opening interface only. They do not prove security for an adversary outputting a Bitcoin signature, and they do not extract anything from an adversary who only outputs y.

This changes the earlier fixed-view issue in a mathematically explicit way: alternate openings are intended and do not require a collision in H_c. It also illustrates why even an all-witness source-controlled equivocation mechanism is not the required release. The new opening gives (w,y), which its holder can already compute from the public y. No opening of the native branch has been recovered. A cryptographic extractor must output the original native opening or a capability valid under the unchanged native verifier, not merely an opening to F_x.

## Repair attempt: make the shared collision value native-verifier compatible

Try to eliminate independent encryption and make the native capability itself the first-branch opening. For a fixed native verification key VK and exact cancellation message M, define

    J_x(0,s) = t(ctx,VK,M)   if NativeVerify(VK,M,s)=1, else bottom
    J_x(1,w) = t(ctx,VK,M)   if V_x(w)=1, else bottom

where t is a public context digest. This retains the intended conditional collision and removes any assumption that a hidden hash preimage must independently serve as a symmetric pad. For this proposal the entire capsule is the description of J_x and its public inputs; it contains no S-dependent bytes beyond the native checking data. Any source opening is computable using w, but the native opening is still a signature. The two output values are identical because they are public by definition, not because the source branch has evaluated a secret-correlated transformation.

Here is a precise compatibility check, with deliberately limited scope. Consider a qualifying source witness and its claim context that can be efficiently generated given a fresh native verification key and fixed message, without asking for a signature on that message. This is an additional premise for this reduction, not an assertion that every real source policy has such a witness generator. If a proposed extractor E(J_x,w) outputs an accepted native signature with noticeable probability, an adversary given the native EUF-CMA challenge VK can generate that context and w, construct the public description of J_x, call E, and output the signature on the unqueried message M. It uses no rewinding, query logs or adversary state. If E is classical PPT the reduction is classical PPT; a QPT E gives a QPT reduction under the corresponding unforgeability premise. This contradicts fresh-message native unforgeability in that experiment. It does not apply to an extractor given a capsule containing genuine S-dependent correlation, or prove unforgeability for same-message variants in a real bridge setup. The reduction identifies exactly what the collision-only capsule omitted. If a particular policy's source witness cannot be generated without a native signature, this experiment is not justified; one must not quietly alter the ORIGINAL policy.

One might instead replace the native preimage hash or signature verifier with J_x itself. That would genuinely turn source openings into accepted authorizations, but changes the required native Bitcoin endpoint: Bitcoin would need to run V_x on the source evidence. It is not an off-chain release and is expressly excluded. In particular a source opening for a custom chameleon hash is not a second preimage of the native SHA-based hash.

## Repair direction and exact missing operation

The next stronger design would use a *secret-correlated claw*, not just arbitrary equivocation. In general let P be a public capsule, let f_P be a native-capability branch, and g_{P,w} a distinct source branch. Require

    Build(x_W,ctx,S;rho) -> (P,y)
    f_P(S) = y
    Claw(P,y,w) -> z_w
    g_{P,w}(z_w) = y
    Recover(P,y,z_w) = S.

The equation f_P(S)=g_{P,w}(z_w) alone is insufficient: F_x and J_x demonstrate this directly. Merely defining Recover to search the native preimage or return S from a hidden evaluator is not an algorithm. One concrete requirement for a repair is that the collision-derived z_w carries an S-dependent component not already publicly computable from (P,y,w) by a procedure independent of Build's S-correlated part; its generation must force globally valid ORIGINAL evidence, rather than expose an unrestricted chosen-output interface. More precisely, an explicit serialized P must describe the correlated transformation that lets the opener compute this component, and one needs to prove its joint security, not assume a claw trapdoor with this very recovery property as an independent primitive. A branch that accepts arbitrary caller-selected y has no such correlation. Hashing both openings afterward does not make their hashes equal, and an outer commitment cannot repair the absent extraction identity.

A potentially different route would make the source branch produce a constrained *opening transformation* whose range is fixed by an actual hidden native opening (not simply a chosen public output). Build must construct this transformation without future witnesses, while Open must evaluate it for every valid original source history. To justify it one must provide the concrete hash-only algorithm that induces the shared hidden correlation; ordinary chameleon equivocation, native signature uniqueness, and an ordinary proof of knowledge of the OR do not supply it. Do not pursue additional collision-only fixtures or salt sizes. Do not change the native verifier, assume a known future witness, substitute an independent preimage, or claim that a proof of V_x itself releases S.

This analysis keeps the cryptographic release operation separate from the source verifier and endpoint. Full-public simulation for a candidate with real S-dependent bytes must include the checking keys, context, source commitments and native signature correlations, arbitrary QPT attacks and source-coin retention, siblings/selective openings, both FALSE and hard-TRUE, and exact recovery versus accepted forgery. No such P, Claw/Recover pair or joint simulator constructed. Malicious setup, DA, one-honest N-of-N, native endpoint binding, useful completeness and network assumptions remain outstanding. No ordinary PR comment; no notification-qualifying result.
