# Globally authenticated multiplication as original-source release — preflight (2026-12-03 UTC)

NONQUALIFYING. Static candidate/repair derivation; no original-source Build/Open, native signature, source verification execution or QPT theorem.

Provenance: actual PR #1 start and rechecked head aa496f002753cae386db33a2a461bbbdf335c3f4, open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive comments (including R225), exact head commit file list, PUBLIC_DIFFERENTIAL_TREE_RELEASE_PREFLIGHT_20261203.md (blob 8d7f2e5f3b9cac493d088b4fbc3c517e98be545a), PRECOMMITTED_MPC_VIEW_COVER_PREFLIGHT_20261203.md and LAZY_NAMESPACE_GARBLING_PREFLIGHT_20261203.md. Scoped commit searches for Beaver triple, homomorphic MAC, authenticated arithmetic and SPDZ returned no hits; not a historical novelty guarantee. Destination absent at rechecked head (404). No web, external literature, full PR diff, Core reads or new source-consensus assertions.

## Selection and exact change

Missing operation: witness-free classical-PPT Build_inc(x,S) serializing public Open_inc(C,w)=S for EVERY qualifying ORIGINAL challenge, with a fixed safe native capability S and full-public FALSE/hard-TRUE recovery/forgery security. R289 splices local labels from mutually incompatible inputs; the latest paired-tree candidate exposes its differential state. Try a different enforcement mechanism: one global hidden authentication key for an arithmetic execution, correlated multiplication triples, and one output-tag normalization, rather than independent wire labels or public branch equality. The intended change is that local computations should preserve a globally authenticated value, so an attacker cannot freely select a row. This is a diagnostic preflight for the actual serialized evaluator and its output boundary, not a proposal to assume homomorphic authentication with an inaccessible verifier.

Grant a bounded arithmetic circuit for the full original verifier V_x (Boolean gates can be expressed arithmetically on constrained bit inputs); this is not an implementation of the source checks. Use a prime field F_p of cryptographic size; no discrete-log or lattice assumption. For the algebraic diagnostic let alpha be a uniform hidden field authentication key. A tag for value v is T_v=alpha*v+rho_v, with independent uniform offset rho_v. The intended final accepting capability is masked under ExpandHash(ctx, alpha+rho_star, |S|), where rho_star is an independent setup-fixed terminal offset. Use canonical field encodings and independent domains. No reliance on the unpredictability of publicly exposed coefficients or on independent hidden-label security.

## 1. Explicit proposed multiplication and normalization

At each multiplication gate let Build sample a,b uniformly and c=a*b, along with the four independently masked tags T_a,T_b,T_c,T_1 for a,b,c,1. In the ordinary authenticated-computation pattern a party opens differences d=u-a and e=v-b for actual gate inputs u,v. Consider the proposed public tag evaluator

    Q(d,e) = T_c + d*T_b + e*T_a + d*e*T_1.

By direct substitution,

    Q(d,e) = alpha*(a+d)*(b+e) + R(d,e)
    R(d,e) = rho_c + d*rho_b + e*rho_a + d*e*rho_1.

This is an actual forward multiplication formula on the public tags; it uses no inverse or computational hash assumption. The multiplication is the non-linear operation, not a different basis for a private low-degree coefficient evaluator. The intended security comes from authenticating the opened differences against the full input history, not from polynomial degree.

For a fixed desired output offset rho_star, the proposed correction N(d,e)=R(d,e)-rho_star yields

    Q(d,e)-N(d,e) = alpha*u*v+rho_star.

Addition admits the analogous offset normalization by linearity. For an honest final output equal to 1 this recovers exactly the Build-selected terminal tag, regardless of witness-specific u,v. The same tag yields S by the published ciphertext D=S XOR ExpandHash(ctx,alpha+rho_star,|S|). For output 0 the normalized tag is rho_star. Build can compute the ciphertext and the formal normalizer from its setup coins before any original witness exists. The question is whether the normalization can be serialized without exposing an unrestricted arbitrary-transcript evaluator.

## 2. Public output normalization is not a global authentication check

Consider a terminal AND/multiplication, using the diagnostic circuit V_x=1*V_x if needed to place a multiplication on the output boundary; its actual inputs must of course come from the original verifier. Grant the preceding circuit any correct method of producing its honest differences. If the published N can be evaluated on arbitrary d,e, the adversary does not need to access those preceding inputs at all. When a,b are known it chooses d=1-a and e=1-b, obtains Q-N=alpha+rho_star, and opens D. This remains true for a FALSE original instance. In a public computation, revealing d,e for known u,v also reveals a,b for that triple. Publishing a,b directly is not necessary for the attack in a reusable opened-difference implementation. This is a chosen-opening attack, not a collision, hash inversion, transcript extraction assumption or splice of two valid witnesses.

There is an additional direct check on the public normalization interface even when a,b are hidden: the finite difference

    N(1,1)-N(1,0)-N(0,1)+N(0,0) = rho_1

recovers alpha=T_1-rho_1. It also gives T_c-N(0,0)=alpha*c+rho_star (so when c is known, rho_star is known). More precisely, knowing alpha without knowing c need not by itself recover rho_star; the first chosen-opening attack assumes the triple values are known or recoverable as specified. No claim is made that all arbitrary public evaluators reveal their masks or that all authenticated-computation systems fail. This calculation is for the stated public normalization formula and chosen-query interface only.

In an interactive authenticated-sharing protocol a separate party holding a key can verify opened differences or authenticate a consistent state before releasing its share. Here every serialized value is available to an arbitrary public attacker. An ordinary public verifier of d,e and their history placed before the unrestricted Q,N formulas cannot enforce that check cryptographically; an attacker evaluates the formulas directly. Exposing N's polynomial coefficients is the simplest actual implementation and permits this attack. Calling the normalizer a MAC check is not a substitute for an independent secret-bearing authority or an actual cryptographically constrained public operation.

## 3. Repair attempt: fresh triples per complete original witness

To eliminate reuse and direct choice of openings in different executions, try namespace z=H_Z(ctx,w), with a distinct triple (a_z,b_z,c_z), c_z=a_z*b_z, and fresh offsets in each gate. The mathematical change is to refresh the correlated authentication randomness itself, rather than just hash or rename old labels. Honest multiplication still uses Q_z(d,e) and N_z(d,e) above. A fixed terminal rho_star and common alpha are necessary for this particular D, while the internal offsets are free to change. This would give one common output tag even with different transcript states.

If Build publishes a PRG seed that directly generates the triples and offsets for each z, then arbitrary z yields a known triple and a known rho_{z,1}. To generate Q_z from that data it must supply alpha or the tag T_{z,1}=alpha+rho_{z,1}; either exposes alpha. Even if offsets are not directly generated publicly, unrestricted public Q_z,N_z at a single selected z gives the same chosen-opening attack of section 2, because fresh namespace isolation does not certify those openings. One-use semantics are not enforced by serialized classical software.

If the triples and offsets are instead generated with a hidden key and no public mask-generating seed, honest Open has to obtain the correct correlated tags and corrections for its actual z and actual authenticated gate history. Build does not know future w. The missing explicit operation would be a public representation of fresh correlated authenticated triple evaluation and terminal normalization that is usable on actual consistent original executions but cannot be queried at invented differences. This would need to bind the full original witness and enforce cross-gate consistency in the *cryptographic* release path; independent hidden MAC security, a proof of correct openings, or a secret-key PRG behind an ideal interface does not supply that operation. Even if the preceding original-source input tags are granted, terminal normalization remains missing. No joint simulator exists for this candidate as specified.

Reject this candidate before implementation. Do not repeat the finite-difference attack with larger fields, more tags or a changed hash placement. The useful next design criterion is to avoid globally public tag-of-constant plus normalization interfaces altogether, or construct a genuinely source-dependent correlated operation for which arbitrary-difference evaluation is cryptographically unavailable. This is not a primitive assumption or a theorem excluding non-algebraic constructions.

## Scope

Static derivation only; no checker, benchmark, source tests, arbitrary-QPT extraction, QROM programming or concrete SHA security result. No new generic impossibility claim. The original three independent OR grounds remain: qualified competing Bitcoin history with greater exact same-anchor work, finite authenticated burn refutation, and qualified relevant Syscoin inconsistency/tag fault at required LC depth. R316 is stale-reference coverage only, not an LC defect. R225 slot-global veto versus truly activation-bound native message, one-honest N-of-N setup/erasure, malicious capsule correctness/DA before irreversible funding, and timely admissible inclusion remain mandatory. No online issuer, retained source secret, unrelated puzzle, source credential substitution, group/lattice foundation or source verifier on Bitcoin. No ordinary PR comment or notification; this note/publication is not qualifying progress.
