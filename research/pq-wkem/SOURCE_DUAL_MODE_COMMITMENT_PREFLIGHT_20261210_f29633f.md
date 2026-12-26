# Dual-mode commitment alternate-opening release preflight — 2026-12-10

Nonqualifying symbolic construction/repair iteration. No ordinary PR discussion comment.

## Continuity and candidate selection

syscoin/PVUGC PR #1, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start f29633fe421e041fe8075a6824566bd888d20d69. Read actual PR metadata and last three substantive comments through R225; head commit metadata; exact-version SOURCE_CANONICAL_PROOF_PREFLIGHT_20261210_26e4daa.md (blob 1b5dddea4de3f05436a63afd4322a5251bc9a6b8), SOURCE_NAMESPACE_SIGNATURE_PREFLIGHT_20261210_b9358dc.md, and SOURCE_FIXED_COMMITMENT_MPC_PREFLIGHT_20261210_4d0e4b0.md. This new append-only path returned NOT_FOUND/404 at start; rechecked PR head unchanged. No web, literature, archive sweep, whole-PR diff analysis or new Core claims.

Missing original operation: static Build before future original authenticated evidence, and public Open returning the SAME frozen native cancellation capability for every qualifying witness of any of the three independent original grounds. The closest preceding candidates required a canonical secret proof across witnesses or alternate response to a frozen proof commitment. Here the explicit mathematical change is to try a dual-mode *bit commitment*, whose two openings need not be proofs of the same statement or share proof commitments, and derive the key from an alternate commitment opening. There are no intermediate per-wire labels, selectable affine representations or proof-response extraction in the proposed construction. Distinct witness-dependent second openings are permitted in the repair. This avoids the prior canonical-proof root collision requirement and the specific fixed-first-message OR response equation, but still needs a genuine source-dependent alternate-opening algorithm. Simply substituting a relation check for a hash opening is NOT such an algorithm.

## Serialized candidate: PRG-shift commitment

Let R_x be the full ORIGINAL relation, including all agreed chain, claim, context, depth and time-window conditions. Let ctx bind that statement and native verification key/message, capsule identifier and protocol scope. Write G for a candidate hash-based stretch generator from lambda bits to 3 lambda bits, with independent seed-recovery hardness; write K for domain-separated hash expansion to the native payload length. All encodings fixed and canonical. The following is a symbolic construction attempt, not a claimed hash-only QPT secure commitment or WKEM.

Build samples independent uniform a,b of lambda bits and sets

    A = G(a), B = G(b), r = A XOR B, c = A,
    E = sigma_cancel XOR K(ctx,b).

Publish C=(ctx,x,c,r,a,E), plus public generator description and the actual native VK/message. Erase b and native authorization secrets under the required setup boundary. This is an equivocal-mode PRG-shift bit commitment: (0,a) opens c via G(a)=c, and (1,b) opens c via G(b) XOR r=c. The public opening (0,a) authenticates no source evidence; the second opening itself yields the exact secret pad input. This differs from retaining an input-binding MPC root: the sender deliberately generated a shift permitting both openings without a hash collision. Setup size and both ordinary opening checks are polynomial. No generator expansion is an independent source issuer.

The desired public Open would compute a second opening b' from any qualifying original w, verify G(b') XOR r=c, and output E XOR K(ctx,b'). Even granting suitable computational uniqueness of b' for efficiently produced seeds (not absolute uniqueness of all seeds), the actual alternate-opening operation remains missing. One cannot require w to contain b: b is fresh independent randomness and the original witnesses are not constrained to have any common preimage.

In fact the public shift gives B=c XOR r. On this specific construction, a proposed alternate-opening algorithm taking the opening data (ctx,x,c,r,a) and a qualifying witness as inputs would invert G on a random image. To see the reduction, fix any allowed TRUE instance and a known complete qualifying w independently of the random generator seed; select a yourself, receive B=G(b) for unknown uniform b, and form c,r exactly as Build. The known w is available to the reduction, not extracted from an adversary's state. Running the proposed alternate-opening algorithm produces b' with G(b')=B. The distribution of these inputs is exact. The same reduction includes E if testing a uniformly random independent payload, because E is then uniform independent of b; this latter observation is NOT a theorem about arbitrary correlated native signatures. For the actual candidate, the opening subroutine above was defined separately from E; the inversion argument does not require a uniform distribution on native signatures for that subroutine. An alternate design that uses E and the native public view as additional trapdoor material must be separately analyzed. Merely demanding a genuine source witness as an algorithm input cannot supply a trapdoor for this independently generated image.

This is a completeness obstruction to the proposed alternate-opening operation under its own seed-recovery assumption, not a false-instance distinguishing argument or a general impossibility of source-specific hash WE. It holds already with a known genuine witness fixed independently of setup randomness, a case allowed by the every-witness requirement. It is not an attack on concrete SHA or an assertion that a particular real Core instance has a qualifying witness.

## Repair: variable second openings without canonical proof bytes

Try making the second opening seed z=H_seed(ctx,encode(w)) and give each witness a correction

    T_z = B XOR G(z).

The second check now reads

    G(z) XOR r XOR T_z = c.

This is an exact identity for every z, including genuine witness-derived seeds. It avoids needing any hash collision or inverting B to construct an accepting corrected opening. However T_z is publicly computable for ANY z, and the check therefore also holds for all fabricated input strings. Appending R_x(w) as an ordinary verifier would not cryptographically constrain recovery. Moreover this is no longer the original fixed commitment opening; the corrected shift depends on z. The correction does not create a second opening to the frozen shift.

Could a key derived from this corrected opening rescue the design? The candidate E requires K(ctx,b). Using a pad derived from the image-side invariant G(z) XOR T_z instead yields K'(ctx,B), which is computable directly from public c,r. A seed-side correction Q_z=K(ctx,z) XOR K(ctx,b) would make the decryption equation

    E XOR K(ctx,z) XOR Q_z = sigma_cancel

correct for arbitrary different z, without demanding that witnesses produce the same z or proof bytes. But if Q_z can be publicly evaluated at a fabricated z as T_z can, the capsule opens immediately. Unlike T_z, a seed-side Q_z cannot be obtained by XORing known public generator images. Publishing a static Q for one setup-known z only handles that z, not arbitrary future witnesses. Publishing a dictionary of Q_z for all witness-derived seeds is not an acceptable polynomial-size setup. If z and Q_z are returned only after verifying R_x in honest code, the arbitrary public recovery adversary need not run that code. The attempted repair specifically needs a cryptographically restricted public seed-side correction, not another image-side shift.

A second variant replaces the bit-1 opening check by (G(z)=B) OR R_x(w). This can accept any genuine original certificate without knowing b, but then an accepted opening is no longer an opening of the PRG-shift commitment in the sense needed for recovering b. In particular no extractor from (0,a) and the arbitrary accepted source-branch opening was defined. A generic proof-of-knowledge property of the latter branch could extract the original witness, which the evaluator already has; it does not recover the independent hidden seed. A relation-dependent generator whose accepted branches have the same image would need a separate secret-bearing extractor from arbitrary such collisions; equality of public images is insufficient. This avoids demanding canonical proof bytes but does not implement the common-value release.

Exact next equation for this direction:

    Corr(C,w) -> Q_w,    Q_w XOR K(ctx,H_seed(ctx,encode(w))) = K(ctx,b)

for EVERY original w, with arbitrary unauthorized recovery of the right-hand side reducible to actual original evidence or an independent justified QPT hash/native break. Corr must be implemented as serialized public classical-PPT code/data, not a call to a retained secret evaluator; auxiliary data and native correlations must be jointly simulated. The equation is the remaining obligation, NOT an independent primitive assumption offered as a solution. Do not repeat by increasing G stretch, changing PRG domain or publishing a second fixed opening.

## Full-public scope and limitations

The candidate has an ordinary sender-only alternate opening and an explicit mask but no original-source-dependent alternate-opening or restricted seed-side correction. A PRG hiding argument for public images alone does not establish a simulator for E, native VK/message, source-producer retained state, sibling capsules or malicious setup. Even hypothetical seed-recovery hardness would not automatically reduce arbitrary native forgery or exact payload recovery to a seed inversion; the adversary need not output an opening. No QROM programming, extraction from coherent queries, native same-message signature claim or concrete SHA proof has been supplied. No online actor is introduced as a repair. No change to original OR grounds, R225 slot-global/activation-specific scope, R316 coverage clarification, claim-binding/network/maturity or N-of-N erasure/correctness obligations. No native signature, actual Core verifier, local checker, source fixture, subagent or test was run. This is a symbolic candidate and two explicit repair preflights, not a full Build_inc/Open_inc. No qualifying missing advance.
