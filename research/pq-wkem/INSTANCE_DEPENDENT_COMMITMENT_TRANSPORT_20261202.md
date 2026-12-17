# Instance-dependent commitment transport — construction preflight (2026-12-02 UTC)

NONQUALIFYING. Static release-construction attempt, rejected before implementation; no checker execution, native signature, new Core claim, or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, head and rechecked head 30e6b3e5048425143e220b76649a4f9d04d94bb0, branch research/pq-wkem-validation-20260918. Read actual PR metadata, recent substantive comments including R225, head commit file metadata, exact PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md (blob fe525556b922f9be868d836ea677988452cb0924), GLOBAL_ISOLATION_COVER_PREFLIGHT_20261202.md, SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md and SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md at that head. New path absent (404). No external web, new Core source claims, or other repository actions.

## 1. Selection: witness-enabled equivocation of a fixed commitment

Missing original operation: classical-PPT Build_inc(x,S) before future ORIGINAL witnesses exist, and public Open_inc(C,w)=S for EVERY qualifying original w, with full-public arbitrary-QPT recovery/accepted-forgery security, including native VK/message, source commitments, auxiliary inputs and siblings. R_x is unchanged: independently sufficient original BTC greater exact cumulative work, finite authenticated burn refutation, or qualified SYS history inconsistency/tag fault. S is one fixed precommitted safe cancellation capability.

Closest failures: R289 incompatible local-label splice; R327 interpolation from invalid traces; immediately preceding public FSS joint-key traversal and earlier OR-proof transcript transfer. Explicit mathematical change: abandon shared evaluator keys, low-degree state masks and wire labels. Investigate instance-dependent commitment **collision transport**: a genuine global witness enables equivocation at a fixed commitment created without w, and the *difference of the two openings* recovers the frozen native capability. A whole-certificate trapdoor, rather than any bag of local labels, controls the second opening. Ordinary binding/hiding or proof soundness is not sufficient. This is distinct from deriving a second accepting proof transcript at a fixed first message; the alternate opening here must satisfy the same public commitment equation and encode the payload itself.

For a diagnostic interface, let Com_x(m;r) be a hash-only instance-dependent commitment. Target:

    (c,r0,public_aux) <- SetupCommit(x,S;coins)
    Com_x(0;r0) = c
    (r1,z) <- Equivocate_x(c,r0,public_aux,w)
    Com_x(1;r1) = c
    Decode(c,r0,r1,z,public_aux) = S.

The first opening is public so the opener can use the collision, but S must not be recoverable from it and public_aux alone. Bind both openings to the same c and full claim/capsule context, not merely to the same mode parameters. Binding on false x must include auxiliary input and correlated setup, and hard-TRUE security must reduce arbitrary recovery (not just alternate openings) to an original witness or justified independent hash/native break. Even if a trapdoor commitment satisfying ordinary binding and equivocation exists, Decode is an extra obligation: a collision need not contain S. One cannot assert that arbitrary equivocation reveals the randomness chosen at setup. No such interface is assumed as a foundation.

## 2. Concrete hash-only attempt: transport a global Naor-style PRG overlap

Take a domain-separated hash expansion G:{0,1}^k -> {0,1}^L, L>k. For preflight use the classical random-function idealization, not a concrete SHA or QROM claim. Two commitment modes for a public offset rho are

    Com_rho(0;u) = G(u)
    Com_rho(1;v) = G(v) XOR rho.

An overlap pair (a,b) satisfies G(a) XOR G(b)=rho. Grant, solely to test the transport, the STRONGER unimplemented premise that for each qualifying original w, a classical PPT procedure derives some overlap pair (a_w,b_w) for the same public rho_x; false cases have no efficiently found pair. No construction of that premise or source-specific reduction is claimed. In particular uniform Naor receiver randomness is not asserted to have such a correlation with original evidence.

Setup samples a fresh u0 and publishes c=G(u0), u0, rho_x and some payload envelope D. Target alternate opening v0 satisfies G(v0)=c XOR rho_x. The source holder knows a_w,b_w, so has two openings of c_w=G(a_w), NOT necessarily of c. Substitution v0=b_w works exactly when G(a_w)=G(u0). It does not follow from overlap at the same rho_x.

Proposed repair: use the source-provided collision to translate to the fixed commitment. Compute

    t_w = c XOR c_w
    G(a_w) XOR t_w = c
    G(b_w) XOR rho_x XOR t_w = c.

This does give a pair at c for a *modified verification rule* that accepts a translation t. Test the public semantics of that rule:

    Verify'(c,m,r,t): G(r) XOR m*rho_x XOR t = c.

If t is not fixed or cryptographically constrained, for every r and each m anyone can compute t=c XOR G(r) XOR m*rho_x. In particular one can produce either opening without any evidence, even when the original relation is FALSE. This is algebraic and independent of hash inversion. Requiring both openings share t only restores the original task of finding an overlap pair at some c_w; the setup's published opening with t=0 would then still require G(a_w)=c. If the setup publishes a different fixed t0, the condition becomes G(a_w)=c XOR t0. Ordinary collision resistance does not force every authentic w to return that overlap point.

Thus the translation has exactly three distinct possible scopes:

* free per-opening t: trivially forgeable;
* witness-selected shared t: valid overlap at a witness-specific underlying c_w, not the setup opening;
* setup-bound shared t0: needs an overlap at a single fixed point, not delivered by the granted witness-to-overlap algorithm.

A commitment to t0, or hashing t0 into the capsule ID, does not change these equations. Requiring a source-verifier proof for the free t makes the *public verification of the claimed opening* stronger, but if Decode only uses the raw algebraic opening values and public envelope, the unauthorized party can compute them directly. The proof must instead be indispensable to recovering secret information, which is the missing original release operation.

## 3. Try using the overlap pair itself as a payload-pad carrier

A stronger repair would eliminate fixed c from the final decryption and use the pair relation directly. Suppose the common secret is masked under a key derived from the overlap:

    K_w = H("pad",ctx,a_w,b_w)
    D = S XOR ExpandHash(ctx,K_w,|S|).

For every qualifying w to recover S with this single D, all relevant pad strings must agree. Under independent domain-separated random-function outputs on distinct pair encodings, there is no such deterministic equality; for two fixed distinct independent inputs their |S|-bit masks match with probability 2^-|S|. This calculation is for the simple proposed pad, not adaptively selected or specially correlated pairs. Replacing the input by rho_x does give a common key, but rho_x is public. Hiding the overlap pair in another envelope does not help the opener if Build does not know future pairs.

Try instead to plant a known collision using the secret S itself as a seed (or a seed-derived capability) and choose rho=G(u0) XOR G(S) at setup. This gives a fixed alternate opening at the setup point, but the source-witness-to-overlap premise now has to solve the SPECIFIC G(S) preimage or transform arbitrary overlaps into that opening. The planted equation by itself imposes no original-source condition. A successful preimage search of this independent planted puzzle would not be a qualifying BTC/SYS/burn certificate. It cannot be substituted for the original witness under the user's release obligation.

A more promising exact repair target would be a public instance-dependent *transporter* T such that, for a setup point c chosen without w,

    T(x,c,public_aux,a_w,b_w) = v0,
    G(v0) = c XOR rho_x,

with a jointly simulated public distribution and Decode(v0,public_aux)=S for the same S on every valid input. A hash-only chameleon/instance-dependent commitment would need to provide this specific transport **and payload correlation**, not merely prove that collisions can exist or that the owner of a trapdoor can change an opening. Standard symmetric hash commitment equations above provide neither. A public translation key that implements this without consuming the authentic overlap would expose v0 directly; an unimplemented trapdoor-evaluation key that accepts only authentic original evidence imports the missing source release. This preflight does not rule out a genuinely different correlated commitment construction.

## 4. Handoff

Reject free-shift, independently salted pad, and independently planted collision variants before implementing fixtures. The specific mathematical operation left in this direction is fixed-commitment, source-conditioned collision transport with exact payload extraction and a full-public simulator. Do not dedicate another run to different commitment lengths, PRG parameters, point hashes, or an ordinary proof-of-opening verifier. Even the granted witness-to-overlap mapping was unimplemented, so a later candidate must independently construct it for all three full original grounds without new source secrets, and then close the transport and joint simulation. An isolated binding theorem is not a missing advance.

The conditional coherent-query extractor from the preceding FSS note would apply only AFTER a joint simulation of this serialized capsule has been established from public context and original-release oracle access. A binding proof for a commitment is not that simulation and does not restrict arbitrary attackers to producing two openings. Native same-message forgery, exact capability recovery, checking-key correlations, malicious source coin retention and siblings must all remain separate security obligations.

Original source and endpoint scope unchanged: strict postactivation canonical tag and modern contextual chain-ID rules as previously pinned; R316 stale-reference coverage only, not an LC failure; actual relevant prefix ancestry and maturity; complete authenticated carrier for tag faults; finite burn refutation, not missing ordinary membership paths; same-anchor exact BTC cumulative work. No source consensus tests or new claims. R225 native endpoint binding/slot-global choice, graph/capsule correctness and DA before funding, one-honest N-of-N setup/erasure, malicious setup/abort/liveness, timely inclusion, and no online issuer remain necessary. No generic WE impossibility or deployment claim. No serialized original Build/Open or joint QPT security established.
