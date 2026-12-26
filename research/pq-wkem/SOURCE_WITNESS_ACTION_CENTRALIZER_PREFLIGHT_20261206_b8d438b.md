# Whole-original-witness action / centralizer transport preflight — 2026-12-06

NONQUALIFYING. Construction/repair iteration, static algebra. Not a completed original-source WKEM, QPT security argument, or consensus finding.

## Continuity and selection

Actual syscoin/PVUGC PR #1 start b8d438b88878bca5fa4265f4e6c74d6b012b3e55, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive discussion (through R225), head commit metadata, exact-head SOURCE_COMPRESSION_INVERSE_TRANSPORT_PREFLIGHT_20261206_1bbbc7a.md (blob 982c8ee17beeaef1f7bfa28e8ddc1efb43a00e4b), DUAL_MODE_SOURCE_HASH_GATE_PREFLIGHT_20261203.md, SOURCE_SAMPLER_TRANSPORT_PREFLIGHT_20261129.md, SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md, TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261205_94080a7.md and NATIVE_TREE_LIFT_PREFLIGHT_20261205_935a837.md. Scoped commit searches for involution, random self reduction, witness permutation, coupling, commutative, commuting, centralizer, conjugacy, Feistel returned no matches; this is not an archive-wide novelty claim. Rechecked actual head unchanged and destination absent (404). No external literature/web, other repo access, agents, executable cryptographic tests, or new Core claims.

Missing operation: witness-free classical-PPT Build(x,S) before future original evidence and serialized public Open(C,w)=S for EVERY qualifying ORIGINAL certificate, with arbitrary unauthorized full-public QPT recovery/accepted-native-forgery security. S is the same exact safe native capability, not a source witness. All three independently sufficient OR grounds and full source authentication/relevance/maturity/claim/native context remain unchanged.

Reject before implementation: adding an outer global hash to spliced labels (R289 still supplies an invalid key path unless a new secret-correlated global input is generated); resampling whole tapes until they match the public capsule (the prior sampler note already gives a public collision-sampling attack); another inverse-offset construction (immediate previous note). No such fixtures run.

Distinct mathematical change: instead of synthesizing a different target P_m(K) for every raw source block or stitching independently available local labels, use a **whole-certificate action commuting with a privately sampled setup permutation**. The commuting identity, if realized, would give a common target without computing a separate secret-dependent correction for each future original witness. Open would act directly on a published image using the complete original evidence, not on a precomputed table of witness digest rows. No secret evaluator assumed, no group/discrete-log hardness assumption, and no replacement of the source relation. Test the actual hash-only construction and its most immediate centralizer repair before any larger implementation.

## 1. Desired commuting-action transport

Let D be a lambda-bit state space and Omega={0,1} x D. Set a=(0,0), b=(1,0). A qualifying original certificate w should give a publicly computable permutation Q_w of Omega taking a to b. Build samples a private permutation P_s with a compact hash-only description, requiring P_s Q_w = Q_w P_s for all qualifying w. It need not publish P_s. Publish A=P_s(a), wrap S using B=P_s(b), and erase s. Open computes Q_w(A). Then

    Q_w(A) = Q_w P_s(a) = P_s Q_w(a) = P_s(b) = B.

This is the actual reason distinct witnesses could supply different whole transformations yet recover one common key; it does not require a common witness or preimage. The encryption could be E=S XOR ExpandHash("wrap",ctx,A,B,len(S)); native checking or a separate hash commitment can verify candidate bytes but is not an authentication gate. Include every required context in ctx and x, with canonical encoding and separate hash domains. Only B is withheld. The **simulator** would have to produce A,E and the remaining correlated public data without the protected capability, and establish unauthorized indistinguishability/recovery and native forgery reduction in the actual joint distribution. Commutation alone is a correctness identity, not a hardness assumption or simulator.

## 2. Concrete hash-only source-action design

Use a 4-round balanced Feistel permutation P_k on D (take even lambda), with each round (L,R) -> (R,L XOR Trunc(H("action-round",ctx,k,i,R))). Inverse uses (L',R') -> (R' XOR Trunc(H(...,L')),L'). This only needs public hash evaluation, not a PRP hardness assumption for its permutation property. For canonical complete original witness w, let k_w=H("action-witness",ctx,enc(w)). Normalize each permutation by a public output transposition:

    F_w = swap(0,P_(k_w)(0)) o P_(k_w).

Thus F_w(0)=0 and F_w is efficiently invertible with w. Define

    Q_w(0,z) = (1,F_w(z))
    Q_w(1,z) = (0,F_w^(-1)(z)).

This involution sends a to b. Full original V_x(w) can additionally be checked in Open but the raw action must provide the real authentication boundary; attackers can evaluate it on any bytes. This design does not expose intermediate garbled labels and does not require inverse of the source SHA compression. It also does NOT treat knowing a digest of a certificate as having the certificate; indeed if a digest k_w alone were enough and could be supplied as auxiliary input without full evidence, that would itself be a further security failure. Nothing in this candidate proves the requisite auxiliary-input property.

For the explicit type-preserving setup class write P_s(0,z)=(0,L_s(z)), P_s(1,z)=(1,R_s(z)). These can each be secret-seeded Feistel permutations. Then commutation is equivalent to

    R_s o F_w = F_w o L_s     for every qualifying w.

In particular, with u=L_s(0), v=R_s(0), one needs

    F_w(u)=v                   for every qualifying w.      (1)

Conversely, for this attempted release only the condition (1) is actually needed; full commutation can be relaxed. The explicit serialized attempt is:

    Build(x,S):
        sample secret independent seeds s_L,s_R
        u = L_s(0); v = R_s(0)
        E = S XOR ExpandHash("wrap",ctx,(0,u),(1,v),len(S))
        return C=(x,ctx,u,E)
    Open(C,w):
        run complete original verifier V_x(w)
        v' = F_w(u)
        return E XOR ExpandHash("wrap",ctx,(0,u),(1,v'),len(E))

There is no inaccessible hidden evaluator in this attempted Build or Open. The difficulty is that neither independent seeded setup permutations nor the source-derived public Feistel permutations furnish (1). The two sides of the commutation equation are merely independent computations. This is a missing correctness construction even before asking for the joint simulator. Setting P_s to the identity instead gives u=v=0, which is a universally opening public key.

## 3. Attempted repair: derive both setup permutations from a reference action

To enforce commutation algebraically without searching for a witness, choose a public fixed reference permutation F_0 with F_0(0)=0, e.g. the same normalized Feistel construction under the public context-derived seed. Build samples L_s and defines

    R_s = F_0 o L_s o F_0^(-1).

This gives a valid commuting pair for the reference action Q_0. For any actual w the full commutation condition becomes

    L_s o (F_0^(-1) o F_w) = (F_0^(-1) o F_w) o L_s.

If it holds, the actual witness transports u correctly. But since F_0 fixes 0, v=F_0(u), so a classical unauthorized observer obtains B directly using only the public reference action and A. This attack holds even if the stronger commutation condition holds for all original witnesses, on FALSE and hard-TRUE instances alike, and regardless of how many distinct original witness permutations exist. The Open verifier is bypassed by computing F_0(u); no local splice, source forgery, hash collision, native forgery, or recovery of the private L_s is needed. Hiding the reference seed is not this repair: one then needs an actual identity by which every source-derived public F_w transports u to the hidden reference output. Publishing the description of an alternative reference action that maps a to b has exactly the same shortcut.

For two qualifying witnesses w_1,w_2, their pairwise disagreement permutation F_(w_2)^(-1) o F_(w_1) must fix u. Full commutation requires L_s to commute with every such disagreement permutation, so the orbit of 0 under those setup permutations is contained in their common fixed set. The common fixed set does contain 0. Having an efficient sampler for nontrivial u in it is not sufficient: Build also needs the common value v without original evidence, and that value must not be computable from a publicly known reference transformation. A sampler of hidden setup permutations without a public transport identity might evade the reference attack, but cannot be assumed.

As a limited diagnostic, idealize F_w as independent uniform zero-fixing permutations on D indexed by complete original witnesses. This is not a claim about concrete Feistel, SHA, or QROM. Fix one qualifying w independently of fresh setup coins. In the conditional experiment where Build has no access to F_w and its transcript gives no constraints on F_w beyond F_w(0)=0, for any nonzero u and setup-selected v!=0, the probability of (1) is exactly 1/(2^lambda-1); for v=0 it is zero. For u=0 the output is public. With two such independent untouched actions, the chance of agreeing at a chosen nonzero u is also 1/(2^lambda-1), and the probability both equal a prescribed nonzero v is its square. These are correctness diagnostics only under the stated independence. They do not bound all adaptive setup choices or adversaries, do not prove that source witnesses are independent of all possible capsule-dependent contexts, and do not rule out a deliberately correlated non-random action family. In particular a design that has a new mathematical identity relating all the original actions would not satisfy the independent-permutation premise. No idealization is invoked for the concrete public-reference shortcut.

## 4. Disposition and handoff

The whole-witness commuting action gives a useful alternative target to a local label or inverse block translation: Build samples a hidden symmetry, while different complete certificates may induce different public actions which agree on its published image. The concrete hash-only Feistel action family provides the individual actions and their inverses, but not the shared hidden symmetry. The reference-conjugation repair implements the symmetry for a public reference, and that reference is itself an unauthorized opener. Reject this variant before fixtures. Do not spend future runs changing round counts, seed lengths, or trying additional independent permutations.

A genuinely different next step would have to give an explicit nontrivial hash-only action family for the actual source relation and a witness-free classical setup sampler of (u,v,C_aux) satisfying F_(x,w,C_aux)(u)=v for every qualifying ORIGINAL w, with no publicly available reference mapping u to v. The sampler, action and a joint simulator must all be constructed, not postulated as an independent assumption. In particular, just defining F_w to output a secret if V_x(w) passes is the original missing public evaluator. A source-dependent action that factors through an independently known public digest or that is usable with a partial source transcript does not implement the required authentication. No arbitrary QPT extractor, exact native signature security, or false/hard-true full-public hybrid follows from the commutation identity.

Preserve R316 as coverage-only, R225 slot-global versus activation-bound native scope, all three original grounds, actual typed source admission and maturity, one-honest N-of-N erasure, all fixed contributions, DA and timely inclusion. No new source credential, added work, new opcode, online authority, LWE or discrete-log fallback. No implementation or executable tests claimed (symbolic construction and exact algebra only), no qualifying notification or ordinary PR comment.
