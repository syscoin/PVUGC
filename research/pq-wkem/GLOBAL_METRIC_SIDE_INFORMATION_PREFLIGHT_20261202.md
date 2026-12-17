# Global metric side information as the original release carrier — preflight (2026-12-02 UTC)

NONQUALIFYING. Static Build/Open construction and rejection before fixtures; no source consensus tests, native signature generation, checker execution, or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, actual head and rechecked head 281be6531c7c7e22c528c9c45d23d26f7f00139b, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, head commit file metadata, exact NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md (blob f51ba2d831a737ec46f6f82bafb2a340cad714fd), INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md and SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md at that head. New destination absent (404). No web, external literature, or new Core source claims.

## 1. Selection and serialized candidate

The missing operation remains classical-PPT Build_inc(x_W,S) and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL w, jointly with full-public arbitrary-QPT unauthorized recovery/accepted-native-forgery security. S is the fixed safe native cancellation capability. R_x is the unchanged OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest recorded attacks: R289 cross-witness local label mixing, R327 invalid-trace interpolation, the recent noninvertible action's publicly computable merge. Explicit mathematical change: try a single global noisy-side-information decoder rather than private evaluator coefficients, local garbled labels, proof-response transfer, or commuting actions. The complete original certificate would provide a vector within decoding distance of a hidden sender-generated center. This could accommodate different complete witnesses yielding different vectors, yet deliver the same secret. This is a proposed release carrier itself, NOT coding/packing optimization of an already secure foundation. Test whether the construction survives without any local label or representation-restricted adversary.

Let z be an n-bit hidden center sampled by a publicly specified classical-PPT distribution P_x. Let a be a public independent salt, chosen before the center and key; include a in x for the equations below. Fix the full claim context and independent capsule identifier before sampling z. Use a binary code E mapping k-bit keys to n-bit words and a public bounded-distance decoder Dec_t, returning a key for words at Hamming distance <=t from its codeword, with a unique-decoding guarantee at t. Code and context are public. Candidate:

    Build(x,S):
        K <- uniform {0,1}^k; z <- P_x
        Y = E(K) XOR z
        D = S XOR ExpandHash("payload",ctx,K,|S|)
        publish C = (x,a,ctx,E,Y,D,VK,M,...)
    Open(C,w):
        v = V_x(w)  # global whole-certificate mapping
        K' = Dec_t(Y XOR v)
        return D XOR ExpandHash("payload",ctx,K',|S|)

Here V_x(w) is a proposed public global side-information compiler, not a private evaluator. It must provide the metric completeness condition Pr_z[dist(z,V_x(w)) <= t] >= 1-epsilon for every qualifying original w. No actual such compiler is granted by ordinary source hashing. The preflight deliberately grants the condition to stress-test the resulting encapsulation, rather than assuming an independent primitive that already provides secret release. Correctness of the proposed decoding route is immediate from the Hamming distance of Y XOR v to E(K). The raw path, rather than an honest-code verifier check, must be secure.

For the first candidate family assume V_x does not depend on Y, D or secret setup coins, P_x is efficiently sampled from the same public fixed context (including any independent public salt), and the center is independent of K and S. Native VK, exact message, and other public metadata are known. One may optionally publish a context-bound hash of S for exact recovery checking; ordinary native verification already recognizes accepted endpoint forgery. No claims about concrete hash security are needed for the following attack.

## 2. Independent-center attack; no witness or representation supplied

Fix any hard-TRUE x in the claimed scope, and any qualifying w fixed independently of these fresh setup coins. The proof names w only to establish the probability bound; the attack neither receives nor computes V_x(w). In particular no hardwired witness is part of the attacker. For z,z' independently sampled from P_x, by metric completeness and the union bound,

    Pr[dist(z,V_x(w)) <= t AND dist(z',V_x(w)) <= t] >= 1-2epsilon.

The triangle inequality gives dist(z,z') <= 2t on this event. Therefore the public word U=Y XOR z' is within distance 2t of E(K), with probability >=1-2epsilon. The attack is:

    z' <- P_x
    U = Y XOR z'
    for K_i in ListDecode_(2t)(U):
        S_i = D XOR ExpandHash("payload",ctx,K_i,|S|)
        if NativeVerify(VK,M,S_i): return S_i

If an efficient complete list decoder at radius min(2t,n) exists with polynomial list size, this is a classical PPT attack with success probability >=1-2epsilon at returning an accepted native signature (given the fixed capability S is valid). The genuine K appears in the list on that event. Returning an earlier, different accepted S_i is also an endpoint security event; it does NOT need to satisfy an optional exact-signature hash. If exact S recovery is the experiment, filter the list by the optional public H(ctx,S), and exact S is found up to any collisions. Alternatively output the polynomial candidate list; that is not by itself a single-output exact-recovery theorem. The attack computes no source certificate, solves no independent preimage puzzle, and needs no query log from its adversary. On a hard-TRUE ensemble where x is fixed before the center sampling and authentic original certificates are hard to obtain, the construction cannot justify its claimed recovery-to-source reduction under those hardness premises. It is not necessary to exhibit a FALSE attack to disqualify hard-TRUE security.

If the center is a deterministic public function of x, the attack is simpler: z'=z and ordinary exact decoding recovers K. If the code has efficient unique decoding at 2t, the same attack uses that single decoder. Neither property is asserted for all codes. In particular a code with only radius-t efficient decoding and no efficient polynomial list at 2t is NOT ruled out by this argument. Its source side-information compiler and joint simulator would still have to be constructed, not inferred from decoding hardness. Raising code dimensions, changing code families, or sweeping radii now would be standalone parameter optimization of an unconstructed source compiler.

The independence and scope matter: the same fixed x and salt must be available to the attacker for resampling. The argument does not assume that an arbitrary public auxiliary transcript correlated with z admits conditional resampling. It also does not silently compare witnesses from different activation identifiers. This candidate explicitly chose an independent identifier and a source map independent of the fresh masked center. If the source relation itself depends on Y, or w is chosen only after and as a function of these secret setup coins, the fixed-w probability proof needs new justification. No universal impossibility of metric release, generic WE, or SHA claim follows.

## 3. Attempt to make side information depend on the actual capsule

An explicit repair would break the independence used above: let V_x(Y,w) depend on the actual masked word Y. This preserves the whole-certificate rather than local-label design. Test the simplest hash-only implementation:

    V_x(Y,w) = H_expand("side-info",ctx,Y,canonical_encode(w),n).

Use an independent domain classical random-function idealization for the side-info output. Hold the source-hash domain and fixed qualifying witness w independent of this side-info randomness. Build may use other side-info queries, but on the event it never queried the exact final (ctx,Y,w) input, that output is fresh uniform when Open queries it. In the classical lazy-sampling experiment, conditioned on the setup transcript and z, the probability of the desired radius-t condition is precisely

    B(n,t)/2^n, where B(n,t)=sum_{i=0}^t binom(n,i).

This follows by counting the Hamming ball around z. For t <= alpha*n with constant alpha<1/2 the fraction is at most 2^{-n(1-h_2(alpha))} (standard binomial entropy bound, h_2 the binary entropy). Thus the proposed raw hash implementation loses the required metric completeness for fixed unqueried qualifying witnesses; it does not obtain correlation just because the certificate is authentic. If Build knows or guesses a particular w and queries that point, the fresh-query calculation does not cover it, but does not establish all-witness correctness either. Build must operate before future witnesses exist and handle arbitrary independently arising qualifying ones. This is a classical correctness calculation for the specific independent-domain implementation, not adaptive-QPT security or a theorem about concrete SHA.

Adding an independent public salt to V_x(w) with a resamplable center returns to section 2. Adding a commitment to z does not make H_expand outputs concentrate near z. A secret-dependent helper A with nontrivial joint distribution could potentially defeat the resampling attack, but the construction must then specify actual public algorithms for both A generation and V_x(A,Y,w). Assuming that a valid witness obtains correlated hidden side information merely restates the missing source operation. A guard that verifies R_x(w) before a decoder which otherwise opens the same capsule is not a cryptographic repair.

## 4. Handoff and exact unclosed equation

Reject this independent-center/list-decodable construction and the raw independent-hash capsule-dependent repair before implementing fixtures. Do not run coding/radius sweeps or replace the original source with invented correlated noise. A distinct continuation would have to actually construct a joint helper distribution from source context and secret setup randomness for which every genuine original certificate gives capsule-dependent side information within decoding distance, yet no public resampling, alternate vector, direct native search, or other arbitrary QPT computation releases the key. It must implement the correlation, including a full-public simulation/reduction; this is not an assumed source-side-information primitive. The present iteration has not constructed such a helper.

Full-original obligations unchanged: authentic same-anchor exact BTC work, actual relevant SYS claim-prefix ancestry and LC maturity, complete independently authenticated carrier for tag faults, finite burn refutation rather than absent ordinary membership path, and timing/DA assumptions. R316 remains a stale-reference/coverage regression, not an LC defect. R225 slot-global versus activation-specific native message binding remains an explicit endpoint choice. No new Core claims. Malicious setup/abort, one-honest N-of-N graph binding/erasure, correctness before funding, source coin retention, checking-key and context correlations, siblings/selective openings, same-message native forgery and enforceable inclusion are not resolved. No generic WE or production claim, no qualifying result.
