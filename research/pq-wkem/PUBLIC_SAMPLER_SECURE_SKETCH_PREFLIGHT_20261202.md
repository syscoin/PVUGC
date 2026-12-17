# Witness-assisted secure sketch with public center sampler — preflight (2026-12-02 UTC)

NONQUALIFYING. Static construction and repair derivation; rejected before a fixture. No native signature, source consensus test, new Core claim, or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, actual starting and rechecked head c835ee2467a25bb0e6c511d45eabfe04ece56eb5, branch research/pq-wkem-validation-20260918. Read actual PR metadata and recent substantive discussion including R225, head commit file metadata, exact HIDDEN_SIMULATOR_CHALLENGE_PREFLIGHT_20261202.md (blob ad8c63b16c30fb5c9d00f4d3bbc112986db566ed), INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, GLOBAL_ISOLATION_COVER_PREFLIGHT_20261202.md and NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md. Scoped commit searches for projective hash, projective, secure sketch, fuzzy, metric and sampler yielded no matches (not a historical novelty guarantee). Destination absent (404). No web/literature, full PR diff or new source inspection.

## Selection and explicit change

Missing operation: classical-PPT Build_inc(x,S) before future ORIGINAL witnesses exist and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL witness, with joint full-public arbitrary-QPT hard-TRUE/FALSE recovery and accepted-native-forgery security. S is the one fixed safe native cancellation capability. R_x remains the OR of the full qualified greater-exact-BTC-work, finite authenticated burn-refutation, and mature SYS history-inconsistency/tag-fault grounds.

Closest R289 local-label splicing, R327 invalid-point interpolation, and preceding hidden-challenge ambiguity and fixed-commitment transport failures. Explicit mathematical change: replace secret evaluator coefficients and local labels with a single hidden random CENTER and a public error-correction helper string. The witness does not recover setup challenge positions or transport a collision to a fixed point; instead it supplies correlated side information to a global decoder, with the same codeword/message decoded from any nearby legitimate witness. A public sampler would permit setup without future source witnesses. This could avoid the earlier splice if proximity itself cryptographically required the original complete certificate, and it would avoid invalid-trace interpolation because there is no secret-coefficient evaluation interface. Test the serialized mechanism and public simulation before implementing an embedding.

## 1. Concrete serialized candidate

Let A_x be a classical PPT center sampler given only public x and context, with private fresh randomness; let E_x(w) be a deterministic binary embedding of the complete original witness. Fix Hamming radius t and length N. Proposed missing source-specific property:

    a <- A_x()
    Pr[dist(a,E_x(w)) <= t] >= 1-epsilon
    for EVERY eligible ORIGINAL w.

An exact version has epsilon=0. A simultaneous every-witness event is stronger than this per-fixed-witness bound. No compiler is supplied here; grant the property solely to test the release mechanism. In particular E cannot simply discard the original preimage/authentication and encode a low PoW hash, because an unauthorized party can select a low numeric digest without an authentic header. A private center computed from a retained source secret is not an allowed substitute.

Pick uniform k-bit K and a binary code Enc with a classical PPT decoder Dec correcting t adversarial bit errors. Let P(K)=ExpandHash("payload",ctx,K,|S|), where context binds the public claim, code, native VK/message and capsule ID. Serialized construction:

    Build: a <- A_x(); K <- uniform {0,1}^k
           B = a XOR Enc(K); D = S XOR P(K)
           publish (ctx, B, D, code description, native public check)
    Open:  z = E_x(w); K' = Dec(B XOR z)
           return D XOR P(K').

Correctness follows from B XOR z = Enc(K) XOR (a XOR z). The same K is decoded for every z within t of a; no common witness or public accepted-wire label is needed. However standard secure-sketch privacy would require an entropy assumption on a *conditional on* all public helper data and side information, not just high entropy of the center marginal. In this application the sampler is publicly reproducible. A source verifier guard around Open cannot prevent a party using the raw public decoder.

## 2. Hard-TRUE attack using public sampler, no witness or trace supplied

Assume there exists one fixed qualifying original w*; the attacker need not know it. Sample an independent a' <- A_x(). By the two marginal correctness bounds and union bound, with probability at least 1-2epsilon both a and a' lie in the radius-t ball about E_x(w*). On that event:

    dist(a,a') <= 2t,
    dist(B XOR a', Enc(K)) <= 2t.

The argument can be conditioned on fixed public instance/context and hash realization when the stated sampler/proximity guarantee holds in that conditioning. It also works with an independent randomized honest embedding if the same fixed witness and embedding distribution give the two marginal guarantees; one couples both to the same embedding draw. No witness is used by the attacking algorithm. The fresh sampler call is ordinary classical evaluation; no query log, inverse source mapping, oracle programming or extraction assumption.

If the code admits a classical PPT list decoder at radius 2t with polynomial output list, compute L=ListDec(B XOR a',2t). For each candidate k_i in L, compute S_i=D XOR P(k_i) and test the actual public native VK/message and required signature/contribution format. Output an accepted one. K is in the list on the good event, so the success probability is at least 1-2epsilon, assuming exact native correctness. If exact capability recovery rather than accepted forgery is the requested game, a public commitment to the exact S would enable selecting it, if supplied; without such a commitment this argument establishes the accepted-native-forgery break and inclusion of the true S in the polynomial candidate list (uniform selection recovers exact S with inverse-polynomial probability). No QPT assumption needed; the attacker is classical PPT and therefore also QPT. This is a hard-TRUE unauthorized recovery procedure using no original evidence, rather than an implication that false instances necessarily open too. If the capsule is an XOR-share component with no standalone native verification, the attack supplies a list of possible shares; combining independent large lists across many shares is NOT automatically polynomial. The direct attack here is against a full S capsule, or an individually checkable fixed contribution. The original design needs joint security for all such capsules; do not claim a break of arbitrary uninstantiated share aggregation.

There is no contradiction with ordinary fuzzy-extractor security, where the attacker need not be able to sample a second input guaranteed close to a fixed genuine biometric or other side information. This is a specific obstruction from the required witness-free, publicly reproducible center sampling. It applies even when centers have very high min-entropy, and is not a lower bound on general computational secure sketches.

## 3. Concrete repair test: reduce nominal decoding radius

One might select a code whose unique decoder corrects only t errors, not 2t, hoping the doubled radius is computationally inaccessible. For the natural hash-pad carrier using simple repetition this fails even without invoking a general list-decoding theorem. Encode each of k key bits in an independent block of length 2t+1. Standard majority decodes all blocks if the total number of bit errors is at most t. At total distance at most 2t, each incorrectly majority-decoded block costs at least t+1 errors; two such blocks would cost 2t+2 > 2t. Thus the majority vector differs from K in at most ONE bit. Enumerate the majority vector and its k single-bit flips; one is exactly K. Verify the candidate native signatures, or use the polynomial-list exact-recovery argument above. This works for t=0 as well (the list includes the unmodified word). It takes O(k(2t+1)) for majority and O(k) payload/native-check attempts, polynomial for polynomial k,t. No fixture, degree or code-size sweep is warranted.

For a general code, the absence of a known radius-2t decoder does not imply security; conversely, this argument does not establish efficient list decoding at 2t for every code. Replacing the code by one with independently assumed hard decoding is outside the hash-only foundation. A repair would need to prove that any arbitrary recovery from the public helper string (not just a successful decoding call) yields actual original source evidence or an independent justified hash/native break, with malicious source coin retention, public checking-key correlations and related capsules. Merely choosing a nominal unique decoding radius t, publishing a hash of the center, or removing the optional honest-code guard cannot supply that reduction.

## 4. Exact handoff

Reject a publicly samplable proximity center with a 2t-list-decodable code (including the repetition construction) before implementing source/parameter fixtures. A meaningful alternative would need a globally correlated source embedding and a decoder using an ORIGINAL certificate that is not reproducible via an independent draw of the setup center, plus a joint security simulator. Specifically, a possible repair would replace the distance-only condition by an asymmetric decoding predicate:

    (a,pub) <- CenterBuild(x;rho)
    Dec(B,pub,E_x(w)) = K for every R_x(w)=1,

where a second independently generated center does not provide the decoder's needed auxiliary information. The needed mathematical construction is that auxiliary information as a consequence of the complete original witness, while still letting Build generate B without it. It must not be an unimplemented witness-conditioned evaluator, an independently planted hash puzzle or a new online issuer. The serialized XOR sketch supplies no such asymmetry; the above interface is a target, not an independent assumption. If center sampling depends on extra secret setup state correlated with pub, the independent-sampling argument requires rechecking its premise; merely asserting that the hidden state can be evaluated by the source holder imports the missing operation. A next candidate must construct an explicit correlation and prove its joint simulation, rather than change the error radius or test more code families.

All original endpoint and source requirements unchanged: independently sufficient full BTC exact same-anchor work comparison, finite authenticated burn refutation rather than missing ordinary paths, relevant mature SYS ancestry/inconsistency or independently authenticated complete malformed tag carrier. R316 is stale-reference coverage only, not an LC failure. R225 slot-global veto or activation-bound native message, graph/capsule correctness and DA before funding, one-honest N-of-N setup/erasure distinct from challenge quorum, malicious abort, source-coin retention, sibling capsules and native same-message accepted forgery remain necessary. No QROM programming or concrete SHA claim here; no general impossibility, practical original Build/Open or qualifying missing advance.
