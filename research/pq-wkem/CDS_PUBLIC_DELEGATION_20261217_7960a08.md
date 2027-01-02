# Publicly delegated CDS and seed-cover compression
2026-12-17 UTC — bounded construction preflight, not a qualifying result.

## Continuity / selection

PVUGC #1 actual start 7960a0886d757fc3748679153a2ca8f45f565108, open/draft/unmerged, research/pq-wkem-validation-20260918. Read current PR metadata, recent substantive comments through R225, and exact latest UNIQUE_PROOF_TOKEN_20261217_e687cae.md (blob 77383352e49087b3b34bf311087252adf97e4728). Targeted commit searches for "conditional disclosure" and "CDS" returned no matches; this does not establish historical novelty. Rechecked head and confirmed proposed new path absent (404). No new Core source claims.

Missing original-source operation: serialize the second sender of conditional disclosure of secrets (CDS) as a public program evaluable on a whole ORIGINAL certificate, while the first sender's fixed message hides the same cancellation signature against arbitrary joint access to the second program. This is a different direction from extracting a common unique proof token: there need not be equal intermediate tokens at all. Each witness may give a different mask and ciphertext, provided their difference is the SAME fixed S. The mathematical change intended to avoid R289/R303 label pooling is to index both correlated messages by the entire canonical witness, not a local transition or wire. The candidate has no independently reusable intermediate labels. The exact failure below is at construction of a compact public first message, not a new demonstration of label splicing.

## 1. Whole-witness CDS with an actual public second key

Fix claim context c, original statement x, bounded canonical witness encoding of n bits (including a branch discriminator and canonical length/padding), and deterministic bounded verifier R(x,w). Reject malformed encodings. R is the entire unchanged original three-branch relation including real authentication and relevance; no actual source validation implementation is introduced. Let S be the fixed native cancellation signature, of L bits, with public checking data VK,M. All random choices below are independent of S and source coins except for the explicitly given x,c.

For an initial information-theoretic construction, generate independent L-bit a_w for every w in {0,1}^n, and independent L-bit e_w for every w. Define the second-sender table B(w)=a_w, and first-sender table

    A(w) = a_w XOR S    if R(x,w)=1
           a_w XOR e_w  otherwise.

Publish A and B. Open on w returns A(w) XOR B(w). Every qualifying original witness returns S. A false statement gives an exact joint distribution of the two tables independent of S conditional on x,c,VK,M (the tables are not efficient). This independence does not assert that VK,M or other auxiliary data hides S. A rejected witness returns an independent random e_w, not a designated error; native acceptance may be checked, but this is not a substitute for a native-forgery reduction.

Compress B using a domain-separated hash PRF G_k(w) with public uniform k and set a_w=G_k(w). This preserves the false-instance independence exactly when the e_w are independent uniform even for a deterministic G; it needs no secret PRF assumption for that equality. Build still has to produce 2^n first-sender entries, and publishing B's key makes any accessible accepted entry an immediate disclosure. No legitimate malicious-source retention assumption is needed to see this. This is a diagnostic starting point, NOT a candidate practical WKEM; the exhaustive tables are not implemented.

Ordinary CDS with secret shared coins only promises security of a sampled joint transcript for a specified false input, not of the first program plus second sender's exposed key and arbitrary evaluations. Publishing both random tapes or claiming ordinary CDS security for this larger experiment is unjustified. The table construction makes the larger experiment explicit rather than silently relying on a private sender.

## 2. Attempt to compile the first sender with a hash-only prefix seed cover

Try replacing the false masks with a second GGM-style hash tree with root key z; use a context-separated expansion at every node and at each leaf. This proposes a concrete compression direction: avoid storing independent e_w for the false region by revealing subtree seeds, and produce accepted-region corrections only where needed. Let F,T be disjoint prefix-free sets whose cylinders partition {0,1}^n, such that

    for u in F, every extension w of u has R(x,w)=0;
    for v in T, every extension w of v has R(x,w)=1.

Build could publish derived seeds z_u for F. For a false leaf w under u, Open evaluates e_w from z_u (only the corresponding subtree seed is needed). Build for a true leaf would instead require e_w=S. In a true prefix v, even if a clever hash-tree representation can emit S for the whole cylinder without individual leaf corrections, it must keep the prefix inaccessible to parties without an actual qualifying witness. This is the exact missing operation; hiding the prefix as a point-function key would require a witness-dependent lookup into a family of prefixes whose values Build can already identify.

In the explicit prefix-cover variant, the following two issues precede hash security:

1. If a classical PPT Build computes F,T correctly for every x and can enumerate T, testing whether T is empty decides whether x has a qualifying witness. Taking any v in nonempty T, padding it with zeros to n bits, and decoding it yields an original witness. Thus a successful polynomial explicit-cover generator itself solves the certificate-search problem on all true statements, including hard-TRUE cases, before any encryption. This is a straight-line consequence of the proposed cover contract, not a general complexity separation or an argument against source-specific WE. For the original relation, an alleged compact cover needs its own construction; the hash-tree expansion does not give one. A verifier of a certificate is not a cover generator. If the source witness genuinely cannot be generated by setup in PPT, this particular cover contract cannot be invoked as a free preprocessing step.

2. If Build avoids enumerating T by publishing an ordinary public program that computes R and then outputs S (or an S-dependent correction) at accepted leaves, that program contains a secret-dependent branch. Serializing the literal S or an independently recoverable key in a normal executable program exposes it. Encrypting that branch under an assumed publicly evaluable hidden seed accessed exactly on a valid witness simply assumes the missing release primitive. A public false-region seed cover is not a method to compute an accepted-region correction; it only compresses already identified subtrees.

There is also no proof of independence when a compressed mask seed is correlated with native verification data, source commitments, or related capsules. The exact table equality above must not be extended to arbitrary compressed public programs by invoking PRF security: when a seed is public, the adversary can compute its outputs. A hash tree can compress a known prefix policy; it cannot generate the policy's unknown satisfying cylinders from a verifier by itself.

## 3. Repair attempt and selection decision

Try delegating *only* the false subtrees and leaving true prefixes unnamed. This could avoid explicit publication of T, but correct coverage still needs the complement of the published false cylinders to equal the original accepted set. With a polynomial explicit list of false prefixes, construct its trie and find an uncovered length-n string by traversing a missing child or the uncovered terminal path (or determine that no such string exists). This is polynomial in n and total prefix length; the missing-child subtree admits arbitrary zero padding. By exact coverage, the returned string is a qualifying witness. The same setup search issue remains even if the accepting-prefix list is never materialized. Allowing the false cover to omit rejected leaves destroys the inference, but now requires the capsule to generate the correct secret-dependent value for accepted leaves among the uncovered mixed region. Ordinary GGM seed delegation has no such operation. This is the proposed repair's precise stopping point.

No larger fixture, coefficient basis, source-pad experiment, degree sweep, or alternative garbled correction was performed. The table route and explicit covers fail their classical-PPT construction preconditions; there is no reason to run a toy experiment that only verifies these identities. The closest prior public label-pooling attack is avoided in the whole-witness table interface, but avoiding it does not supply a compact generator. If a later candidate reintroduces per-bit or per-transition corrections, R289/R303 apply unless a new joint binding argument is provided.

Next equation worth attempting, not a primitive to assume:

    (a_w, d_w) = Eval(C,w)
    d_w XOR a_w = S for every R(x,w)=1,

where both outputs are computed by actual serialized classical PPT programs produced by Build before witnesses exist, with no explicit satisfying cover, retained secret evaluator, or independent source puzzle. Derive a joint QPT simulator for the *programs and all their evaluations*, rather than a one-input CDS transcript simulator. In particular the first program must be constructible without deciding R's existential language. A compact first program whose security depends on the desired conditional disclosure under public key exposure is circular unless independently instantiated.

No full-public FALSE/hard-TRUE reduction, native forgery reduction, malicious-setup protocol, or endpoint construction follows from the table calculation. No source or deployment claim. No external research, code, agents, or tests used; this was an analytical preflight with explicit algorithms and stopping equations. No ordinary PR comment. R316 remains stale-reference coverage only; R225 remains an unresolved endpoint policy choice. All original network, native, and three-OR-ground constraints are unchanged.
