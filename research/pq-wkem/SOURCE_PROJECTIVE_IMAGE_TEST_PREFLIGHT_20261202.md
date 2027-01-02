# Source-projective hidden image-membership carrier — preflight (2026-12-02 UTC)

NONQUALIFYING. Static construction/repair iteration. No checker execution, native signature, source consensus tests, new Core claims or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1, open/draft/unmerged, actual start and rechecked head 1f636e38942de78ba7adce07291ed43e14c5f959, branch research/pq-wkem-validation-20260918. Read actual PR metadata, recent substantive discussion including R225, exact head commit file metadata, PUBLIC_GARBLING_RENEWAL_PREFLIGHT_20261202.md (blob 6d07e268a6c33fa4d113ebcf21305e39e9d2954e), INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, NATIVE_AUTH_PATH_GRAFT_PREFLIGHT_20261202.md, SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md, SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md, PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md and GLOBAL_ISOLATION_COVER_PREFLIGHT_20261202.md at that head. Destination absent (404). No web, other repository writes, archive reconstruction or complete PR diff.

## 1. Selection: projective decision, not recovery of a fixed hidden preimage

Missing ORIGINAL operation: serialized classical PPT Build_inc(x,S) before future original certificates exist and public Open_inc(C,w)=S for EVERY qualifying original certificate, with the same frozen native cancellation capability and a joint full-public QPT security reduction. R_x is the unchanged OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest attacks: R289 incompatible-label splice, R327 invalid-trace interpolation, and preceding complete garbling renewal's accepting-row pad exposure. Explicit mathematical change: dispense with evaluator state, labels, native partial signatures, and even recovery of Build's specific random tape. Encode the release key in the *hidden choice of image distribution* of a hash-only sampler. Seek a source-projective membership tester: every qualifying original witness can distinguish the two distributions for the same capsule, even when witnesses are unrelated and no particular preimage need be recovered. A witness need only recover a bit of information about a randomized setup object, not solve the setup's random puzzle or match a chosen witness. The intended advantage over the earlier commitment transport is that alternate witnesses need not transport their collision to a fixed commitment or reproduce its hidden opening. An actual source-projective tester and simulator must be constructed; merely assuming smooth projective hashing for R_x is not an independent foundation.

Use the following concrete starting sampler in the classical random-function idealization. G_i maps k bits to 3k bits, with independent domain separation from source verification and from the other bit positions. Build samples uniform K of k bits, and for each bit i:

    r_i <- uniform {0,1}^k
    if K_i=1: y_i=G_i(r_i)
    else:     y_i <- uniform {0,1}^{3k}
    D=S XOR ExpandHash("payload",ctx,K,len(S))
    C=(x,ctx,VK,M,{y_i},D)

A mode-zero y_i is also in the image with probability at most 2^(-2k), by the union bound over the domain. No exact perfect disjointness or concrete SHA theorem is implied. The target public Open computes the mode bits using a qualifying original w and a polynomial-size projected helper A, then uses K to recover S. Both the mode sampling and any helper must be computable by Build without w. The specific candidate below tests two ways to supply that helper. This is a proposed release carrier, not a substitute independent work puzzle or an accepted original witness relation.

## 2. Explicit projection by output transport

For each w, compute a public 3k-bit value a_w=H("project",ctx,w). Define

    P_w(y)=y XOR a_w
    G_i,w(r)=G_i(r) XOR a_w.

Then y_i lies in the image of G_i iff P_w(y_i) lies in the image of G_i,w. This is exact for every w, not only qualifying ones. More generally any publicly invertible permutation P_w has the same property with G_i,w=P_w composed with G_i. A source witness can carry authenticated predecessor and Merkle paths; those do not compute preimages of the independently sampled G_i image. Test whether the projection itself creates a useful classical decision algorithm without requiring exact preimage recovery.

Fix any qualifying w independent of the private sampler domain, including one chosen adversarially from the original source oracle transcript. Consider the per-bit experiment where the tester gets x,w,ctx,y_i and public projection computations, not D or other secret-dependent information. Compare two distributions, under identical source oracle and auxiliary data independent of the sampler: mode 0 chooses G uniformly and y uniformly independently; mode 1 chooses r uniformly, y uniformly, and programs G(r)=y with all other values uniform. These are exactly the original mode distributions in this idealized experiment. Couple the mode-0 and mode-1 oracles so they agree except possibly at r. A q-query classical tester in mode 0 sees no dependence on r, so the probability its set of queried points contains r is at most q/2^k. Until that event the two transcripts and outcomes coincide. Hence the distinguishing advantage is at most q/2^k. A mode tester correct in each mode with error epsilon requires advantage at least 1-2epsilon. A polynomial-query projection tester therefore cannot be useful on BOTH modes, even given this actual qualifying certificate. This is a classical honest-computation correctness obstruction for the proposed projection, not a general false/hard-TRUE QPT theorem. It also applies to helper data computed by public preprocessing of y and the same independent oracle, counting those queries in q; it does not cover arbitrary helpers computed from private r or mode.

The translated oracle does not escape the coupling: every evaluation of G_i,w is implemented with one evaluation of G_i and public arithmetic, with the original witness and source hashes available in both worlds. A claimed image-membership computation for the translated oracle cannot use a private range-decision service. Even providing a complete genuine original proof transcript and its public verification algorithm in the above independent-domain experiment does not change the hidden r distribution. No assumption is made that arbitrary real source certificates are independent of all possible hash-only capsule constructions.

The stated Open must recover K_i by this projected per-bit computation; a native verification key or D used to jointly test alternative K values is a different algorithm and not covered by this per-bit bound. The proposed construction has not supplied a joint algorithm either. Do not infer full-public security from a mode-hiding calculation that excludes the payload or native metadata.

## 3. Repair: witness-indexed image families rather than reversible projections

Attempt to make projection nontrivial by using a separate image family genuinely indexed by the whole authenticated certificate:

    G_i,w(r)=H("source-image",ctx,i,canonical(w),r)
    y'_i=P_w(y_i).

P_w may use source evidence and public hash domains, but for this concrete repair does not query the new image family; that is, its output is determined before this independently domain-separated family is sampled. The original sampler G_i is likewise independent of the family. Grant even unlimited range-decision ability for the new family, solely to diagnose whether it carries the desired bit. For fixed y'_i and any w chosen independently of this new domain, the probability y'_i is in that image is

    1-(1-2^(-3k))^(2^k) <= 2^(-2k),

in BOTH original modes. Independent image membership therefore no longer transports the bit, even with an ideal tester. A witness index, global commitment or complete proof hash does not create a correlation between the two image families. This is not a proof for adaptive P_w that searches the new image family; the stated repair has explicitly independent outputs. Letting P_w query the new family can trivially make it hit the new image by construction, but such a choice would need to encode the old hidden mode. The original mode oracle coupling still applies if the old image family is only used through public queries and all added families and auxiliary data are independent of the old hidden r. All classical old-domain queries count in q, regardless of how many new-domain computations are performed.

A more meaningful repair would correlate the two distributions at setup so a witness supplies a genuine *projective range tester* with no preimage transport:

    (A,y_0 or y_1) <- BuildMode(x,b)
    Project(A,w,y_b) = b       for every original qualifying w.

BuildMode must work before future evidence and return a serialized helper. Its joint distribution for FALSE instances and arbitrary hard-TRUE unauthorized recovery must hide b or reduce the attack to actual original evidence/independently justified breaks, with the related bit capsules and final payload jointly simulated. The hidden choice of mode alone is not cryptographic source gating. In particular exposing b as a branch condition, publishing r as helper, using an honest-code VerifySource if-check before a publicly callable tester, or adding a retained source issuer does not implement this requirement. A true source-coupled helper could in principle depend on hidden r and on public source commitments without disclosing r; the independent-domain analysis does not rule it out. Need to construct that dependence, rather than grant a smooth projective hash primitive whose correctness already says the desired bit can be recovered from w.

Handoff: no further output-length sweeps, reversible output shifts, range-decision fixtures or independent hash-domain variants. The exact useful equation in this family is a *source-coupled hidden-mode distribution* and its publicly evaluable projection that decides the SAME hidden mode for all qualifying original witnesses. The preceding independent sampler/transport does not provide it. No qualifying advance.

Original scope unchanged: actual relevant same-anchor exact BTC work, finite authenticated burn refutation (not missing ordinary path), relevant SYS ancestry and real LC maturity, complete independently authenticated tag-fault carrier; R316 stale-reference coverage only, not an LC failure. R225 slot-global vs activation-specific endpoint choice, graph/capsule validity and DA before funding, one-honest N-of-N setup/erasure, malicious setup/abort, malicious source-coin retention, correlated checking keys/context, arbitrary auxiliary input, sibling capsules, selective openings, exact signature recovery and accepted native forgery remain necessary. No new source code or deployment claims. No generic WE impossibility claim.
