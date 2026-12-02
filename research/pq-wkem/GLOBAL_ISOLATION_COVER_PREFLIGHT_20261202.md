# Global witness isolation and all-witness cover — construction preflight (2026-12-02 UTC)

Nonqualifying. Static candidate/repair derivation; no executed checker, native signature, source consensus test or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1, open/draft/unmerged, head 9085f51af6f877161bee9508d01b27fb64f67fb1, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive comments including R225, head commit file metadata, exact GLOBAL_ISOMORPHISM_TRANSPORT_PREFLIGHT_20261201.md (blob 0768787ea466a3c687650278556275c2b62442b5) and SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md at that head. Destination absent (404); recheck head before write. No external web or new Core source claim.

## Selection

Missing original operation: serialized classical-PPT Build_inc(x,S) before future source certificates exist, returning a public capsule from which EVERY qualifying ORIGINAL certificate recovers the same frozen native S, with full-public QPT recovery/forgery security. Closest recorded R289 cross-witness splicing, R327 trace interpolation, and preceding global transport compiler failures. Explicit change: partition the **complete** source witness language by public random isolation filters, with separately domain-separated capsule instances, so that each used capsule has at most one semantic source witness. This is not a local-label restriction or a new coefficient basis. Investigate whether a polynomial global cover can replace the consistency problem without requiring a canonical common witness. A singleton instance still requires arbitrary public recovery extraction; uniqueness alone is not security and does not even exclude mixing invalid traces. The following grants the singleton primitive for diagnostic purposes only.

## 1. Explicit candidate and coverage calculation

Let R(x,w) be the complete original OR relation, with finite bounded encodings. Let W_x be the distinct eligible full witness strings after any independently justified removal of irrelevant representational redundancy. Write N=|W_x|. Do not assume N small, or assert a numeric cardinality for real BTC/SYS histories. A normalized encoding must preserve every original qualifying ground and admit an actual original-certificate extractor.

For i=1,...,L, choose a public independent affine pairwise-independent hash h_i:{0,1}^n -> {0,1}^{m_i}, and independent uniform target b_i. The filtered relation is

    R_i(x,w) = R(x,w) AND h_i(w)=b_i.

Try C_i = Build_single(R_i,x,S; independent coins, ctx||i), and C=(filters,C_i). Open checks filters against the actual original witness and invokes the matching Open_single. If all filtered relations are singleton or empty, a proof of false security and hard-TRUE recovery for each, plus a separate joint simulation of same-S independent capsules including VK and malicious auxiliary inputs, would be needed. Such a proof and even Build_single are not granted in the real project. This candidate changes the splicing exposure from many original witnesses within one capsule to one global witness per capsule. It preserves the original predicate inside every filter. It may not restrict authorization to one privileged witness or a narrower ground.

For a fixed w in W_x and fixed m, the probability of hitting the target is 2^-m. Conditional on hitting it, for every w' != w, pairwise independence gives Pr[h(w')=b | h(w)=b]=2^-m (the independent b is included in the conditioning). Union bound gives:

    2^-m max(0, 1-(N-1)2^-m)
       <= Pr[w is the sole member of the selected bucket]
       <= 2^-m.

If 2N <= 2^m < 4N for N>=1 (choose m=ceil(log2(2N))), isolation of this specified w has probability at least 1/(8N) and at most 1/(2N), rather than a constant. If n is small, hash output may be longer than n; affine maps still have the indicated pairwise independence for distinct inputs. The usual success probability of isolating **some** witness is not an every-witness guarantee. Even granting a trusted singleton detector, a realized set of L singleton-or-empty filters covers at most L elements of W_x, regardless of independence, adaptivity of setup, or choice of m. With at most t accepted witnesses per supported capsule, the bound is Lt. A source with superpolynomially many semantically distinct eligible certificates cannot be covered by polynomially many polynomial-capacity capsules by this route. This conditional statement is not a claim that every bridge instance has large N, nor an impossibility of general WE. Conversely, choosing very broad buckets for coverage no longer provides the isolation premise. A random bucket filter is public, and matching it is not a cryptographic release.

The candidate fails to ensure every-witness completeness even before full-public security for the diagnostic singleton capsule. Accepting multiple members inside individual capsules on the theory that most filters are singleton is not justified: security requires that an adversary cannot open *any* of the related same-S capsules without original evidence. An insecure non-singleton sibling invalidates the whole construction. Build cannot silently assume all random buckets singleton. Ordinary public predicate checking cannot prove the absence of a second original witness without a separate justified mechanism.

## 2. Repair: adaptive bucket addressing rather than a fixed target

Try to provide all buckets for a single sufficiently wide h, not a polynomial list of selected buckets. Each original witness computes b=h(w), and requests its exact bucket capsule. With m such that 2^m >> N^2, union bound over unordered pairs bounds the probability that ANY two distinct witnesses collide in h by N(N-1)2^(-m-1). The promise could hold simultaneously for all witnesses with high probability for a known upper bound on N; choosing m=2n+lambda works since N<=2^n. This repairs the fixed-bucket coverage probability at the cost of an exponentially large address space, not a change to the source relation. For all-build correctness one would additionally need a deterministic fallback or a quantified setup-failure convention; the hash-isolation event alone does not give deterministic completeness.

A compact candidate would need

    C = BuildCompact(x,S,h;r)
    Bucket(C,b) = C_b             # public classical PPT for any b
    Open_single(C_b,w)=S when R(x,w) AND h(w)=b.

If BuildCompact publishes a public PRG seed for randomness, a public evaluator can regenerate ordinary Build_single coins, not its *secret input S*. Publishing S to allow generating C_b exposes the capability. Encrypting S under a seed-derived symmetric key also exposes it when that seed is public. Keeping the generating seed or S private leaves Bucket unimplemented. A public ciphertext derivation algorithm might exist without exposing the secret, so this is NOT an impossibility result for all compact bucket derivations. It specifies the exact missing operation: a secret-input, public-output *policy-indexed capsule expander* with unknown future bucket b and full-public simulation across adaptively accessed buckets. Merely giving a compressed list of ciphertext indices or a PRG does not implement that operation. Publishing a GGM constrained key for all b that meet the hash range makes those keys computable by an unauthorized party; the original preimage w has not cryptographically controlled the resulting secret. If keys are constrained to **existence of an original witness** in each bucket, generating or evaluating that constraint requires the very unimplemented original release or an independently justified different primitive.

One could use a public injective h (even identity) to ensure no collision without probabilistic correctness. This gives the same exponential addressed family and does not make a public address equivalent to an authenticated witness. If the address itself is the full witness, evaluating a hypothetical Bucket on arbitrary addresses must enforce R cryptographically; the expander plus singleton opening is just the requested full original Build/Open. A public R-check surrounding an otherwise exposed S is no repair.

## 3. Handoff

Do not implement singleton bucket fixtures, increase filter width, repeat counting experiments, or assume isolation suffices for QPT security. The exact new repair target would be a *compact same-payload adaptive bucket derivation* whose output at any address is an actual secure capsule, with simulation of joint arbitrary QPT access, not an implicit table or a public seed plus secret-input call. It would also need the independently missing singleton Build/Open and an extraction argument that does not require adversarial supplied representations. Unless there is an actual different mathematical mechanism for those two equations, abandon this isolation direction. No larger test has value at this stage.

All original source grounds and qualification semantics unchanged: exact same-anchor cumulative BTC work; finite authenticated burn refutation; independently authenticated relevant SYS carrier/tag fault or incompatible mature histories, actual claim-prefix ancestry/LC depth. R316 is stale-reference coverage only. R225 native scope, malicious setup/capsule completeness and DA, one-honest N-of-N erasure, source-coin retention, related capsules/auxiliary dependence, QROM vs concrete SHA distinction, and native same-message accepted forgery remain open. No source verifier simplification, deployment claim, generic impossibility or completed WKEM. This is a rejected construction selection, not the missing advance.
