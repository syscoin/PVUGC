# Source OR-transcript retargeting — fixed-root extraction preflight (2026-12-07)

NONQUALIFYING. Symbolic construction and repair preflight only. No ordinary PR comment.

## Selection and provenance

PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start and rechecked head 8937d1af30793945c488ec3b0544dbb3584ee258. Read exact latest note SOURCE_PUBLIC_PAIR_FSS_PREFLIGHT_20261207_0503552.md, blob 3937981f0cde82d0d982c9d259ef6e65377cf833. Read recent substantive PR discussion through R225. Narrow commit search for MPC returned no matches (not proof of novelty or comprehensive history). Destination exact-head read returned NOT_FOUND HTTP 404. No web, agents, external literature, Core source changes or new Core claims, code execution or test claims.

Missing original operation: recover one setup-fixed native safe cancel capability from any future qualifying ORIGINAL source witness, without an input label service, even though the public capsule is fully inspectable. The explicit change relative to R289 split-mask/label splicing and the predecessor public-pair FSS terminal-amplitude failure is to use **one fixed commitment to an entire secret-shared OR-proof execution**, with a common value obtained by transcript extraction rather than combining independently transferable local labels. Different commitments are not interchangeable. This preflight tests whether an original witness can switch the branch of a committed proof while preserving the extractor's first message. It does not assume that a zero-knowledge proof is a witness encryption scheme.

## 1. Proposed common-value operation

Let x be the full claim-bound original statement; R_x(w) checks all original conditions, with the three sufficient challenge grounds as an OR. Let K be a uniform lambda-bit wrapping key, independent of the future source, and y = H_key(ctx,K). Consider the bounded Boolean relation

  T(x,y; b,w,k) =
    (b=0 AND R_x(w) AND k=0^lambda)
      OR
    (b=1 AND w=0^n AND H_key(ctx,k)=y).

The branch selector and padding are part of the private input. Use a hash-commitment MPC-in-the-head style proof with three XOR-shared input views. This is a specific proposed carrier, not a claim of implementing a complete MPC/ZK compiler here. The analysis needs only the following explicit transcript format: input share a_i in each view V_i, a_0 xor a_1 xor a_2 = (b,w,k); public pair-consistency and acceptance checks for challenged views; salted commitments h_i = H_view(ctx,i,V_i,r_i); challenge e reveals the other two views and their salts. The public first message is h=(h_0,h_1,h_2). All three openings recover the committed input exactly; if a chosen proof system needs additional consistency checks for soundness, require them, not just XOR reconstruction. No random-oracle programmability is granted to the real algorithm.

Candidate Build: choose K, evaluate a genuine accepting execution on (1,0^n,K), choose independent uniform lambda-bit salts r_i, commit all views, publish h and the honest e=0 response opening V_1,V_2. Publish y and E = sigma_cancel xor XOF(ctx,K) with length matching the frozen capability. (A real endpoint also needs context/capsule/native binding, not implemented here.) Erase K and private view data after required setup checks.

Candidate Open: using an original w with R_x(w)=1, obtain a valid e=1 response for the SAME h, opening V_0,V_2. Combine with Build's e=0 response, reconstruct (b,w',k), and recover E xor XOF(ctx,k) if the extracted input is in branch 1. If the new response exists without commitment equivocation, this finish is exact: every successfully retargeted original witness yields k=K, not a different per-witness amplitude. No cross-witness table of independent local key shares is needed. The missing function is Retarget(h,response_0,w)->response_1. Ordinary proof generation on a fresh first message is not Retarget.

## 2. Branch switching conflicts with the exact extraction invariant

Fix the honest Build coins and the exact commitment tuple. If the second response opens a different V_i or a different salt for an existing h_i, two distinct encoded inputs to H_view give the same digest. Compare to Build's original opening in the analysis; no extractor access to adversary private state is needed for this equality. This is a conditional collision argument, not a complete reduction in the full public distribution.

If there is no such equivocation, all recovered input shares are exactly the committed shares. XOR extracts (1,0^n,K). An honest fresh source execution using (0,w,0^lambda) cannot populate the same committed views: the XOR of its branch-bit shares is 0 rather than 1. In fact if the already public V_1,V_2 are kept fixed, the missing branch-bit share must flip. A source proof constructed on fresh commitments can be sound and perfectly useful for checking R_x, but it supplies no opening for h_0. Publishing a separate transcript for each challenge using independently sampled roots loses the same-first-message extraction equation. This is distinct from the earlier local label mixing failure: the global commitment really does prevent that mixing in this proposed carrier, but it also prevents the intended branch switch.

One might instead ask Retarget to regenerate the original missing view without switching its input. Even giving it the entire V_0, there is still the independently sampled secret salt r_0. The following exact honest-completeness obstacle isolates that operation; it is not a claim that giving V_0 to an attacker preserves key secrecy.

## 3. Bound on regenerating a fixed missing commitment

Use an ideal random oracle H_view with lambda-bit output and domain-separated encodings of context, party index, view and salt. Fix x, K, all views and an actual original witness w independently of r_0 and of the H_view domain for this party. Give the evaluator the views, y, h and other salts, plus w; condition on h_0. In this restricted experiment it must output an opening (V,r) of h_0. Assume q classical oracle queries after seeing h_0; count the final candidate as one more query, Q=q+1<2^lambda.

Sample r_0 uniformly, h_0 uniformly, program H_view at the single original input (ctx,0,V_0,r_0) to h_0 and sample every other answer independently. This is exactly the joint distribution of a random oracle and the planted commitment, not a real Build with oracle programming. Before hitting the planted input, even conditional on the prior transcript (including misses and no successful collision), r_0 is uniform over the salts not previously tried for V_0. Each fresh query has probability at most 1/(2^lambda-Q) of hitting it. Every fresh distinct non-planted query has independent probability 2^-lambda of equaling h_0. A union bound, including the final output check, gives

  Pr[opening] <= min(1, Q/(2^lambda-Q) + Q/2^lambda).

This bounds only the retarget/opening operation with independent salt and classical honest evaluation. It does not bound arbitrary capsule recovery, and is deliberately sufficient to disqualify polynomial honest Open even before a QPT proof. It is not a concrete SHA theorem. The real full-public game includes correlated auxiliary data, a native signature, malicious setup, and sibling capsules; this restricted experiment does not model them. It also assumes original witnesses that do not themselves contain the independent capsule salt, which is allowed by the original source semantics and is enough to challenge every-witness completeness. No fixture test or quantum extraction claim.

## 4. Repair requirements, not new assumptions

* Publish r_0: the above independent-salt bound no longer applies, but one must now actually compute V_0. Publishing the original view as well gives everyone K. A fresh source proof still cannot replace the original view without changing the committed input. No claim that every possible unsalted commitment carrier fails.
* Derive r_0 or V_0 from an original witness: Build does not know the future witness. To bind the same h_0 for all qualifying w, the proposed repair must implement
    H_view(ctx,0,V_open(w),r_open(w)) = h_0
  using x-only Build and public source-based Open. Two efficiently known qualifying witnesses with distinct openings would yield a hash collision. Returning one common opening would instead require precisely the original source-dependent common-value operation. Simply defining an equivocal commitment with equivocation enabled by R_x is not an independent implementation of that operation.
* Allow a publicly rerandomizable first message h' and compare via an equivalence test: ordinary special soundness is for the same commitment, not an arbitrary equivalent one. Need an explicit transport map on openings that both retains the extracted setup key K and admits every actual original witness. If transport merely normalizes all openings back to the same binding root, the fixed-view problem returns. If it does not, a new extraction theorem is necessary. The standard hash commitment above provides no such transport.
* A simulated source proof for a chosen challenge can be generated without a witness in many proof systems, but that simulation does not supply the missing opening for an independently committed genuine setup-secret execution. Publishing a programmed hash oracle or simulator trapdoor as real setup changes the model. No such step used here.

This is a preflight rejection of the exact fixed-root transcript method; it does not prove impossibility of hash-only WKEM, or assume a generic-NP primitive is required. Do not implement larger MPC fixtures, alter salts or switch challenge counts for this same fixed-root method. A new candidate must supply an actual hash-only witness-conditioned transport/normalization that preserves a setup-secret extractor invariant without either public opening of the original secret or collision/equivocation; prove its joint simulation rather than treating proof acceptance as an input label decoder.

## 5. Original scope retained

All three original OR branches remain; no weaker predicate or replacement source puzzle. No new actual source validation claims; R316 remains a stale-reference/coverage regression, not a canonical-tag defect. Greater BTC cumulative work, finite authenticated burn refutation and qualified incompatible SYS history/tag fault at actual LC depth retain their original relevance, anchor, maturity, parsing and carrier constraints. No greater SYS work or second notary. R225 endpoint choice (slot-global veto versus genuinely activation-bound native message) remains necessary. No malicious setup/abort/pre-funding DA protocol, all-contribution opening, one-honest erasure graph proof, native accepted-forgery reduction, or full-public QPT security constructed. No deployment, lattice/group fallback, new opcode, online authority or actual native signature. No qualifying advance.
