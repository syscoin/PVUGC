# Original-source simulator-tape inversion preflight — 2026-11-29

Nonqualifying static construction/repair iteration. Not a completed WKEM or deployment claim.

## Selection and provenance

Actual PVUGC PR #1: open, draft, unmerged, same head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, starting SHA d229a83e42f8942563c8140b1c0e83bbaab03b14. Read recent substantive discussion including R176/R177/R225 and exact head SOURCE_DPF_LIVE_PREFIX_PREFLIGHT_20261129.md (blob a458fe253a4a7eb38e2db912216cb8031fc284d5), plus exact SOURCE_OR_PROOF_EXTRACTION_PREFLIGHT_20261129.md and SOURCE_FUNCTION_AUTHENTICATION_PREFLIGHT_20261129.md. Rechecked unchanged head and this new path returned NOT_FOUND/404. The first comments call had a schema error (repo_full_name required); the corrected read succeeded. No web, external literature, other repo, new Core source claims, code execution, cryptographic tests or subagents. Static derivation only.

Missing operation: offline classical-PPT Build(x,sigma_cancel) and public Open(C,w) yielding the SAME frozen native capability for EVERY qualifying original certificate, with arbitrary QPT full-public recovery/forgery security. V(x,w) continues to denote the complete original three-ground OR verifier, including actual source authentication, relevance, maturity, claim and endpoint scope. The canonical witness is padded to a fixed polynomial length n, not replaced by a simpler relation.

Mathematical change: attempt to invert a **single public proof simulator's hidden random tape** using an arbitrary genuine source witness, rather than extract the native witness from two OR transcripts (whose extractor can select the wrong branch), or combine independently traversable labels. The intended opener has one complete source input and reconstructs a missing secret-shared input view, with no second challenge or transcript and no per-wire corrections. The essential test is whether the reconstruction yields a fixed setup tape independent of which genuine witness is supplied. This is a different candidate operation, not a new assumption that a trapdoor sampler exists.

## 1. Concrete attempted tape transport

Let G be a public hash-based seed expander from lambda-bit seeds to n-bit shares. Use XOR sharing of w among three virtual parties; grant an efficient commit-and-open proof simulator for a chosen challenge revealing only parties 1 and 2. This grant is diagnostic, not a claim that a publicly valid noninteractive proof on a FALSE instance can be generated. The proof transcript is optional additional public material, not evidence that the challenge is admissible.

Attempted Build:
- Sample public opened input shares a1,a2 independently and uniformly from {0,1}^n.
- Sample hidden seed r uniformly from {0,1}^lambda and fix a3=G(r).
- Commit to the unopened view's input share and seed, e.g. c=H_com(ctx,r,a3). The other simulated views need not be genuine for a source input; grant the most favorable simulator producing the publicly opened views.
- Store E=sigma_cancel XOR XOF_payload(ctx,r). Publish a1,a2,c,E, the public simulator transcript and exact context, including x and the native VK/message. Erase r after setup.

Attempted Open on original witness w: compute the missing input share a3'=w XOR a1 XOR a2. Use this missing share to recover the committed seed r, then unmask E. In addition to recovering the same r, any genuine-view reconstruction must be consistent with the fixed commitment. Verification of V after raw seed recovery would not supply cryptographic enforcement.

There are no two alternative native transcripts, so the OR special-soundness branch-selection issue does not arise. But the candidate has an exact correctness problem even with an ideal efficient inversion of G: for fixed a1,a2,r, the share equation holds for exactly one encoding

    w*=a1 XOR a2 XOR G(r).

For two distinct qualifying original encodings w,w', their required a3' differ. The same r cannot generate both. If the opener uses a different r' to obtain the second share, it no longer recovers the precommitted r and generally does not recover the payload; matching the old commitment with distinct openings requires a binding break. This is not a claim that arbitrary source proof commitments are uniquely invertible; the equation pertains to the explicit fixed-share tape construction. For independently fixed w, the probability that a uniformly random a1,a2 chosen by the above Build give its required share is exactly 2^(-n), even conditional on r and G. Setup does not know w and cannot choose its input shares to match it. Multiple source witnesses are allowed by the original relation; we do not restrict to a single witness or choose one of them at setup.

Binding full unopened views rather than the input share alone cannot repair the fixed-share equation. A genuine MPC-in-head proof can of course be freshly generated from each w by choosing new random shares and tape; those are not openings of the old fixed seed or ciphertext. Using fresh proof randomness as a key would need a separate common-key normalization. A hash of a proof or a proof-verification bit does not create that normalization.

## 2. Attempted repair: separate the variable input share from the committed tape

Change the mathematical interface: permit a3'(w)=w XOR a1 XOR a2 to vary without changing the committed tape. Commit only to r, c=H_com(ctx,r); make the public opened views independent of r, and let a3' be reconstructed by the source witness. This removes the exact fixed-share completeness failure above. The question is whether a proof simulator can make a fixed hidden tape recoverable using that share. For this explicit separated version there is no relation between a3' and r. The source witness, even given in full, reveals the missing input share, not the independent seed. A simulator for the public proof portion is not an algorithm for tape inversion.

For precision, consider an independent-oracle diagnostic of this repair, including its encrypted payload rather than a bare seed commitment. Let N=2^lambda; com and payload be disjoint random-function domains with input (ctx,r), and output lengths lambda and |sigma_cancel| respectively. XOF is idealized as a single random function of that output length here. Choose all context, native signature/VK, source data/witness and public simulator data independently of r, except for c and E. Auxiliary data may contain the full source witness and even sigma_cancel, but must be independent of r and have no additional dependence on the marked oracle entries. This independence is a hypothesis of this specific repaired candidate, not asserted for a real source-derived correlated tape or sibling capsules.

Compare two experiments:
- Sample r uniformly, c and E independently uniformly; use otherwise independent random oracles, then program com(ctx,r)=c and payload(ctx,r)=E XOR sigma_cancel. This is the real joint distribution of the stated independent-tape commitment and encryption.
- Sample the same r,c,E and public data, but leave both oracle entries unprogrammed.

In the second experiment the full input and oracle access are independent of r. A q-query coherent algorithm's probability of outputting the exact r is at most 1/N. For the standard query unitary that XORs a function value into its answer register, the difference of the two query unitaries has operator norm at most 2 on the subspace of queries to the two marked locations, and is zero on its orthogonal complement. For each baseline query state |psi_i>, averaged over r, the squared norm of its projection onto those marked locations is at most 1/N: a query basis string can name at most one r in the two disjoint domains, and the baseline state is independent of r. A telescoping hybrid using baseline prefixes and programmed suffixes bounds the L2-average Euclidean distance of the final purified states by 2q/sqrt(N), using the triangle inequality in L2. Projecting onto output r and applying the same triangle inequality yields

    Pr_real[exact r recovered] <= min(1,(2q+1)^2/N).

This is a QROM diagnostic for exact tape recovery, not a concrete SHA theorem, not an extraction theorem for arbitrary native forgery, and not a full WKEM simulator. It remains valid for independent nonuniform advice and an arbitrary coherent algorithm in the specified experiment. It does not apply if the proof views, source data, siblings or auxiliary information carry additional r-dependent correlations. In particular it is not evidence against a candidate that actually constructs those correlations. It explains why separating the tape from the variable share repairs one correctness equation but cannot make the independent tape invertible by genuine evidence.

## 3. Candidate correlation and next missing operation

A more substantive repair would need a public simulator whose fixed hidden tape r is recoverable from each distinct missing share of a qualifying w, even though Build never sees those shares. One explicit attempted interface is a per-share correction

    L_w = r XOR H_label(ctx,a3'(w))
    r = L_w XOR H_label(ctx,a3'(w)).

A fixed correction L would demand the same hash value on every qualifying share, which is not established and conflicts with independent fresh oracle values. A table of L_w is not a polynomial offline construction over unknown witnesses. A public algorithm computing L_w from the full w must keep its hidden r-dependence protected under arbitrary raw access. Merely publishing r or a seed that reconstructs r, followed by verifying the proof, is the honest-code if-check already rejected. An independently keyed evaluator left private is not serialized Build/Open. The prior private-coefficient/public-correction and mixed-label attacks therefore apply to those familiar implementations; no larger fixture or basis variant was executed.

The next target for this direction is **not** to find a more efficient proof simulator or seed expander. It is to construct a joint hash-only sampler and source-conditioned inversion algorithm, with explicit public bytes, in which a genuine w reconstructs a *common* hidden tape through a source-authenticated correlation, rather than reconstructing only a w-dependent secret share. The joint distribution must be simulated or otherwise justified on FALSE and hard-TRUE statements for arbitrary QPT access, including source coin retention and related capsules; success must imply original evidence or an independent justified break, not a volunteered representation. A new assumption promising exactly such inversion is not an independent solution. No such correlation or simulator is supplied here. The candidate is rejected before implementation; the independent-tape bound is only a diagnostic of the explicit repair and not the deliverable.

No native signature produced, original-source release, completed proof, or qualifying update. No change to R316 coverage-only interpretation, R225 slot/native endpoint scope, malicious setup/erasure, actual source admission, three independent OR branches, maturity, or network conditions. No ordinary PR comment.
