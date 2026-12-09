# Fixed-transcript witness switching: disjunctive proof / committed-view release — 2026-12-09

NONQUALIFYING static construction/repair iteration. No ordinary PR comment.

## Scope, selection, provenance

Actual syscoin/PVUGC PR #1, open/draft/unmerged, same-repo research/pq-wkem-validation-20260918, start 923a4904c8a8a70d0645c4a2235f8a0eb5ee8080. Read metadata, recent substantive discussion through R225, exact head note SOURCE_PAIRED_PREFIX_FSS_PREFLIGHT_20261209_e887992.md (blob 96b1c40e257c774c88e0c806f5af2ffc1ce4c468). Narrow commit-message searches for "special soundness", "MPC-in-the-head", "resettable", "equivocal commitment" returned no entries; not evidence these approaches are absent from older work. Re-read head and checked exact new path (404 NOT_FOUND).

Missing operation: witness-independent classical PPT Build(x,S) and public Open(C,w)=S on every qualifying ORIGINAL certificate of the unchanged three-ground disjunction R_x(w), with full-public FALSE and hard-TRUE security and native message binding. S here denotes an independent random masking key for one fixed native cancellation contribution, not a new source fact or native signature.

Mathematical change from R289/R327 and the preceding paired-prefix attempt: replace independent per-wire labels/private coefficients/prefix states by *one globally fixed first proof message*, and try to exploit special soundness of a hash-committed proof. All accepted response transcripts must use the same commitment. Thus the intended recovery is a reset extractor on globally bound views, not splice of independent labels. Test whether possession of an original witness enables the alternate response that extracts the setup's independent secret, as opposed to merely proving R_x. The following exact challenge-split and fixed-view analyses reject the concrete construction before fixture implementation. No general NP or source-specific impossibility claim.

## 1. Candidate: fixed disjunctive transcript

Suppose there are classical three-move public-coin proofs P_R and P_K, with bit challenge, accepting transcript (a,c,z), honest-verifier simulation for a chosen challenge, and two-transcript special soundness. These are ideal proof properties for the algebra below; no QPT proof or instantiated source proof is assumed. P_R proves R_x(w)=1. P_K proves knowledge of a preimage S of a domain-separated commitment Y=H(ctx,S). Choose S uniformly; encrypt fixed contribution sigma via KDF(ctx,S). Both branches and all proof commitments are domain-separated by capsule context. Form the ordinary disjunctive proof with local challenges c_R xor c_K = c.

Concrete proposed Build (as far as the proof interface goes):
1. Fix global challenge c=0, choose uniform c_R, and simulate a_R,z_R for c_R.
2. Generate a_K honestly with S, and respond z_K to c_K=c_R.
3. Publish a_R,a_K,c_R,c_K,z_R,z_K,Y,context and the capability mask. Erase S and private prover randomness.
4. Open would generate a second accepted transcript with exactly the same a_R,a_K and global c'=1, given original witness w. Run the special-soundness extractor on the K transcripts to recover S, then unmask.

This is not an implemented WKEM: Step 4 is an explicit missing algorithm. Note that Y could have multiple preimages; ordinary special soundness yields a valid preimage, not necessarily the particular key used by Build. Even if the correct key is uniquely bound by an ideal commitment (or collisions ruled out for the examined executions), the following obstruction remains.

For bit challenges, c'=1 imposes

    (c_R' xor c_R) xor (c_K' xor c_K) = 1.

There are exactly two cases, independent of the proof implementation:

    delta_R delta_K   result of special soundness
       1       0      source witness; no K extractor input
       0       1      K preimage; no source extractor input

The first case is the only natural witness-switch operation in which the K branch response can simply be reused. Even granting the ability to answer the alternate R challenge for the simulator's fixed first message, this case does not yield S. The second case requires the very response that a prover holding w but not S has no ordinary proof algorithm to compute. The unchanged R response can be reused *without* w; all dependence on w would have to be introduced in the missing K response generator. Thus standard OR-proof special soundness plus simulation supplies neither the same-capability release nor its simulator. Soundness of P_K does not make the required response publicly computable.

For a larger challenge group, both local challenges may change, but extracting S still needs a second accepted K response to a different local challenge on a_K. This is not achieved by expanding the challenge alphabet, repeating the proof or requiring a fresh Fiat–Shamir proof. A fresh first message also invalidates the special-soundness premise. Requiring K's relation to accept either S or w merely changes the extractor's guaranteed output to a witness of that disjunction, which need not be S.

## 2. Repair attempt: one global commitment to a combined MPC execution

Instead of splitting the challenges, combine R_x(w) OR H(ctx,S)=Y inside one Boolean relation, with private selector b. Build uses b=K, S and dummy source input. In a three-view MPC-in-the-head style construction, sample the complete execution V_0,V_1,V_2; bind the exact serialized salted views by D_i=H("view",ctx,i,r_i,V_i); publish a response revealing two views for a chosen challenge. This is a classical PPT setup for a polynomial circuit if the assumed MPC proof system exists. A second distinct challenge revealing a different pair of views would let the extractor reconstruct the input of the committed execution. The hoped-for repair is that w enables generating the missing view, thereby recovering S from that *same* execution.

Fix all three commitments. Under binding for the salted view encoding, any two valid openings of a particular D_i must reveal the identical serialized (r_i,V_i), except for a hash binding break. Thus a second response that actually opens a different pair exposes the missing original committed view; it does not permit switching the secret-branch execution to a new execution using w. A different correct execution on the source branch must differ in at least one committed view whenever the complete view reconstruction determines the selector. Giving the two-view opening algorithm an original witness does not grant the missing randomness of the original committed execution. If opening commitments is replaced by publishing a fresh commitment for a modified view, the reconstructed transcript is no longer tied to the first message; the assumed extractor cannot be invoked. If a public correction is published that computes the missing original view using w, then that correction is precisely the missing cryptographic source-dependent release operation, not a feature of standard MPC-in-the-head.

A minimal algebraic check of the missing input-share equation (not a claim about all actual MPC views): choose independent uniform lambda-bit S,A,B, and set T=S xor A xor B. Publish A,B and a salted digest D=H("share",ctx,r,T) with independent uniform salt r. If a second response opens T, reconstruction S=A xor B xor T is exact. For a fixed x,w independent of these fresh variables, conditioning on w leaves (A,B,T,r) distributed exactly as without w. This follows from the bijection (S,A,B)->(T,A,B). A simulator knowing only x,w can sample this distribution, but cannot sample a public mask for a specified hidden S and simultaneously provide the missing opening. This minimal experiment is only to identify the equation an actual committed-view correction must implement; it is not a security theorem for a full transcript, native VK or concrete SHA. No tests were run.

A tempting repair is to make the commitment equivocal using the original witness, then to open a different source-branch execution under the same commitments. Even assuming such an original-witness trapdoor commitment (not supplied by ordinary hashes), extraction from two *different* executions is not justified by the proof of reconstruction for one execution. Need a joint extractor that returns the original setup S despite this change; not just a consistent source witness or arbitrary preimage. Relaxing binding alone therefore does not solve both requirements.

## 3. Joint proof obligation and next equation

For the reset family the precise missing sampler/evaluator is a coupled first-message distribution J(x,Y,S;r) and an alternate-response map Alt(J,w) satisfying, simultaneously:

* Build samples J in classical PPT without any original witness, and a known K-side response is part of J.
* For every R_x(w)=1, Alt returns a valid response under the very same K-side first message and a different K-side challenge, with extraction yielding the actual masking key S.
* Neither simulation of source transcripts nor reusing public responses supplies an alternate K-side response absent qualifying evidence.
* A joint full-public QPT reduction includes checking key, native signature correlation, context, related capsules, selective openings and malicious source retention; it cannot rely on asking the adversary to provide a second transcript or on classical rewinding. Arbitrary raw capability recovery must be covered, not merely attacks that call Alt.

These equations are not instantiated by ordinary hash commitments, OR proofs, or proof-system zero knowledge. They require an independently constructed correlation between future original witness and setup secret, plus the simulator. Do not implement repeated challenges, larger proof circuits or a proof-only demo in lieu of this correlation. The specific fixed-message reset method fails before coding; other non-reset methods not ruled out. No source-rule change, no Core reads or claims, no QROM/concrete hash theorem, no native signature, no completed Build/Open or simulator, no external research or agents. Preserve all three original OR grounds, R316 coverage-only correction, R225 native slot binding, malicious setup and endpoint requirements. No notification.
