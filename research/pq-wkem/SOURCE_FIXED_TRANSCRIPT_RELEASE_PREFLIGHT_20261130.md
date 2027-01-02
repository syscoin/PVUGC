# Fixed-transcript extraction as an original-evidence release gate — 2026-11-30

Nonqualifying construction preflight; no WKEM, deployment or source-consensus claim.

## Continuity and candidate selection

Actual start 250e16df346dcb19c89d7a05cf6d63887588867d on syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918. Read metadata, relevant substantive discussion including R225, latest commit metadata and exact SOURCE_PAIRED_TREE_RELEASE_PREFLIGHT_20261130.md (blob c2f520d5443daa81fc92c24f267ac62c52239f2c). No external literature, other repository, source-rule change or entire PR diff. Destination absent (404); head rechecked unchanged. No checker, agent or native-signature test invoked.

Missing operation: before unknown evidence exists, Build_inc(x_W,sigma_cancel) must serialize a public object such that EVERY original certificate for any of the three independent challenge grounds releases the same safe capability, with full-public FALSE/hard-TRUE security. Preserve R225 endpoint scope and R316 correction; no weaker relation. Use K as a diagnostic uniform key, not an assumption about signature entropy.

Mathematical change from the paired-tree correction equations and R289 splicing: try a fixed first-message proof transcript with a public extractor acting on two complete transcripts. No reusable gate labels or root-to-root corrections. Source evidence would generate a second response, and an explicit special-soundness extractor would recover the setup preimage. This is not a degree/basis variant. A proof that simply verifies a witness or extracts the source witness is insufficient. The new required operation is a source-conditioned transfer of a second response for a FIXED commitment in a different relation, not a fresh proof of the source relation. Examine this equation before implementing any proof machinery.

## 1. Concrete transcript interface

Let R_X(x,w) be full original acceptance including scope/maturity/authentication. Let R_K(y,k) assert H(domain || context || k)=y, k in {0,1}^lambda. Build knows uniformly sampled k and sets y accordingly; mask sigma_cancel using an independently domain-separated KDF(k,context). This is diagnostic: the actual VK/message and sibling capsules would enter the joint experiment. Give each relation a hypothetical classical-PPT three-move proof with challenge in G={0,1}^t and deterministic verification V_i(a_i,e_i,z_i); require a public straight-line special-soundness extractor E_i from two valid responses with equal a_i and distinct e_i. For this section assume the proof has this property, even for adversarially chosen first messages. No construction of these protocols is being claimed; in particular a Fiat-Shamir transform or quantum rewinding theorem is not presumed.

A candidate Build samples a real first message a_K for R_K, and a simulated accepting transcript (a_X,e_X,z_X) for R_X, possibly even on false x. Publish the complete fixed commitments, one accepting pair of responses for total challenge e=e_X XOR e_K, and the encrypted capability. This is the standard XOR OR-proof pattern, with all data public. Build can choose its fixed challenge because this is a capsule, not a verifier's fresh soundness test.

Proposed Open: use w to answer a different fixed total challenge e' (or H(context,w) with an explicit nonzero difference from e), keeping both first messages. Extract a preimage using E_K on the old and new K responses. Any preimage k' must be checked for equality to the setup k in the ideal hash model up to a second-preimage event, or KDF recovery must otherwise be proven. Ordinary proof acceptance alone doesn't release any ciphertext key.

## 2. Attempt to transfer the challenge across the OR branches

For an accepting second transcript, the XOR equation is

    Delta = e' XOR e = Delta_X XOR Delta_K,
    Delta_i = e_i' XOR e_i.

The desired extraction requires Delta_K != 0. The source prover's ordinary operation, even if it had the ability to answer a fresh challenge at the fixed a_X, changes e_X while keeping the K transcript fixed. Setting e_X'=e_X XOR Delta and e_K'=e_K is sufficient. The OR verifier accepts if the new X response is valid. E_X extracts w, while E_K has identical challenge and response and cannot extract k. A challenge depending on the full source evidence changes Delta, not this decomposition. If the commitments are not held fixed, special soundness has no applicable premise.

There is an even earlier problem: a_X came from a simulator without the future w. A generic special-soundness protocol gives no algorithm that takes w and a simulator-chosen a_X and answers a new challenge for that same a_X. Ordinary witness knowledge only allows fresh prover randomness and a fresh first message. Granting this stronger fixed-first-message answering ability to the source branch *still* leaves Delta_K=0. Thus fixing that source transcript alone cannot close the intended gate.

Try enforcing e_X'=e_X and e_K'=e_K XOR Delta. The original source response can now be replayed verbatim by anyone, including on a false x where it was simulated. Open still needs a new valid z_K' for exactly a_K. If instead require both challenges to change, the source certificate may support a new X response, but no operation for z_K' has been supplied. There is no algebraic linkage between the two local proof response functions. Supplying a public program that computes z_K' from w is the missing operation, since E_K immediately decodes its output. This is a correctness failure, not an assertion that OR proof security is broken.

## 3. Attempt to couple the responses rather than their challenges

To avoid the above branch steering, consider publishing a joint commitment a and checking a single response z with V(a,e,z). Build has witness k and first response z_0, and Open has w only. Define a stronger public extractor E(a,e_0,z_0,e_1,z_1) that must return k, not just a witness for R_X OR R_K. Desired concrete operation:

    (a,z_0) <- FirstAndAnswer(x,y,k,e_0;r)
    z_1 <- Transfer(x,y,a,e_0,z_0,e_1,w)
    V(a,e_1,z_1)=1
    E(a,e_0,z_0,e_1,z_1)=k

for every qualifying original w. Set e_1 to one fixed distinct challenge to avoid making a proof depend on a witness hash or a challenge collision. With this choice, the transfer no longer needs challenge steering; it needs a fixed-commitment response transformation between two different witnesses to two different relations. It would provide the desired release in one call to Transfer plus E. The strong extractor is not a consequence of ordinary special soundness for the OR relation. Requiring it to return the K preimage for all double transcripts effectively makes the committed response relation a K-proof. A generic OR proof only guarantees some witness; choosing an extractor that outputs k requires an independent proof of this stronger property.

Try constructing a joint a via hash commitments to two source-independent MPC-in-head views with a shared secret k and future source-input wires. A concrete commitment H(salt || view) binds the serialized view. Changing the view after receiving unknown w requires an opening of the same commitment to a different view (binding failure), unless the first message committed only to preprocessing and not the future-input-dependent transcript. In the latter case the new input-dependent response is uncommitted; a public rule that produces the K-specific response from those wires must itself be constructed and shown to preserve the extractor property. Making the salt public permits verifying an opening, not obtaining a new one. Committing only to a program computing the view doesn't implement the hidden execution of that program. Do not invoke a chameleon commitment with source-witness trapdoor unless actual hash-only Build can derive that trapdoor relation for every unknown source witness; an interface assuming such a trapdoor would simply relocate the release. No new source secret, online prover, or private evaluator introduced.

The closest prior R289/R303 label-splicing regression would apply again if one implemented Transfer by independently available wire labels; reject that implementation at selection. The proposed whole-transcript operation instead fails before that implementation: the fixed-commitment cross-relation response has no algorithm. No fixtures or parameter sweep warranted.

## 4. Simulator and precise handoff

A simulator for one OR-proof transcript is not a simulator for the public capsule: it must jointly generate the fixed first messages, all related public responses/commitments, encrypted capability, native context/VK and correlated auxiliary views, while supporting the public Transfer interface. The ordinary zero-knowledge property of an interactive proof makes no assertion about this distribution, and special soundness acts only on an already obtained pair, not on an arbitrary QPT successful native forger. Even if k were recovered from a pair, arbitrary recovery of the masked signature without producing a pair would still require a reduction or separate KDF/native argument with correct auxiliary dependence and malicious setup. No classical rewinding is promoted to quantum extraction. No proof of concrete SHA security or oracle-relative impossibility is asserted.

Next candidate should specify a real hash-only cross-relation transfer equation that binds a single public commitment to future original evidence without either allowing public branch steering or requiring commitment equivocation. If a public first-message compiler can give a second response on every original witness with a *public, K-specific* straight-line extraction identity, this would instantiate the needed release path; the compiler and simulator, not the identity, are the hard missing parts. Do not iterate by changing XOR challenge groups, repetition counts, proof transcript hash domains, or using a proof that extracts only the source witness. No actual Transfer or Build/Open implemented, no full-public security result, no notification or ordinary PR comment.
