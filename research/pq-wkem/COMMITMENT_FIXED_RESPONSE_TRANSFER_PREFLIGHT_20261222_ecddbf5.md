# Commitment-fixed response transfer preflight — 2026-12-22 (nonqualifying)

## Provenance and candidate selection

Actual PR #1 start: syscoin/PVUGC, open/draft/unmerged, research/pq-wkem-validation-20260918, ecddbf59f25afffe03ddfa7b536714e5d99f6967. Read metadata, substantive discussion tail (R153/R176/R177/R225), exact head commit's filename, and ROBUST_WHOLE_CERTIFICATE_DECODING_PREFLIGHT_20261222_0e2fd20.md at that SHA (blob 95e69091a0825eeae2bebbad2da80825a077a9c4). Narrow commit searches for "special soundness", "MPC-in-head", "chameleon" returned no matches; not evidence of historical novelty. R289/R303/R327/R316 used as supplied handoff, not independently re-read this run. Destination path lookup at pinned start returned NOT_FOUND HTTP 404; subsequent PR metadata confirmed unchanged head. No external web/literature, whole PR diff, fresh Core claim, agent, native signing or source fixture.

Missing ORIGINAL operation: generate a public response-transfer capsule before any future qualifying source certificate exists, such that the holder of ANY complete authenticated ORIGINAL witness can recover the SAME frozen safe native capability, without merely running a verifier before an ungated release routine.

Mathematical change attempted: replace local garbled-label correction and geometric decoding by global commitment-fixed proof response transfer. The hope is that special soundness / reconstructibility of two compatible views can provide a common payload, while binding the entire first message prevents the incompatible-witness splice of R289. This is a different mechanism from additive trace pads and independent hash embeddings. Test whether the public response-transfer step can be instantiated jointly with the simulator before implementing any fixture.

## 1. Exact reconstruction envelope

Let R_x(w) denote the full ORIGINAL bounded challenge relation, with three independently sufficient grounds, complete source admission and claim relevance. ctx includes all statement and native endpoint bindings. No substitute relation or new source assumption is introduced.

A builder holding S (the exact frozen safe cancellation capability, encoded in m bits) samples a,b uniformly in {0,1}^m and defines d=S xor a xor b. Write s_0=a,s_1=b,s_2=d. Consider a transcript proof of the disjunction

    R_x(w) OR (NativeVerify(vk,msg,S)=1).

For the honest setup execution select the native branch and share its private input using s_0,s_1,s_2. Public inputs include ctx, x, vk, msg. The candidate proof mechanism is an MPC-in-the-head-style view commitment: each complete view V_i includes its share s_i, local randomness and messages. Commitment is

    A_i = H_commit(ctx,instance,i,frame(V_i),r_i),

with independent uniform lambda-bit salts r_i. The commitment encoding must be unambiguous, including occurrence and instance identity. Treat this as a generic envelope around any correctly instantiated three-party MPC protocol with consistent full views, not a claim to have implemented or proven a specific MPC protocol. The following obstruction requires no MPC privacy or proof soundness theorem.

Build publishes A=(A_0,A_1,A_2), a baseline response opening V_0,r_0,V_1,r_1, and the public statement and proof checking information. It may use a fixed challenge corresponding to the pair {0,1}; no claim of Fiat-Shamir soundness is made for a builder-chosen challenge. A second response for the same A opens V_1,r_1,V_2,r_2. Exact reconstruction, if both responses are compatible, is

    Open_payload = share(V_0) xor share(V_1) xor share(V_2) = S.

This is an actual common-value reconstruction equation, independent of the future witness bytes. It does not have the R289 intermediate-label splice provided the commitments bind complete original views and the same instance. However the essential response-transfer algorithm T(A,baseline,x,w) producing V_2,r_2 is not inherited from the proof system. Test candidate instantiations next; do not name an ideal T as a construction.

## 2. Try using the independent genuine source proof

A holder of w can run the honest prover on the source branch to obtain a new first message A' and valid response. If this response opens the original A_2 to any different framed view/salt than the setup's V_2,r_2, it yields a hash collision against that fixed commitment. If it opens A_2 to the identical view/salt, it has obtained the original missing committed data, including the exact missing payload share. Ordinary prover correctness says nothing about producing that specific opening. In particular a source-branch prover's freedom to choose new MPC shares does not imply freedom to change the input of an already fixed set of views.

There is also an elementary ideal-domain check on the unchanged view-commitment construction. Suppose a fixed qualifying w independent of setup salts and the commitment hash domain is supplied to the honest opener. Assume the only dependence of the entire public view on r_2 is A_2; other view messages and baseline responses do not use that salt. Even give the opener V_2 for free, ignoring that doing so discloses S. In an independent ideal random-function commitment domain, opening the *same* salted input now requires finding an independent uniform hidden salt from its hash. The standard unstructured quantum search success scale for q queries is O((q+1)^2 / 2^lambda), with the target salt sampled uniformly; a different opening is a commitment collision. This diagnostic concerns exact salt recovery in the stated independent-salt experiment, not arbitrary auxiliary information correlated with the salt, not concrete SHA, and not a generic QROM proof of the complete scheme. Honest classical PPT response transfer cannot meet every-witness correctness under these conditions unless additional correlation with the salt is added. No larger MPC fixture can repair this.

Releasing r_2 unconditionally removes the salt obstacle but not the missing share: V_2 itself is an original hidden setup view and is not generated by a generic fresh source-branch proof. Releasing V_2 unconditionally discloses S to everyone. Publishing a standard proof that some correct V_2 exists or that it is a committed view does not provide the opening.

## 3. Try changing challenges through an OR proof, rather than opening complete views directly

An ordinary OR composition of two Sigma-like protocols has public total challenge e and branch challenges e_N,e_W with

    e_N + e_W = e   (in the challenge group).

The setup knows the native branch witness, and can choose a simulated source-branch transcript at a fixed branch challenge if the underlying protocols have the required simulator. We do not assume a concrete hash-only Sigma compiler for the ORIGINAL relation.

To recover a native-branch witness by special soundness, two accepting transcripts for the SAME native first message must have DIFFERENT native branch challenges. A source prover who varies the total challenge by varying only e_W leaves e_N unchanged and supplies no such pair. If the source prover instead varies e_N, it must generate a new native-branch response to the fixed native first message. Its knowledge of the source witness does not supply that response. The source-branch proof's own special soundness could yield an original source witness but not necessarily the native capability; special soundness for an OR relation generally promises a witness for one branch, not both.

For a simple algebraic challenge-sharing rule e_N=e-e_W, making e_W a hash of the original witness does not give a response for the changed e_N. Publishing a native response for every possible e_N, even if constrained to a small challenge domain, would allow an adversary to combine two distinct native responses directly unless their accessibility is cryptographically controlled by the ORIGINAL relation. This is not an assertion that all possible nonstandard OR proofs fail; it identifies the missing operation in this attempted transformation. We must not invoke special soundness as if it were a public transcript adaptation algorithm, or automatically treat classical extraction as QPT extraction.

## 4. Proposed repair: relax first-message binding to only an invariant

Replace A_i by a commitment to a view invariant I_i rather than the whole view, hoping independent source executions can reuse the commitment whenever they reach the same public accepting output. Exact payload reconstruction then needs an additional binding property: every pair of permitted completions with the same first-message invariant must agree on the missing payload share d=S xor a xor b. Otherwise the baseline openings a,b and a source execution's third share d' reconstruct S'=a xor b xor d', not S. This is algebraic, not a hash collision: different valid source-branch executions with distinct d' can agree on an invariant that merely describes acceptance. A native confirmation check can reject S' but cannot turn it into S.

Conversely, if the invariant binds d exactly, independent genuine source proofs still have no generic procedure to generate a compatible d. A public correction table that translates arbitrary accepted d' to d can be run on fabricated d' unless the accessibility of that correction is cryptographically bound to the entire qualifying source certificate. Restoring separate per-occurrence corrections would revisit the existing splice obligation rather than remove it. Thus the proposed invariant relaxation must achieve BOTH source-witness rerandomizability and payload binding, not just one. Neither ordinary commitments nor ordinary public proof checking gives these properties.

An explicit next equation for this direction is a serialized classical-PPT public transfer mechanism, generated without a future source witness, producing a second commitment-compatible response for every ORIGINAL w while simultaneously preserving fixed native-branch extraction. It would need a joint simulator for the full public first message, baseline response, transfer data, source commitments, context, native key/message, related capsules and auxiliary information; arbitrary QPT key recovery or accepted native forgery would need to yield an actual qualifying ORIGINAL certificate or an independent justified break, without volunteered transcript/representation. The standard proof system's simulator only generates transcripts, not public response transfer to the same hidden payload-bearing first message. Replacing the commitment by a trapdoor equivocation mechanism whose trapdoor is an arbitrary qualifying original witness would simply reintroduce the missing construction unless that mechanism itself is explicitly constructed and independently proven.

## Disposition

Rejected these response-transfer instantiations at mathematical preflight, before fixture coding. No checker executed: the reconstruction and challenge equations are exact, and the independent-salt diagnostic is scoped, not a claimed proof of general impossibility. No classical-PPT end-to-end Build_inc/Open_inc, FALSE simulator, arbitrary hard-TRUE QPT reduction, same-message native forgery argument, malicious setup or multi-capsule proof. No new source claims. Preserve the original three-branch OR relation, R316 actual maturity/ancestry correction, R225 slot-global versus activation-specific native binding, one-honest N-of-N setup distinct from watcher authority, availability and timely inclusion assumptions. Keep source evidence off chain and do not add an online responder. No ordinary PR progress comment, no qualifying notification or deployment. Preservation is not progress.
