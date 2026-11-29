# Original-source OR-proof extraction preflight — 2026-11-29

Nonqualifying static construction/repair iteration; not a completed WKEM.

## Selection and provenance

Read actual syscoin/PVUGC PR #1 metadata: open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, starting SHA d8603b27be0d32b8c396dc04b4a463bbb0045a37. Read recent substantive discussion (R153, R176, R177, R225), latest commit filename and its exact SOURCE_SUPPORT_TRANSPORT_PREFLIGHT_20261129.md, blob 4df19a2984949ef81f48927bf93f8098a6a1e8cc. Rechecked unchanged head and absence of this new path (404). Static derivation only; no web, external literature, other repository, new Core facts, executed cryptographic tests, or subagents.

Missing operation: offline classical-PPT Build(x,sigma_cancel) and public Open(C,w) giving the same precommitted native cancellation capability for every qualifying ORIGINAL w, with security for arbitrary QPT public-view recovery. The original verifier V remains unchanged, including all three OR grounds, relevance, actual source admission and maturity. No new canonical witness or source issuer.

Mathematical change relative to point transport and split-mask label/correction proposals: attempt to use proof-of-knowledge special soundness, rather than point programming, garbled labels or private polynomial coefficients, to transport an arbitrary original witness into a second accepting transcript whose extraction recovers the precommitted native signature. This would use global verifier soundness rather than trying to authenticate independent local openings. Test the extraction direction and joint public-view simulator first. No implementation if those interfaces fail.

## 1. Candidate transcript capsule

Write N(P,M,s)=VerifyNative(P,M,s), and S(x,w)=V(x,w). Use one public statement y=(ctx,P,M,x) with unambiguous binding to the claim and native endpoint. Suppose there exist public-coin, special-sound proof protocols for the two NP relations, with first message a_i, challenge e_i, response z_i. For clarity grant two-transcript extraction and an additive common challenge group E. These are generous diagnostic grants, not claims of a particular efficient hash-only PQ proof system; protocols requiring more accepting transcripts have the same witness-selection issue.

Attempted Build:
1. Use sigma_cancel as the native witness and simulate the source branch.
2. Form an OR transcript with e_N+e_S=e, both branches accepting. Obtain e from public context and first messages (grant Fiat-Shamir or an externally fixed public challenge for the diagnostic).
3. Publish the transcript and any independently sampled public hash parameters as the capsule.
Attempted Open: given any genuine w, use it to obtain a second accepting transcript for the same pair of first messages, then apply the OR extractor to recover sigma_cancel.

Unlike a garbled table, this capsule contains globally checked proofs. But global proof validity does not control which witness special soundness extracts, and proof soundness is not extraction of a preexisting secret from a single public transcript.

## 2. Exact extraction-direction defect

For two valid OR transcripts with the same a_N,a_S and distinct total challenges e,e', one has

    (e_N'-e_N) + (e_S'-e_S) = e'-e != 0.

At least one component changes. If only e_S changes, the complete native transcript (a_N,e_N,z_N) may be identical. The special-soundness promise then supplies a source witness, not a native witness. Indeed the formal challenge assignment

    e_N'=e_N, e_S'=e_S+(e'-e), z_N'=z_N

satisfies the challenge split. Grant even that w lets the opener answer the changed source challenge for the already published a_S. That grant itself is not automatic for a simulated first message, but it still only yields the changed source branch. This is the direction opposite to the desired operation.

Repair A: force e_N to differ between the two accepting transcripts (or use a vector challenge requiring both components to change). Now the opener must produce a valid z_N' at the same a_N for the new e_N', without knowing the native witness. The ordinary source proof protocol, even with a genuine source witness, provides no response for the separate native protocol. A requirement that both branches answer a shared challenge is an AND verification relation, not a method of computing the missing response. Publishing sufficiently many native responses at setup makes the native extraction public before any original witness exists.

Repair B: precompute the alternate native response and encrypt/mask it so any genuine w recovers it. This is a new formulation of the missing release itself. The required pad must be available to Build without w and to Open with every w, and not to unauthorized QPT users of the full capsule. Hashing the public transcript or a chosen challenge value does not hide the response; hashing full w requires Build to know its pad or an independently constructed multi-witness correlation. A hidden response evaluator is not an executable public algorithm. No point-family coverage is assumed.

The argument concerns the actual algebra of the attempted OR extraction, not a claim that all proof systems or all combinations of transcripts necessarily fail. The existence of a different extraction procedure that recovers a preexisting signature from one native transcript plus w would be a new operation requiring construction and proof.

## 3. Joint simulator test: ordinary WI actually contradicts the intended opening in this family

Consider the more precise subclass in which the native-witness proof transcript is the only signature-dependent part of C. All other parameters, including ctx, are generated without the native signature and can be sampled for a supplied honestly generated native public key. Assume the entire capsule distribution produced using the native witness is computationally witness indistinguishable (WI) from that produced using the original source witness, for the same y, including auxiliary knowledge of w and the public parameters. QPT WI would suffice; no classical extraction theorem is being lifted to quantum adversaries.

Take a qualifying original witness w fixed independently of a fresh native keypair, with admissible public context binding the fresh public key and message. Let D_N be Build using the actual native signature and D_S the otherwise identical public capsule sampler using w as the OR witness, without any signature oracle query on M. This is a conditional subclass: if the actual context or setup cannot be sampled without the native signature, that correlation is outside the argument and must be analyzed separately.

If Open(D_N,w) returns the precommitted signature with probability >=1-epsilon, the efficient distinguisher

    T(C;w) = VerifyNative(P,M,Open(C,w))

accepts D_N with that probability. Consequently WI of the complete view implies acceptance on D_S with probability >=1-epsilon-negl. Given a fresh native unforgeability challenge P, sample the independent original instance and w, form y, generate D_S without signing M, run Open, and output its verified signature. This breaks native fresh-message unforgeability. In this particular game there is no signature on M given to the reduction, so ordinary fresh-message EUF suffices; it says nothing about the same-message bridge game. The reduction is straight-line, uses classical honest algorithms, and does not extract an adversary's representation or query log. It assumes efficient source sampling with the stated independence, or an independently fixed true instance/w available as advice. It is not a claim that every bridge context has that independence, nor a contradiction for an arbitrary non-WI encoding.

A related exact-capability diagnostic does not require native EUF: if two distinct valid native signatures s0,s1 can be used with the same y and otherwise identically generated capsule parameters, and the complete capsule is WI between those two witnesses even given w,s0,s1, then the test Open(C,w)==s0 distinguishes with advantage >=1-2epsilon by exact-correctness. This is conditional on the signatures being distinct and the same statement/parameters being available. It need not apply to a uniquely defined native signature or a context explicitly committing to its bytes. It illustrates why ordinary witness indistinguishability of all secret-dependent data is too strong for the intended witness-conditioned release.

In particular, merely proving that the transcript is zero knowledge or witness indistinguishable cannot be the full-public WKEM proof. If its simulator can produce the entire capsule from the original witness without knowing a native signature, that simulator is itself a native forgery algorithm under the independent-key conditions above. Conversely, a simulator for FALSE/hard-TRUE instances need not be able to simulate for a party with a qualifying original witness, so the required release is not ruled out by this conditional incompatibility.

## 4. Constructive handoff

The precise missing operation for this new family is a signature-dependent native response encoding with **asymmetric** simulation: (i) on every valid original w it produces the needed alternative native response at the *same* first message, with extraction of the same precommitted capability; (ii) without a qualifying witness, the joint public transcript, response encoding, native checking key, source data and siblings are simulatable or otherwise proven secure against arbitrary QPT recovery/forgery. The alternate response must not be separately public. Neither OR soundness nor ordinary proof WI gives such a cross-relation response transform. A proof that extracts the disjunction, or merely an OR witness, is insufficient because the extractor may return exactly the source witness already given to Open.

A future candidate could specify a joint first-message generator with an actual hash-only cross-relation response equation rather than two independent first messages. Before implementation it must demonstrate that source witnesses enable the native response without exposing it through the serialized first-message data alone; its simulator cannot simply reuse the ordinary OR proof WI hybrid described above. It must also handle signature/context correlations, selective openings, malicious setup, arbitrary QPT recovery and native same-message forgery separately. This handoff is a research target, not an assumption that the cross-relation response primitive exists. Do not repeat ordinary OR composition or increase the number of challenges/rounds unless the cross-relation response mechanism changes.

No original-source Build/Open, actual native signature, qualifying security theorem, or deployed source claim. No changes to R316 coverage-only correction, R225 slot/native binding, source maturity, setup/erasure, or graph scope. No ordinary PR comment.
