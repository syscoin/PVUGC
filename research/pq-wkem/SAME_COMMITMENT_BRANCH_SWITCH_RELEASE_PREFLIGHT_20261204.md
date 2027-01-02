# Same-commitment branch switching as an ORIGINAL release carrier — preflight (2026-12-04)

NONQUALIFYING. No original-source Build/Open or full-public QPT security proof. No ordinary PR comment.

## Provenance and candidate selection

Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start and pre-write head ba935346a6df75321d726a64070c5f608d390cc3. Read actual metadata and four last returned substantive comments (through R225), exact head CERTIFICATE_SALTED_ONE_WAY_REKEY_PREFLIGHT_20261204.md (blob 9044529915241ea8a27d4ff483478f10b740e406), and exact-version MPC_PREPROCESSING_TRANSCRIPT_BOUND_RELEASE_20261204.md (blob 3ec71d7d362cd69c9018c3e3f73f066149cb3bb0). Narrow commit searches for "special soundness", "OR sigma", "transcript extraction", "two transcript" returned no results; not proof of novelty across archive. Destination lookup at the reread head returned NOT_FOUND/404. No Core reads, external literature, or new consensus claims.

Missing operation: witness-independent serialized classical-PPT Build(x,S), public Open(C,w)=S for EVERY qualifying ORIGINAL source witness w, for the SAME frozen safe native cancellation capability S, with original authentication cryptographically controlling recovery. V_x denotes the actual bounded verifier only; no substitution of a simpler relation. All three independently sufficient OR grounds remain required. S is the actual precommitted native signature bytes or a mask protecting those bytes, not a freshly selected witness-specific signature.

Mathematical change: abandon reusable input and gate labels altogether. Use a single binding first message of a public-coin proof and attempt to convert an original-source proof response into a second accepting response of a native-secret proof with the SAME first message. Extract the fixed S from those two transcripts. This would avoid R289 local-label switching by requiring full same-commitment responses, not by digest refresh or transporting labels as in the immediately preceding runs. The exact operation to test is cross-branch response conversion, not ordinary proof verification. The candidate is rejected if only the source witness is extractable or if the native response is publicly available without an original certificate.

## Candidate: OR transcript branch switch

Let R_W(x,w)=V_x(w). Let R_S(y,s) check a fixed secret commitment to the native capability (e.g. y includes H("cap",ctx,S), and verification of the fixed cancellation signature against VK/message). ctx injectively binds the claim, outpoints, baseline/source anchors, window, amount, burn/recipient, LC depth, deadline/reset, replay status, capsule ID and frozen message/VK. A proof of the native relation must extract a preimage matching the fixed commitment, not merely any different accepted signature. Native security and hash binding must later be argued jointly; not granted by this diagnostic.

Provisionally grant classical three-message special-sound protocols for both relations, with challenge group G, verifier P_i(a_i,e_i,z_i), simulator for a specified challenge, and extraction from two accepting transcripts sharing a_i but with distinct challenges. This is a deliberately favorable algebraic test; no hash-only implementation of the whole original verifier or QPT proof extraction is assumed. For protocols with more complex challenge covers the same question applies to the complete extractor's required opening set. No lattice or group-based cryptographic primitive is used.

Build knows S, not a future w:
1. Simulate the source branch at chosen e_W0, obtaining (a_W,e_W0,z_W0).
2. Generate a genuine native-secret proof first message a_S with private prover randomness.
3. Fix a public overall challenge e (e.g. a domain-separated hash of ctx, both first messages, and both statements). Complete the native transcript at e_S0=e-e_W0.
4. Publish C=(x,y,ctx,a_W,a_S,e,e_W0,z_W0,e_S0,z_S0).

Each OR proof must satisfy e_W+e_S=e and both branch checks. This is only a candidate skeleton for release, not an already secure OR proof in a concrete FS model.

Grant a strong public algorithm A(C,w) that produces a second valid source response z_W1 for the SAME a_W and e_W1 != e_W0 for every qualifying original w. Even granting A, the native challenge required is

    e_S1 = e - e_W1 != e_S0.

If one obtains z_S1 with P_S(a_S,e_S1,z_S1)=1, the extractor Ext_S((e_S0,z_S0),(e_S1,z_S1)) can recover S (up to the fixed commitment's binding and the stipulated extraction property). The decisive missing equation is

    Convert(C,e_W1,z_W1) -> z_S1,
    P_W(a_W,e_W1,z_W1)=1,
    P_S(a_S,e-e_W1,z_S1)=1.

This Convert must have actual serialized hash-only Build/Open algorithms and a joint simulator. It cannot be an ideal oracle returning a native response after checking the source response.

If we instead keep the native transcript unchanged and change the overall challenge to e'=e_W1+e_S0, two accepting source transcripts reveal a source witness by Ext_W, and the native transcript appears only once. There is no second native response to extract from. In FS the overall challenge is not freely adjustable for a fixed hash input anyway. This is an algebraic separation of the two branches, not a security claim about arbitrary OR proofs.

Prepublishing a second valid native response with a different native challenge exposes S even if the source statement is FALSE. Hiding the response behind an honest-code check of P_W also exposes S, as the public serialized bytes contain the response. Encrypting it using a source-transcript-derived key requires Build to generate a matching decryption correlation for all future source responses; special soundness by itself supplies none.

There is a separate obstacle even to A: ordinary specified-challenge simulation need not produce a first message that an arbitrary future witness can answer at another challenge. If Build can produce both accepting source responses by simulation alone with the same first message, Ext_W already produces a source witness (contradiction for FALSE in the ideal perfectly sound case; a source-finding algorithm for hard-TRUE). This says nothing against schemes with genuinely special witness-independent commitments or instance-dependent response conversion; those would need actual construction.

## Attempted repair: commitment-level witness equivocation

To avoid requiring ordinary native prover randomness online, try giving the source witness a trapdoor to complete an extractor opening set. This is a different interface from public mask refresh: the first-message commitments never move.

For a concrete hash-only opening-set carrier, split S into three L-bit XOR shares s_1,s_2,s_3. Build chooses s_1,s_2 independently uniform, s_3=S xor s_1 xor s_2; independent salts r_i. Publish c_i=H("fixed-view",ctx,i,s_i,r_i) and the first two openings. (In a real MPC-in-head proof a view contains more data and must pass computation checks; this simplified carrier isolates the binding operation only.) A second opening set must supply the third fixed share to reconstruct S. For this proposed repair, define the public alternate-opening verifier to accept either a conventional preimage of c_i or a qualifying full original witness:
 
    VerifyAlt(c_i,s,r,w) = [H("fixed-view",ctx,i,s,r)=c_i] OR V_x(w).

This actually allows every original witness to open any commitment without knowing its normal opening. However, it does not disclose the hidden value. In particular, for any qualifying w, VerifyAlt(c_3,t,0,w)=1 for every t. The extractor that XORs the three supplied shares gives s_1 xor s_2 xor t, not necessarily S. For example t=0 and t=1 (distinct L-bit values) produce distinct outputs while both opening sets pass the alternate rule. If a native signature check rejects wrong results, that is useful detection, not recovery. This explicitly breaks the same-capability completeness requirement; ordinary binding has been weakened by a verifier-only condition. No hash collision is needed. This is not an attack on the original native proof or the original bridge.

Repair the alternate rule by requiring the actual fixed-view preimage as well as the original proof. The source proof can certify w but does not compute (s_3,r_3). More generally a commitment scheme with source-witness equivocation must supply an opening which carries the *actual* missing native response or allows an explicit extraction map to it. Equivocation alone is not such a map.

Independent-randomness diagnostic: even give an honest source opener s_3 and all other setup data except the independent uniform lambda-bit r_3, with the only r_3-dependent public value being c_3. In a classical random-oracle idealization, conditioned on all independent auxiliary data, the exact hidden salt is a uniform marked location in the 2^lambda possible inputs for that known share. A q-query algorithm's probability of touching that location is at most q/2^lambda, and outputting the exact salt without querying it adds at most 1/2^lambda (deferred random sampling). This bound concerns exact salt recovery only, not arbitrary alternative preimages; it is a deliberately favorable diagnostic and NOT a concrete-SHA theorem, QPT extraction theorem, nor a security proof of the proposed capsule. If w was selected adaptively using the commitment or has salt-dependent auxiliary correlations, the stated independence must be revisited. To make the honest Open efficient in the intended original setting, some additional setup data must correlate the hidden response to the real source evidence. Publishing the salt (or the native second response) outright does not achieve the intended gate. This identifies why the fixed commitment alone cannot be the source-release mechanism; it is not an impossibility claim for all computational encodings.

A potentially different candidate would construct a hash-only commitment/opening system with a *cross-relation extraction* property: the combination of one fixed native transcript and a publicly computed response from any qualifying original w yields the same native capability, while no public data supplies that response without the original witness. To be useful this must come with an explicit response conversion (not a new primitive that simply assumes the desired release), and the extractor must account for arbitrary accepted native forgery, not just an adversary voluntarily supplying two transcripts. This run did not obtain that conversion. The simple OR composition and alternate-opening repair above do not instantiate it.

## Security and handoff

Do not spend another run changing FS hash domains, challenge width, number of views, share field, commitment salt length, or number of repetitions of this candidate. Branch separation is exact; the alternate-opening acceptance rule gives arbitrary wrong native shares. The next selection must identify a real cryptographic correlation between a fixed native response and future ORIGINAL evidence, without assuming a witness-dependent trapdoor at setup or a public secret evaluator. A separate proof checker is insufficient.

No executed checker: the branch equations and alternate-opening counterexample are direct symbolic identities; no test count, timing, agent, or hash evaluation claimed. No generic impossibility, no full-public FALSE/hard-TRUE reduction, no QPT arbitrary recovery/forgery extractor, no native same-message security, no joint auxiliary/sibling-capsule or retained-source-coins simulator, no malicious pre-funding setup proof. The favorable transcript abstraction and classical random-oracle diagnostic are explicitly conditional. No new source claim or correction of a prior accepted security claim. Preserve R316 coverage-only and R225 explicit slot-global veto versus native activation binding; no new quorum, online issuer, deployment claim, or weakening of original relation/maturity. Notification gate not met.

Research-only unique path, head reread; contents create lacks an expected-head lease. No overwrite or force push. No ordinary PR comment.
