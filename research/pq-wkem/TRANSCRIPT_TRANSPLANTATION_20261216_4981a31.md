# Transcript transplantation through a binding cut-and-choose proof
Date: 2026-12-16. Base: 4981a316c341d1b4ada367457766bdaa0c7d6226. Nonqualifying research attempt, not a release construction.

## Continuity and selection
Read actual open, draft, unmerged PVUGC #1 metadata (head on research/pq-wkem-validation-20260918), recent substantive discussion including R225, latest head's NATIVE_HASH_STEP_ALIGNMENT_20261216_18e1006.md (blob 7eb984b51e9910ac07a58e0b5f7737c3b22a5d4b), and R327 note blob ab7602bfc54403bf68294034557206f62d69a5dc. Targeted commit search for "MPC-in-head" returned no matches; this does not prove the route was never examined. No Core source claims changed. No web or literature used.

Missing operation: generate the second *compatible opening of a setup-generated accepting proof transcript* from arbitrary qualifying original source evidence, so extraction reconstructs the setup's frozen native capability rather than the challenge witness. This is a different attempted transport from additive invalid-trace masks and independent intermediate gate labels. The mathematical change is commitment to ENTIRE MPC views (including input shares, messages, branch and random tapes), with a common commitment vector for all challenge responses. This rules out R289-style partial label switching as a way to obtain accepted *inconsistent* views, subject to commitment binding. No low-degree polynomial evaluator is used, and no source hash equality to a native endpoint is presumed. The issue is whether binding is compatible with source-driven completion at all.

## Exact candidate
Let R(x,w) be the full three-branch ORIGINAL source relation, unchanged. Let V(vk,m,s) be the native cancellation verification predicate, with the frozen transaction/context. Encode the following OR relation in a deterministic Boolean circuit:
    P(x,vk,m; b,z) = ((b=0) AND R(x,z)) OR ((b=1) AND V(vk,m,z)).
Use padding and type tags for the two witness types. At honest setup know s=S, the exact frozen signature. In a favorable MPC-in-head cut-and-choose abstraction, share the witness (b=1,z=S) among three virtual parties, run a correct MPC evaluation of P, and commit to the entire local views v_0,v_1,v_2 using independently sampled lambda-bit salts r_i:
    c_i = H(Encode("view", statement_id, i, v_i, r_i)).
The encoding is injective; statement_id binds x,vk,m and the capsule/context, not just the OR circuit. This is an analysis of a cut-and-choose proof *template*, not a claim to have instantiated an MPC protocol, simulation or native signing implementation. Grant that a pair of valid complementary responses for the SAME c_i reveals the actual committed input shares. For concreteness let challenge 0 request views {0,1} and challenge 1 request {1,2}. Require a single consistent opening of view 1. This suffices to reconstruct all three views if both responses exist. The exact reconstruction of S from the three input shares is the XOR of those shares, not an inference from P=1.

Build attempt:
1. Generate S and the committed accepting MPC transcript as above.
2. Publish statement, native verification data, c_0,c_1,c_2 and valid response A_0=((v_0,r_0),(v_1,r_1)); withhold (v_2,r_2).
3. Publish a transport object U which is supposed to enable a qualifying original witness w to complete A_1.

Open attempt:
1. Using w and public C, obtain A_1 from U.
2. Verify both responses against the SAME commitment vector and their prescribed transcript checks.
3. Extract the committed b,z from the input shares. For the honest committed branch b=1, the result z is the same S for every compatible response, because opening binding fixes the view contents.
4. Return S (and check the exact native transaction).

This is attractive because if compatible A_1 could be constructed, an accepted extraction is not a spliced gate-label result. But step 3 of Build and step 1 of Open are not yet algorithms. Work below attempts to instantiate them from ordinary OR-proof operations, then rejects the candidate before implementation rather than inflate fixture counts.

## Attempt A: transplant an independently generated source proof
Given a real w with R(x,w)=1, the opener can run the *same* MPC prover with b=0,z=w, choose its own random tapes/salts, and obtain a valid accepting proof transcript for P. It cannot merely use its challenge-1 response as A_1:
- Its commitments d_i are freshly computed from different views and salts.
- If a different full view/salt opening of any fixed c_i is accepted, the two distinct encoded inputs hash to the same c_i. This is a collision relative to the known setup opening (a second-preimage-style requirement).
- If all supplied openings are identical to the committed originals, the reconstructed selector is b=1. The source-generated transcript does not supply those originals by merely proving P.
- If the extractor instead operates on the prover's own d_i, its reconstructed selector is b=0 and its result is w, not S. Special soundness for an OR relation extracts a witness for that OR, not witnesses for BOTH disjuncts, let alone a particular preselected signature.

This is not a deficiency of proof soundness. Both branches are allowed to prove the same OR statement. Its ordinary extraction conclusion is the wrong one for transport between branches.

## Attempt B: public commitment rebasing
Try to allow the opener to use its freshly generated source commitments while preserving the setup's openable views. With hash-only commitments one explicit public rebasing is
    c'_i = H(Encode("rebase", statement_id, i, c_i, u_i))
where u_i is a new public nonce or a digest of the source transcript. This is an actual PPT transformation. It can be computed before revealing any of the hidden view bytes. An opening of c'_i can include (c_i,u_i,v_i,r_i), checked through both hash equations. But an accepted opening then still contains an opening of the ORIGINAL c_i. Replacing the inner c_i by a fresh source commitment d_i changes the outer preimage. If the outer digest is kept fixed this requires a collision; if the outer digest is allowed to change, the setup response A_0 no longer constrains the source proof's committed input shares to equal the frozen shares. A publicly rebased commitment does not transplant an opening to a different payload.

If instead the opener reveals only u_i and a proof that it knows a valid source transcript, that proves the source relation; it provides no missing input share or salt of the original transcript. This remains true with a sound knowledge extractor that extracts only w. Public verification of source proof followed by reading a stored S would be an honest-code if-check, which is outside the target.

## Attempt C: simulated OR branch and salted full views
Try to construct commitments using a simulator rather than the real b=1 transcript, allowing the source prover to fill the hidden view. Standard challenge-specific simulation gives a distribution for a *single chosen response*. It does not give a PPT algorithm producing another accepting response for that same first message on an independently chosen witness. If the simulator has an actual committed full transcript for b=1, Attempt A applies. If it has only simulated visible views and no full transcript, even successful completion need not reconstruct S. To force the extractor to return S requires the joint setup distribution (including c_2, public A_0, native VK, message and all other capsules) to bind a reconstructible frozen S. A simulator that can program the hash oracle to equivocate is not an implementation of Build/Open with concrete public SHA. A reduction may program an ideal oracle; honest and adversarial algorithms in the real game cannot rely on that privilege.

For the restricted baseline with U empty and independently uniform r_2, there is a direct search issue even if an attacker is GIVEN w and v_2. Assume an ideal random oracle, no salt-dependent auxiliary information except c_2, and distinct domain/index encodings. The fixed payload and independently random salt define a search target among 2^lambda possible inputs. A classical q-query attempt has success bounded on the order of (q+1)/2^lambda for finding the original salt; the quantum unstructured search bound is O((q+1)^2/2^lambda). Alternate hash preimages are a separate collision/preimage event. This is a restricted salt-search diagnostic, not a QPT full-public capsule proof. In particular it assumes the very absence of a correlated U that would be needed for useful completeness. Publishing r_2 removes this particular search issue but not the obligation to recover the hidden frozen input-share bytes. Sharing or reusing randomness between source and native transcript views requires a NEW joint distribution and cannot be justified by the independent-salt calculation.

## Attempt D: commit only to random tapes, not entire views
To allow different source witnesses to reuse the first message, commit to just the random tapes. This permits different inputs to use the same committed randomness. However the pair-of-responses extractor no longer has a commitment to the same three input shares. In XOR sharing, for fixed shares a_0,a_1 any choice of missing share a_2 defines a different reconstructed z=a_0 XOR a_1 XOR a_2. Commitment to an independent random tape does not fix a_2. If the missing share is a deterministic function of the tape and the original secret input, then computing it still requires that input. If it is a publicly computable function of the tape alone, it is not cryptographically gated by the source relation. Reintroducing a commitment to the full share and transcript returns to A/B. A separate source-gated derivation of the share is precisely the missing release operation; no such derivation was instantiated.

## Joint simulation and next equation
The nearest previously recorded splice attack is excluded only while full-view binding is retained. The attempted mathematical repair cannot simultaneously provide witness-dependent opening completeness. The concrete missing equation in this route is a classical-PPT public transformation T such that
    T(x,vk,m,c_0,c_1,c_2,A_0,U,w) = (v_2,r_2)
for every R(x,w)=1, where (v_2,r_2) is the setup's fixed missing view opening, and where U's entire public distribution admits independent FALSE/hard-TRUE QPT security including correlations with native checks, malicious source-coin retention, sibling capsules and selective openings. A genuinely different possible route would replace fixed view openings by a transportable extraction invariant, rather than try another hash wrapper around the same fixed view. Such an invariant must be frozen by setup but obtainable from EVERY authentic source witness; a proof extractor returning an arbitrary OR witness is insufficient. No candidate for that invariant is asserted here.

No proof-only or ideal gate counted as a solution. There is no complete serialized Build/Open, no native signature generated, no real source certificate verified, no executed checker (the candidate was rejected analytically), no general impossibility result, and no new concrete-SHA or QPT security claim. The original source relation, maturity semantics, endpoint binding (including R225), setup and network conditions are unchanged. No user-facing progress comment warranted.
