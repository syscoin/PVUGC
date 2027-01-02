# Special-soundness response bridge — construction preflight

2026-12-28 UTC. Actual start c1ec9678c58d749c630514df3e60c90d827a7fe0, syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Read PR metadata, recent returned substantive discussion R176/R177/R225, exact start commit's changed filename, RESIDUAL_STATE_FRONTIER_PREFLIGHT_20261227_f393cbb.md (blob b84cce35134a7014aab00f26ddc84a75c84eae24) and WHOLE_GARBLING_REFRESH_PREFLIGHT_20261227_5178391.md. Checked unique new path absent at start (404 NOT_FOUND) and reread head. No external search/literature, new Core source claim, invoked agents or executed cryptographic tests. Mathematical construction preflight, not an archive-wide novelty claim.

## Selection before implementation

The missing operation is public transport from ANY complete original challenge certificate to a fixed hidden cancellation capability. Instead of transferring local labels or evaluating a polynomial on a purported trace, try transferring a response between TWO challenge transcripts sharing a committed first message. The mathematical change is to use special soundness to recover the *secret opening*, rather than to splice independently valid intermediate labels. A successful repair would make a witness-dependent second response a cryptographic input to the extraction algorithm. In contrast to an honest-code acceptance gate, extraction of the chosen secret would then require both genuine accepting response transcripts with the appropriate shared first message. A proof verifier alone is not this repair.

Grant symbolically a bounded original relation R_x(w), retaining the complete three-ground OR, real source/claim/maturity requirements, and original evidence projection. Let s=(rho,sigma_cancel), where rho is fresh private randomness, and d=H(enc("capability-commit",ctx,rho,sigma_cancel)). T_d(s) checks the exact opening. Recovering an alternative opening is not automatically exact recovery; binding and accepted native forgery still need separate QPT reductions. This auxiliary commitment is not a source commitment. It is only a way of describing the target extraction direction.

For preflight, generously grant classical three-move protocols for R and T, with first message a, challenge e in an XOR challenge space, response z, verifier P(a,e,z), a special-soundness algorithm Ext(a,e,z,e',z') for distinct challenges, and an honest-verifier simulator that can choose a transcript at a selected challenge without a witness. These abstract interfaces are NOT claimed instantiated by concrete SHA, nor is classical special soundness assumed to imply QPT extraction. The objective is to see whether standard response operations suffice even with these granted capabilities.

## Candidate 1: challenge-share transport through an OR proof

Build knows s, not an original w. It simulates (a_R,e_R,z_R) and computes a_T with the real T prover; for total challenge e, set e_T=e XOR e_R, and compute z_T using the secret and private T randomness. Publish the first messages, both challenge shares and both responses (and context). The OR verifier checks

    e_R XOR e_T = e
    P_R(x,a_R,e_R,z_R) = 1
    P_T(d,a_T,e_T,z_T) = 1.

One might hope a challenger can replace its half of the response using original w, allowing extraction of the secret opening from the same combined first message. Even grant the challenger the stronger ability to answer a new R challenge at the simulated fixed a_R; standard HVZK does not itself give this ability. Fix any e' != e. To leave T response unchanged, the challenger sets

    e_T' = e_T
    e_R' = e' XOR e_T
    z_R' = RespondAtFixedFirstMessage(w,a_R,e_R').

If both transcripts accept, e_R' != e_R and Ext_R extracts a witness of R_x. There is no pair of distinct T challenges, so Ext_T does not extract s. This is the wrong extraction branch. Indeed the usual OR special-soundness guarantee is only that one of the relations has a witness. Here we need the secret branch even when the new response is produced from the original branch. If instead we hold e_R fixed, the XOR equation forces e_T' != e_T and the needed second response must be to T at a_T. Changing both challenge shares also requires a second T response. Neither is furnished by the R prover. A hash binding A=H(enc(ctx,a_R,a_T)) ensures that swapping in a different first-message pair is not a legitimate alternative transcript absent a binding break, but it supplies no second T response.

There is a functional completeness failure even before security: knowledge of an arbitrary original witness does not imply the ability to answer at the particular simulated a_R. A first message can bind to a witness and private randomness; HVZK only permits sampling a fresh first message along with a simulated response, not responding at an externally fixed simulated first message. In the actual target there is no reason for independently produced certificates to share prover randomness. Do not impose such a requirement on original witnesses.

## Candidate 2: bridge the secret response with an original response lock

Repair attempt: use two challenges (0 and 1) in each component, sufficient to inspect the transport equation. Build can honestly compute both T responses z_T0,z_T1 at the same a_T using s and its randomness. Publish (a_T,0,z_T0), and attempt to protect the other using an original-response lock:

    E = z_T1 XOR Expand(H(enc("response-bridge",ctx,a_R,1,z_R1))).

Open given w would obtain an accepting R response z_R1 at a_R, derive the pad, recover z_T1, then extract s by Ext_T. A correct transcript pair could recover the exact s if the extraction result opens d and commitment binding holds. This changes the release operation to a concrete pair-of-responses construction, not evaluation of a low-degree private-coefficient mask. It is also not an assumption that Ext_T accepts an arbitrary string.

The construction cannot form E as written with the promised completeness. Build has at most a simulated (a_R,0,z_R0); it does not know the challenge-1 response for that fixed a_R. If Build could efficiently generate both accepting original transcripts on every input x, Ext_R would construct a qualifying original witness even on FALSE x, contradicting the granted special-soundness property (or its stated computational soundness assumptions). Replacing a_R by a separately simulated first message for challenge 1 avoids that contradiction but loses the source gate: that simulation works on FALSE x. Publishing its simulated response permits direct pad recovery; keeping it private does not imply every genuine witness computes that very response. A fixed first message and fixed challenge also need not make responses unique. If multiple distinct responses can be generated, the domain-separated ideal random-oracle pads at distinct addresses are independently uniform conditional on the common context, so a single correction E made using one response fails for another except a chance equality of pads. This last observation is about this particular hash-lock repair in an ideal model, not a concrete-SHA theorem. No test or larger challenge table is warranted.

A possible stronger repair would replace the independent simulations by a *joint* first-message generation algorithm, using s to generate a public correlated pair in which every real w permits an alternate T response, while a simulator with no w or s can account for the public view on FALSE/hard-TRUE instances. Merely sharing the two provers' randomness doesn't achieve this: the R simulator has no original witness and is not guaranteed to produce a response at a prescribed correlated first message. If a real setup uses equivocation to allow public generation of two R transcripts on FALSE, the original special-soundness premise is lost. A simulation-only equivocation trapdoor cannot be installed in the real public evaluator.

## Exact handoff

The attempted extraction-direction repair would need the following missing original-source operation, not an interface to assume:

    BuildJoint(x,s,ctx) -> public J containing a_T,e_T,z_T
    RespondJoint(J,w,e_T') -> z_T'   for e_T' != e_T
    P_T(d,a_T,e_T',z_T') = 1 for EVERY qualifying original w
    Ext_T(a_T,e_T,z_T,e_T',z_T') opens d to the fixed capability.

Build and response generation must be classical PPT, with the full serialized J, arbitrary related capsules, commitments, native keys/messages, malicious source coins, and auxiliary data jointly simulated or reduced. Knowing s permits Build to generate the alternate response itself, so merely asserting that J is a proof of knowledge or that an ordinary proof transcript can be simulated says nothing about unauthorized recovery. The actual public generation mechanism for the alternate response must be established and be protected against arbitrary recovery/accepted forgery, not just adversaries returning a protocol transcript. Even if classical Ext_T is deterministic on two explicitly supplied valid transcripts, this is not a QPT extraction theorem for an arbitrary adversary returning a native signature without the pair. A simulator for independent OR branches cannot establish the security of the required joint correlation.

This preflight rejects standard OR challenge-share transport and independent simulated-response locks before implementation. Do not expand the challenge space, swap hash positions, or implement generic source proof verification as a claimed release advance. No original-source construction, joint simulator, native forgery proof or practical advance established. The distinct next mathematical target is an actual correlated-response compiler whose extraction is forced into T by original evidence, or another foundation; it is not a claim that such a compiler follows from special soundness, hash commitments or a NIZK.

All three original OR grounds, R316 maturity/ancestry correction, R225 native scope, one-honest preauthorization, malicious capsule correctness and DA, arbitrary QPT correlated auxiliary/sibling security and network limitations unchanged. No ordinary PR comment or disablement.

Preservation: unique create-only path, Contents API has no expected-head CAS, start reread immediately before write. Read back exact content/blob at returned commit; parent verification only if supplied by connector metadata.
