# Same-transcript simulator-tape coupling — source release preflight (2026-12-06)

NONQUALIFYING. Static construction/repair attempt, not an implemented ORIGINAL WKEM, QPT security proof or native forgery result.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start and rechecked head 6731471e119876a69f0b4d89f69b75a5fd43d7b7. Read exact SOURCE_WITNESS_DERIVED_DPF_ROOT_PREFLIGHT_20261206_661fde2.md (blob 441812f46dbbfd6b30676abfff8e0cc54c9757ed), SOURCE_GLOBAL_AUTHENTICATED_PREPROCESSING_PREFLIGHT_20261206_5185310.md (eb0be229264fd88142d65aba5161abcbe8cb6813), SOURCE_OR_TRANSCRIPT_SWITCH_PREFLIGHT_20261206_5fe1458.md (0cddd8a833e9ef4e87f32344be6a3d4a1263678b), recent substantive PR comments through R225. Narrow commit searches for "key regression", "private information retrieval", "random self reduction", "transcript coupling" returned no matches; not proof of novelty. Destination absent (404). No web, external literature, new Core assertions or whole PR diff.

Missing operation: witness-free serialized classical-PPT Build_inc(x,S) and public Open_inc(C,w)=S for every qualifying ORIGINAL w, with S the same frozen safe native capability, and arbitrary full-public FALSE/hard-TRUE recovery and forgery security. Closest attacks: R289 local label mixing, and the OR-transcript switch note (a different branch forces a different committed share, or removes the original secret from the opened share). Mathematical change: do NOT switch branches, commitments, or challenges. Use a single simulated accepting proof transcript for the ORIGINAL predicate, and seek a witness-dependent inversion of the simulator's random tape that completes the SAME transcript. The secret pad is hidden simulator randomness, rather than an independent per-wire garbled output. This is a proposed proof-to-release compiler, not a claim that zero knowledge supplies such an inverter. Test the concrete hash commitment construction and its coupling before implementing.

## 1. Candidate and exact coupling equation

Let R_x(w) be the complete ORIGINAL predicate, with all three independent grounds and all authentic source relevance/maturity conditions. Consider a hash-commitment, public-coin proof of R_x. A chosen-challenge simulator Sim(x,e;r) produces commitment a and response z for fixed challenge e, with verification V(x,a,e,z)=1. We want an explicit simulator even on FALSE x for Build; ordinary true-instance HVZK alone does not guarantee that. No assumption of an accepting proof for a publicly unpredictable challenge.

Build chooses private uniform random tape r=(r_pub,u) with hidden lambda-bit u, generates (a,z)=Sim(x,e;r), and publishes C=(x,e,a,r_pub, D,ctx, endpoint data), D=S XOR H("wrap",ctx,u). Choose r independently of S and of existing source coins. The intended Open on any actual original w computes an inverse tape u from (w,e,a,r_pub), then unwraps D. Exact requirement:

    Inv(x,w,e,a,r_pub) = u
    where (a,z)=Sim(x,e;r_pub,u).

Alternatively, a response-based decoder needs to recover the actual hidden part of z containing u, not some newly sampled accepting proof. Unlike the earlier OR switch, no commitment is changed, no second challenge is opened, and no secret is expected to appear by extraction from inconsistent transcripts. The intended witness-dependent inversion must come from the proof's hash-only serialization itself. The simulator cannot contain an inaccessible ideal conditional-release function.

## 2. Concrete chosen-challenge hash commitment attempt

To examine the hidden tape, consider a symbolic witness-preserving reduction of R_x to graph 3-colorability. This is a generic verifier compilation device, NOT a tested source compiler or a change to R_x. An ordinary graph-coloring prover chooses a permutation of the three colors, commits to each resulting color using independent lambda-bit salts, and responds to an edge challenge by opening the two endpoint commitments and showing distinct colors. For a fixed challenged edge (i,j), a simulator can choose two distinct colors for i,j and arbitrary colors at the other vertices and sample salts, regardless of whether the entire graph is colorable. For a graph with at least one edge, the local transcript is efficiently generated and passes that local edge check. Repeat as needed for a proposed proof; no full proof-system soundness is inferred from a challenge selected by the simulator.

Fix one challenged endpoint i and let u be its hidden salt. The public commitment is

    a_i = H("proof-commit",ctx,i,c_i,u).

Give Open every other salt, every simulated color INCLUDING c_i, the challenged edge, and every other simulator coin. This only makes the proposed salt recovery easier. In this construction the entire remaining hidden tape is an independently chosen uniform u. Even a genuine proper coloring of the graph, including all witness-preserving reduction auxiliary values, is independent of u. A different globally consistent coloring (or a color permutation aligning its values on i,j) supplies no information about that salt beyond a_i.

In the ideal independent random-oracle experiment, condition on the complete original witness w fixed independently of u, all revealed simulator data, and x. With q classical hash queries, a search for the hidden input (c_i,u) has probability at most (q+1)/2^lambda of querying that exact input or guessing u at output. To see this, choose u uniformly; sample a_i independently uniformly and program the oracle at the hidden input. Until a query hits that input, the responses are independent of the hidden location except for excluding previously queried candidates. The probability of a hit in q distinct relevant queries plus one final guess is at most (q+1)/2^lambda (cap at 1). The separate wrapping domain can be programmed similarly; give even the wrap output H("wrap",ctx,u) to a salt-inversion algorithm, and charge a query hitting u in either domain. Programming here is an idealized analysis of this candidate, not a concrete SHA security proof or a real setup capability. Native endpoint data sampled from S independently of u does not provide a salt-dependent hint in this experiment. We do not assume arbitrary malicious auxiliary input depending directly on the hidden salt; that would trivially invalidate the bound.

The required honest Open is classical PPT; already this candidate cannot recover the hidden tape with overwhelming probability even with the ORIGINAL witness as nonuniform advice. This is a rejection of this proposed inversion, not a security theorem for the complete public capsule, and not a claim that no other opening algorithm can ever recover S. Colliding commitment preimages are not enough: the wrap mask is keyed by the actual setup u, not just any accepting commitment opening. Recovering S without u is a separate question, not shown to be secure here. No quantum extraction or lifting of a classical proof is claimed.

## 3. Attempted repair: couple simulator and prover tapes

Instead of independent salts, try to generate the simulator tape and real witness prover tape using a shared public seed t, so that the honest prover with arbitrary qualifying w reproduces the exact same transcript and response. This differs from switching a committed witness share: all proof bytes must remain unchanged. Define a classical PPT real prover P(x,w;t) and simulator Sim(x,e;t). In the simplest public-seed coupling, the pad is a deterministic function of Sim's full response or tape. If t is published and the simulator is a public algorithm, anyone runs Sim and obtains the pad. Exact coupling, if achieved, therefore supplies no access control. Marginal indistinguishability of Sim and P does not imply sample equality with shared randomness.

Try hiding u while publishing t and using a source-derived rekey for the prover's salt:

    u_w = H("salt",ctx,t,enc(w)).

To align with the frozen simulated commitment and wrap mask we need u_w=u for EVERY qualifying w, unless there is a separate decoder that derives the actual u from these different u_w. Under the independent hash-domain model, distinct whole-certificate encodings have independent output values, not a shared secret. Choosing t at Build to enforce all those equalities requires knowledge of future w or a mechanism that correlates the hash outputs; it is not supplied by a proof simulator. If one instead uses a public canonical predicate output (e.g. the bit 1), anybody computes the same salt without a preimage or actual source. A decoder accepting an already public salt after checking R_x in honest code is likewise bypassable. The repair is rejected before implementing fixtures.

An adaptive correlation with a hidden simulator tape is not ruled out by this argument, but a successful one would need actual public algorithms Gen and Recover satisfying

    (a,u) <- Gen(x, randomness), with no future w;
    Recover(x,a,w)=u for all ORIGINAL w;

plus a reduction for arbitrary recovery with all capsule material. Stating this property as a new assumption about Sim, or postulating a witness-dependent inversion trapdoor, is the missing release obligation itself. Do not treat transcript distribution indistinguishability, fixed-challenge simulation, or zero knowledge as an implementation of Recover.

## 4. Handoff

Do not continue with more proof rounds, other challenge choices, alternate color/salt bases, or standalone simulator-distribution tests. A next proof-based attempt must actually provide the source-witness-dependent inverse of the simulator's frozen randomness, rather than independent commitments, new proof samples, a public seed, or a different branch opening. A mathematically distinct approach may avoid this inversion architecture entirely. It must address R289/R303/R327 and the DPF common-correction failure without importing their absent evaluators.

All ORIGINAL requirements remain: claim/context binding, all three independent grounds, every-witness identical safe native capability, malicious source-coin retention and auxiliary/related capsules, FALSE and arbitrary hard-TRUE recovery/accepted same-message forgery, malicious setup/correctness/DA before funding, one honest offline setup participant and all-contribution release, R225 explicit slot-global or truly activation-bound endpoint, R316 coverage-only correction. No proof of no future fork, invented source labels, online issuer, or weakened source relation. No new chain facts or deployment assertion.

Static algebra and idealized classical query argument only. No code, agents, source verification, native signing or empirical QROM simulation executed. No qualifying notification or ordinary PR comment.
