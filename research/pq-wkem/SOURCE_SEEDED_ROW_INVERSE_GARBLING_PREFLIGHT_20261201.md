# Inverse garbling for publicly seeded source-dependent rows — 2026-12-01

Nonqualifying analytical construction/repair preflight. Not a completed witness-KEM or native cancellation implementation.

## Selection and provenance

Actual start f4e80ce40883e902af96cfe5cfeb76e4297940aa, syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read actual PR metadata, recent substantive PR comments (including R225), exact head commit file metadata and SOURCE_SESSION_REKEY_PREFLIGHT_20261130.md at that head (blob c13e7cfa0d3790699494abf025d177a9a79d38ad). Rechecked unchanged head and destination absent (404 NOT_FOUND). No external research, other repositories, local executable checker, agents, or measured duration. The note below is an analytic preflight, not tested code.

Missing original operation: pre-evidence classical-PPT Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) yielding the SAME precommitted safe native capability for every qualifying original certificate. V_x here always denotes the complete original three-ground verifier, not an easier relation. A globally consistent source-dependent label mechanism and common terminal release remain necessary.

Mathematical change relative to the transferable-label splice and the previous session rekey attempt: **do not translate any old private label or rekey an old opaque row**. Generate fresh opaque gate rows from a public state seed and attempt to sample the hidden labels *inversely* to fit those rows. The seed would regenerate only opaque ciphertexts, never a dealer's full randomness or label seed. Whole-certificate indexing of the seed and labels is intended to prevent cross-certificate reuse. There is no base label to recover. The question is whether one can realize the joint row/label distribution honestly using ordinary hash queries, rather than merely simulate it by programming a random oracle. This tests a concrete different construction order before investing in input admission, source-circuit compilation, or terminal encoding.

## 1. Forward regeneration and inverse sampling

For each possible certificate/session state z, let t_z be a public seed. Use domain-separated functions G and H with lambda-bit outputs, and a single binary gate g with input labels A_0,A_1 and B_0,B_1 and output labels D_0,D_1. Distinct labels for the two bits of each wire are required. Tuple encodings are injective; H includes the context, gate and state z. For the AND gate set

    R_ab = G(ctx,z,t_z,g,a,b)
    R_ab XOR H(ctx,z,g,A_a,B_b) = D_(a AND b).

The rows are indexed openly in this local diagnostic. Permuting them secretly cannot fix an honest distribution-generation problem. Open would use the selected opaque row and only the two appropriate input labels to compute the next label. No label is shared with another z. In a full construction z and its label admission must be cryptographically controlled by actual original evidence; a hash of w alone does not provide that. Here, even grant correct state selection and admission, solely to test whether this particular row-generation mechanism is realizable.

If t_z is instead the seed of a conventional *entire* garbling algorithm, Open can regenerate the dealer's randomness, all labels and the accepting label, regardless of evidence. Encrypting the payload under that label gives a direct bypass. Reject that unchanged all-label exposure variant immediately. The inverse sampling proposal purposely avoids it by having G generate only R, not the secret labels.

An AND gate already requires simultaneous equalities

    H(A_0,B_0) XOR H(A_0,B_1) = R_00 XOR R_01,
    H(A_0,B_0) XOR H(A_1,B_0) = R_00 XOR R_10.

Only after those hold may D_0 be set to R_00 XOR H(A_0,B_0) and D_1 to R_11 XOR H(A_1,B_1). Merely computing D independently per row does not give a common output-wire label. Thus the precise repair is to choose hidden input labels jointly after obtaining opaque rows (or jointly search labels and seed) so the equations hold. A single-row construction can set its output label freely and misses this join constraint.

## 2. Classical random-function preflight, including adaptive seed choice

Fix z, ctx, g and independent classical random functions G,H. Allow the dealer to adaptively choose a seed and all four input labels after a total of q classical oracle queries. The dealer's initial coins and auxiliary data must be independent of the two functions in this diagnostic. Include a final verification of its first displayed equation as up to four extra queries, even if it had not previously queried those points. Write Q=q+4. The two H addresses in that equation are distinct since B_0 != B_1, and the two G addresses are distinct by their row indices. Domains are separated, so there are four independent oracle cells for any fixed four distinct query addresses.

Even with adaptive addresses and final selection of those addresses, the probability that any quartet of distinct freshly queried cells consisting of two from each function has XOR zero is at most binom(Q,4)/2^lambda (or the simpler Q^4/2^lambda). Proof: index fresh answers in chronological order. For any fixed quartet of indices, at the time the last fresh answer is sampled its value is uniform independent of the preceding three; conditional on the history and the address being new, the unique matching last value has probability 2^-lambda. A union bound includes every quartet the dealer could select retrospectively. Repeated queries add no new cells. The bound does not rely on the dealer committing to the seed before the search. Correctness of both AND equalities implies the first, so it is bounded by the same expression. This is an upper bound, not a tight estimate of the best search cost.

For polynomial q and growing lambda, this natural inverse-sampling dealer has negligible probability of finding even one consistent nondegenerate AND gate in the stated independent classical random-function model. The diagnostic is stronger than testing a single fixed random seed, but does not cover arbitrary correlated helpers, non-random structured functions, or quantum query algorithms. It is not a concrete SHA theorem, a general garbling lower bound, or a QROM security proof. The honest setup requirement is classical PPT, so the classical correctness issue is sufficient to reject this specific proposal.

## 3. Why an apparently exact simulator is not a real setup

There is an attractive exact *programmed* distribution for a fixed state z and one isolated gate: sample R_ab independently uniform, sample distinct independent input labels and independent D_0,D_1, and assign

    H(ctx,z,g,A_a,B_b) := R_ab XOR D_(a AND b).

All four H addresses are distinct. Equivalently first sample labels, sample the four H answers independently, and derive R_ab by XOR. This gives the familiar uniform opaque rows for ordinary garbling. But if R_ab is required to come from public G at a seed, the first construction fixes correlated H cells after seeing G, which is not a capability of Build using an ordinary hash. The second construction fixes the four desired G outputs and would require programming G or finding an appropriate seed. The equation in section 2 shows why allowing adaptive search is not enough in the independent-function diagnostic. A simulator's freedom to program an ideal oracle must not be counted as an honest algorithm; the sampling direction matters.

Repair A: publish a per-row correction E_ab=G(ctx,z,t_z,g,a,b) XOR D_(a AND b) XOR H(ctx,z,g,A_a,B_b). This is fully constructive for one known state. It exactly repairs the equations and, at one state, is only ordinary garbling with a public mask. For an unknown future z, however, the correction must be generated from setup without the private labels or future source data. Publishing the four corrections for each possible z is not a general polynomial algorithm. Using a single common correction chosen for a base z does not cause independent G rows at a new z to satisfy the gate join. For a fresh z not queried when the correction was chosen, the same union argument applies with the fixed correction XOR incorporated into the unique target for the last fresh answer. That last statement is conditional on the independence of the new z domain; it is not a claim about arbitrary adversarially selected related states.

Repair B: keep the row-specific output label D_ab := R_ab XOR H(A_a,B_b), rather than forcing the three false rows to share D_0. For one gate this is perfectly correct as an occurrence-specific encoding. The next gate must now accept each possible predecessor label while preserving global source consistency. Replacing a shared label by independently hashed path-specific labels without a merge mechanism grows the state space with histories. Merging three distinct labels to a new common opaque D_0 requires explicit per-label encrypted rows or an additional public, secret-correlated transition operation. For a full certificate, a terminal merger must furthermore give the SAME capability for every accepting history. A hash of independent row-specific labels does not make them converge, and providing an unconstrained merger for both accepted and rejected histories fails. This repair therefore does not yet construct a polynomial source-dependent public gate or common terminal release. Do not treat a path enumeration as a practical solution.

## 4. Composition and handoff

The intended joint simulator must account for the real native VK/message, context, original source commitments, all published corrections and labels, auxiliary data and sibling capsules, arbitrary QPT attackers and selective openings. The isolated programmed sampling identity above is not such a simulator, and the classical bound is a preflight for honest construction, not a reduction for arbitrary hard-TRUE recovery or native forgery. No assumptions about adversary query logs or supplied representations are made for the eventual security obligation.

The next candidate must supply a genuinely structured hash-only generation method in which the public seed outputs have the required *joint* hidden-label join constraints across original-evidence states without programming real hashes, exposing all labels, or storing a row per history. Merely changing the PRG, adding seed bits, varying hash locations, or applying the same independent-hash inverse sampling to larger fixtures cannot repair the equations. Alternatively use a different mechanism not dependent on garbled-row generation. No input admission construction or common terminal-capability implementation was established here.

Preserve all original source and endpoint premises: three independent OR grounds; full original source authentication, claim prefix, BTC work, actual LC depth, mature relevant evidence and finite burn refutation; R316 only coverage regression; R225 explicit slot-global veto versus native activation binding; N-of-N ceremony correctness/DA and no later online release party; same-message native forgery handling, related capsule and malicious auxiliary input. No new source consensus or deployment claim. No ordinary PR comment, no notification, and no completion claim.
