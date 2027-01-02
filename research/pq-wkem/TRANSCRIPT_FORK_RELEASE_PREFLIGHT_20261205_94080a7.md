# Transcript-fork release preflight — 2026-12-05

NONQUALIFYING. Symbolic construction/repair attempt, not an original-source WKEM or security theorem.

## Continuity

PR #1 actually open, draft, unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918, start 94080a7ae38c02c92f7f1a1f8055d2dd54a9f5ca. Read PR metadata, recent substantive comments through R225, and exact-head NATIVE_TREE_LIFT_PREFLIGHT_20261205_935a837.md (blob 4ff7766276d3a2e3710ba7504821c4793a920622). This iteration introduces no new Core source claims; no new Core reads needed. No web, other repos, agents, or executable tests. Exact new note path returned 404 and head was rechecked.

## Selection before implementation

Missing operation is still classical-PPT serialized Build(x_W,S) before future original evidence, with public Open(C,w)=S for EVERY qualifying original witness and full-public FALSE/hard-TRUE recovery/accepted native forgery security. S is the exact frozen safe cancel capability, not a source witness. All three independent original OR grounds, complete source admission/relevance/depth, and the R225 endpoint scope are unchanged.

Try replacing independently accessible local labels (R289 FALSE split-mask splice) and the preceding independent native-tree sibling transforms with a single globally committed transcript and special soundness. The mathematical change is that a second *globally consistent* opening of the SAME first message, rather than a collection of local labels, is the input to the extractor. It is not a new coefficient basis or larger fixture. This would avoid the local splice only if both required responses are authentic and transcript-bound; it is necessary to test who can produce them and which witness the extractor actually outputs before implementation. No special soundness assumption implies a release algorithm by itself.

## Explicit candidate

For clarity consider a standard 3-move public-coin proof of a relation, with first message a, one-bit challenge e, response z; accept predicate V(x,a,e,z). Assume perfect completeness, a simulator for either challenge, and straight-line special soundness on a supplied pair of accepting transcripts with common a and distinct e. Repetition and Fiat-Shamir do not change the following honest algebra. This is a proof interface for analysis, not a construction of QPT extractability from arbitrary adversaries.

Use two instances: x = the ENTIRE original source predicate and y = a public commitment H("native",ctx,S) to a safe fixed native capability S (in addition to its native verification key and message). For relation y require recovery of the committed preimage S, with its native verification condition, not just an arbitrary alternate signature. Encode both in a hash-commitment-based NP proof, e.g. via reduction to Hamiltonian cycle. No assumption of deployed extra source attestations.

Build has S, not an original witness. Simulate the x branch for e_x, yielding (a_x,e_x,z_x); construct a real first message a_y using S and randomness r_y and its two possible responses z_y^0,z_y^1. Choose e_y and publish (a_x,a_y,e_x,e_y,z_x,z_y^{e_y}) with total OR challenge e=e_x XOR e_y, all bound to ctx. The second response z_y^{1-e_y} is NOT published. This is a candidate partial transcript generator, not a capsule that opens.

The proposed Open given w for x changes the split while keeping the same total e and first messages:

    e'_x = 1 XOR e_x,
    e'_y = 1 XOR e_y.
    V_x(x,a_x,e'_x,z'_x) = 1,
    V_y(y,a_y,e'_y,z'_y) = 1.

Then special soundness on y would recover its witness and thus S (assuming exact preimage uniqueness computationally). This addresses the right extractor OUTPUT rather than accepting an extracted source witness as a substitute for S. But it imposes TWO new response synthesis equations, not one. Even if Open could produce z'_x using w, the standard OR algebra supplies only e'_y, not z'_y. The extractor requires z'_y as input. If instead Open holds e_y fixed and changes the overall challenge, it extracts a witness of x, not S. If z_y^{1-e_y} is placed in the public capsule to enable the split, anyone can run the y extractor without producing an x transcript; no V_x check in the honest program prevents that. This latter shortcut holds even for perfectly binding global transcript commitments and does not require the R289 local splice.

## Concrete hash-commitment repair check

Try making the source transcript reusable on every actual source witness by publishing opening information. Analyze the usual graph Hamiltonicity protocol as a representative NP encoding, NOT replacing the actual predicate with a graph puzzle. For the public graph G, choose permutation pi and per-cell salts r_ij; commit to every bit of the permuted adjacency matrix B by c_ij=H("cell",ctx,i,j,B_ij,r_ij). Challenge 0 opens pi and all cells; challenge 1 opens just the edges of a Hamiltonian cycle in B, with their salts. Two accepting responses yield a Hamiltonian cycle of G by inverse permutation, unless hash binding fails. Build for x cannot be presumed to know that cycle.

Case e_x=0: the published response discloses pi and every cell salt. Hence a prover with any Hamiltonian cycle of G can indeed compute the challenge-1 response for the SAME a_x. This genuinely avoids the otherwise unimplemented fixed-first-message source response synthesis for that direction. But all reusable opening material is public before the witness. The y response synthesis is still unsolved.

Case e_x=1: a simulated first message can commit to a matrix containing a chosen synthetic cycle and only open it. A real original witness does not grant openings of the other commitments or a permutation to the public G. If that simulator's committed matrix is not isomorphic to G, an accepting challenge-0 response would require a hash binding break (for honestly formed commitments); there is no general completeness. Thus choose case 0 rather than pretend the standard simulator is a witness-adaptable commitment.

Attempt coupling: make y's still-hidden opening salts functions of the source edge opening salts by publishing cross-commitment XOR translations t_j = R_j XOR r_{i(j)}, where R_j is a salt for a required y cell and i(j) is a publicly specified source cell. For each such translation, any observer has r_{i(j)} from case 0. They compute R_j=t_j XOR r_{i(j)} even if i(j) is not on any cycle. An unbound publicly available list of source edge openings is not a source-gated secret. If the required y bit is hidden, it is recovered by hashing each of the two possibilities with R_j and checking the public y cell commitment. This is a straight-line attack (classical, hence also available to QPT), independent of any commitment collision. If the translations suffice to expose all fields required for a valid second y response, then publishing them defeats the intended release; if the fields omit a hidden permutation or the required cycle, those fields are not supplied by this mechanism. In particular a y challenge-0 transcript needs the permutation as well as matrix openings. The latter case is not claimed broken by the salt attack; rather it has an additional unimplemented synthesis problem.

One might make i(j) depend on a chosen source cycle. This avoids having a single fixed mapping only if the capsule's entire correlated translation is gated by globally valid original witnesses. Simply requiring a cycle check before reading translations does not change public accessibility. Choosing a map from a cycle at Build presupposes the unknown source witness; listing all possible maps is not PPT in general. Publishing a circuit to compute the translation would need to specify actual public secret-bearing data and how it is jointly simulated; no secret evaluator is allowed. This is where the original missing operation reappears, not a claim that all witness-dependent translation circuits are impossible. Hashing the full accepting x transcript as an index also needs actual pre-correlation to z'_y for every qualifying future transcript, which the previous fresh-root translation preflight did not supply. Do not repeat a fresh-hash/pad experiment here.

## Handoff

Retain the useful direction-specific fact: a public complete challenge-0 source transcript allows arbitrary future witnesses to produce a *globally* consistent challenge-1 opening, no input-label issuer. However the source witness is already sufficient to construct that proof and nothing in its binding transcript transfers secrecy from the y branch. The exact missing next equation is

    z'_y = Translate(C, a_x, z'_x)
    V_y(y,a_y,1 XOR e_y,z'_y)=1

for every qualifying ORIGINAL w generating z'_x; Translate must be serialized, publicly evaluable and its joint capsule distribution must hide z'_y (or any accepted y forgery) from an arbitrary unauthorized QPT adversary, not merely from an adversary constrained to supply a syntactically valid proof. Defining this translator is NOT a primitive assumption or a completed solution. Special soundness alone only operates after both y responses are known and cannot establish arbitrary hard-TRUE recovery-to-original-witness extraction. The x source response is not a substitute for the hidden y response. Do not continue by changing the commitment hash, challenge length, salts, graph size or Fiat-Shamir repetition in this architecture.

No implementation or executable test was warranted after the response-synthesis and public-salt checks. Static symbolic reasoning only. No general impossibility, no generic NP WE claim, no new source-consensus defect, no QROM theorem, no retained-source-coin or sibling-capsule joint simulation, no malicious setup/capsule correctness, no native endpoint or network closure. The original release and full-public security remain unconstructed. No ordinary PR comment; no notification-qualifying result.
