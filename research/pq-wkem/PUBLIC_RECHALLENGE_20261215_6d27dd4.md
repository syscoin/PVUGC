# Public fixed-first-message re-challenge and attempted Merkle response coupling — 2026-12-15

Nonqualifying repair iteration. Start PR syscoin/PVUGC #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, SHA 6d27dd4aae086f4b57cf2ad36888980edfa68ec4. Exact current note CHALLENGE_TRANSFER_20261215_fa49c87.md read at that SHA (blob 98f6d627073a1dc44157705c1ef388848afd4527). Read recent substantive PR discussion (including R225). Commit-object tree 0a7bad1e92fe7db3386006353c645f417c7550c0. New note path returned NOT_FOUND / 404 at pinned head. No external literature, web, source-code changes, or new Core claims.

## Selection before implementation

The immediate missing ORIGINAL-dependent operation in the preceding challenge-transfer attempt is (i) generating a second original-branch response against the same fixed commitment without a retained witness or trapdoor, and (ii) making that response generate a different valid capability-branch response against its fixed commitment. The preceding note grants (i) hypothetically. This iteration attempts to instantiate (i) exactly and couple it to (ii) by a *shared authenticated opening structure*, rather than additive coefficient masks, labels for private trace wires, or changing the hash round/degree. The proposed mathematical change is that first-message generation depends only on the public source checker; a challenge opens either the entire checker table or one globally consistent selection of rows. The second branch would release the native capability by reconstruction from openings associated with those selected rows. This makes re-challenge independent of any hidden witness tape. It does not yet establish that obtaining the capability requires a globally consistent selection.

Do not run fixtures of the coupled construction if the closest mixing attack applies. In particular, commitment binding can establish which opening a row has but cannot prevent pooling genuinely disclosed openings. No degree, basis, parameter or source-pad experiments.

## Explicit source-side re-challenge

Let x be the canonical, fully bound bridge statement and R_x the unchanged finite original relation, including each of the three sufficient OR grounds. Assume a known polynomial upper bound on its certificate length and checker run time for the applicable window. Use the existing original checker semantics to define its deterministic bounded Boolean circuit V_x; the following is a circuit-level construction, not an implementation or new review of that checker. Canonical input parsing, relevance/maturity, exact work, complete carrier authentication, and withdrawal/native context are part of V_x. Pad shorter certificates canonically and reject invalid encodings. No alternate easier witness relation.

Represent the circuit by fan-in at most two gates and ordered wire IDs (constants and input bits are explicit). Let T_g be the canonical list of satisfying local input/output tuples of gate g. It has at most four rows for a deterministic two-input Boolean gate. Publish the checker descriptor D, its context, and a Merkle root A of the ordered leaves
  L[g,j] = H("source/table/v1", context, H(D), g, j, encode(T_g[j]), r[g,j]),
with independently sampled lambda-bit salts r. Canonical encodings, leaf/node domains, lengths and tree shape are fixed. The two challenges are 0 and 1.

Build_R(x):
  Generate r for every table row and compute A.
  Return A and z0 = (D, all ordered salts). No witness input.

Verify_R(A,0,z0):
  Reconstruct the checker from x, compare D exactly, reconstruct its ordered tables and A from the salts, and compare the fixed root.

Rechallenge_R(A,z0,w):
  Evaluate V_x(w) deterministically. If it rejects, return failure.
  Select the unique row corresponding to the actual input bits and output bit at each gate.
  Return z1 = (canonical w, ordered selected row indices, salts, Merkle authentication paths).
  For inputs and constants, use the values directly prescribed by w and x.

Verify_R(A,1,z1):
  Check canonical w; reconstruct D and the allowed local row for each index.
  Check every opening against A with exact leaf index and context.
  Assign one Boolean value to each wire: reject every disagreement between occurrences.
  Bind the input wires to x and w, all constants to D, and final output to 1.
  Accept only if all gates and checks hold.

Completeness: for every qualifying ORIGINAL w, evaluation picks actual rows from the same published A; all wires match by determinism. There is no requirement that different valid witnesses have the same row selection, salt list, or trace.

Extraction: a successfully verified challenge-1 response itself contains w. By topological induction on the gate list, the consistent row assignments equal V_x(w) and its output is 1. This is straight-line extraction, including for classical output of an arbitrary QPT adversary; there is no rewinding and no quantum proof-of-knowledge claim. Root binding is needed for the commitment interpretation, but not to conclude R_x(w) when the checker semantics are independently enforced. Special soundness of a pair of 0/1 transcripts is consequently trivial. Multiple independent repetitions do not change this fact. This is intentionally not a zero-knowledge proof protocol; it is only a re-challenge format.

Size and time are polynomial in the bounded checker size m and lambda: O(m) rows and salts, O(m log m) individual Merkle path nodes, and deterministic evaluation/verification polynomial in m. No evidence is sent on chain. No claim of practical concrete size or actual BTC/SYS circuit execution.

The full source-side initial view (A,z0) can be sampled exactly without w or the capability; the simulator invokes Build_R(x) itself, with the same public hash interface and fresh coins. This is exact distributional identity, including coherent distinguishers, conditional on x, auxiliary information and any correlated external setup fixed before these fresh independent coins. For later supplied actual witnesses, honest challenge-1 transcripts can likewise be computed using the same public z0. This is not simulation of unknown-witness source openings. Nor does it cover arbitrary correlation with a capability branch, native VK, maliciously selected salts, or a joint capsule. It makes no programmed-QROM or concrete hash hiding claim. In particular every table opening is public once z0 is published.

## Candidate transfer: authenticated opening coverage

Try a different coupling to the preceding OR proof composition. Take total challenge e fixed, initial original branch u=0 and capability branch v=e. The honest original witness can now really change u to 1 against the same A, forcing v'=e xor 1. To avoid a secret response evaluator, build a fixed capability Merkle tree whose opened records suffice to reconstruct the valid changed response z_S' for the same A_S, then use public row-to-record associations and authenticated multiproof assembly as the transfer mechanism. Grant for this test that the capability proof and special-soundness extractor are independently available, that its fixed original response is soundly formed, and that the capability tree is correctly bound to them and the native context. These are not newly established assumptions.

Build would attach a record set B[g,j] to each original-table opening. Rechallenge for w provides its selected rows I(w). The proposed Transfer would reconstruct the changed capability response from the union U(w) = union_{(g,j) in I(w)} B[g,j]. Use an authenticated Merkle union/coverage reconstruction, not a sum of secret coefficients. Require that U(w) suffices for every qualifying w, regardless of which OR branch, source state or row choices they use. The intended public verification and extraction then yield the frozen s, not a freshly selected signature. The builder may generate the capability records from s, not w.

Selection check rejects the proposed coupling BEFORE implementation: z0 supplies all row openings, including ones not chosen by a consistent trace. If obtaining B[g,j] requires only that row's authentic opening and public capsule data, an attacker runs that access algorithm for every row. Its union U_all contains U(w) for every w. For a monotone coverage reconstruction (explicit record indexing and assembly, or ordinary Merkle multiproof union), extra valid authenticated nodes cannot prevent recovery: reconstruct missing leaves from available records or discard surplus records by their public indices. The attacker obtains a valid changed response whenever any qualifying w would enable coverage. It can use the fixed original capability response and run the same special-soundness extractor. This is a hard-TRUE attack with no need to know a qualifying w or forge an opening; no need to claim FALSE coverage universally. It applies even if the source commitment is perfectly binding and the source transcript extractor is exact. It applies to this coverage proposal, not to every possible nonmonotone computation on selected row indices.

If B[g,j] cannot be obtained from a single public row opening, but needs hidden setup data released by global source consistency, then Transfer has not been implemented. If the public assembler first runs Verify_R before returning otherwise accessible records, the adversary skips that honest-code condition. Authenticating the union itself proves origin of records, not that there is a single consistent selection giving it. Adding a commitment to w after Build, or an index hash over the full selection, may authenticate a proposed trace but does not generate a changed response. A nonmonotone, selection-specific hidden correction would need its own construction and joint proof; do not recycle R327 low-degree coefficients or R289 split masks here.

Thus the nearest prior mixing regression applies to the attempted *coupling*, despite the real first-message/re-challenge construction. Reject before writing code, generating fixtures or testing parameter variants. The exact simulator for the independent source transcript cannot be promoted to simulation of the joint capsule. No full Build_inc/Open_inc, no full-public security or arbitrary native forgery reduction.

## Handoff

In a future proof-transfer design, the public original-branch re-challenge need not be postulated as a trapdoor: the above explicit (non-ZK) format gives it for any unchanged bounded checker. It does not provide any secret entropy not present in the original evidence or any secret setup correlation. Avoid spending another run on table/row count, Merkle proof packing, or repeated challenge-0/1 protocol variants. The specific remaining equation is a classical-PPT Transfer(C,w,z1) yielding the changed response of the fixed capability branch, whose security rests on the global ORIGINAL witness rather than on opening coverage, and whose joint view with z0 and the original capability response is simulatable/provably secure. The extractor must give the exact fixed capability or an explicitly equivalent safe native capability; extraction of w alone is not success.

No modification of source predicates, LC maturity/ancestry or R316/R225 scope. No tests executed; this is an analytical construction of a limited source-side operation and preimplementation rejection of the proposed coupling. No native signing, deployment, agents, or full-public QPT security claim. No top-level PR comment warranted. Publication is preservation only.
