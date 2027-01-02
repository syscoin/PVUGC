# Whole-source partial transformation release and masked reachability preflight — 2026-12-01

Nonqualifying analytic construction/repair; no completed WKEM or ordinary PR progress comment.

## Scope and selection

Start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head cb38c1eb06192835493118bc3beb528c97808fc9. Read PR metadata, recent substantive discussion (including R225), exact head commit filename and SOURCE_GLOBAL_TAG_RECURSIVE_ROW_PREFLIGHT_20261201.md (blob ef97f8f08d4a61a3339a8c80a66463788e147c50), SOURCE_MPC_TWO_VIEW_COMPLETION_PREFLIGHT_20261201.md, SOURCE_PLANTED_XOR_CLAW_LIFT_PREFLIGHT_20261201.md and SOURCE_ATOMIC_HASH_QUERY_COVER_PREFLIGHT_20261201.md. Narrow commit searches for hash chain, WOTS, Winternitz, convergent, Barrington, Schreier, permutation program, consistency group, branching program and reversible frame returned no hits; not an archive-wide novelty claim. Rechecked unchanged head and absent destination (404 NOT_FOUND). No web, unrelated repo access, executable checker, subagent or measured research duration.

The missing operation is a pre-witness classical-PPT Build_inc(x_W,sigma_cancel), and public Open_inc(C,w) that returns the identical safe native capability for every qualifying ORIGINAL witness, with arbitrary QPT full-public FALSE/hard-TRUE recovery and accepted-forgery security. Here V_x is the complete bounded original three-ground verifier, not a substituted predicate. Treat its full Boolean circuit as given; no new claim about Core consensus or the source relation.

Mathematical change: instead of independent occurrence labels, low-degree additive coefficients or invertible hidden group frames, represent each local constraint as a NONINVERTIBLE partial transformation, with a single exact target transformation for all globally consistent accepting choices. Lost domain points never reappear; row multiplication is ordered and noncommutative, and arbitrary frame permutations globally relabel all domain points at each stage. This avoids using an inverse for a row, an affine coefficient extractor, or an independently delegated correction tree. Test whether a public masked partial-map sampler/decoder plus the invariant target support supplies the full source gate. A reversible-group version is rejected before implementation because public inverses and unrestricted word generation do not enforce the ordered source word. The following variant deliberately removes these inverses. Do not infer security merely because a valid ordered word is globally consistent.

## 1. An actual serialized correctness compiler

Write the bounded V_x circuit as constraints on its input and intermediate Boolean wires: public input/constant constraints, one local truth-table constraint per gate, and the acceptance wire fixed to 1. Introduce distinct variables for intermediate wires, not new free source witness inputs. Each constraint has constant arity (compile to bounded fan-in). A globally consistent choice of one satisfying local row per constraint is equivalent to an actual original accepting witness plus its uniquely evaluated trace. A constraint with repeated variables must have one well-defined bit per distinct variable in its row. Drop unused variables (or assign canonical zero and recover them separately). A constraint with no satisfying row can be handled as an immediately known FALSE instance; assume nonempty rows below. The ordered sequence of constraints is fixed publicly at setup.

Let r be the number of distinct wire variables and let D be a DISJOINT UNION of r copies of {blank,0,1}. For every constraint j and satisfying row a, define a partial map F[j,a]:D -> D on the i-th copy as follows:
* If variable i is absent in the constraint, use the identity.
* At its first but not last occurrence, the map is defined only on blank and sends blank to the selected bit a_i.
* At an interior occurrence, the map is defined only on a_i and sends it to a_i.
* At its last but not first occurrence, the map is defined only on a_i and sends it to blank.
* At an only occurrence, the map is defined only on blank and sends blank to blank.

An undefined value stays undefined under subsequent composition. All these maps are partial injections; they do not have total inverses. For any sequence of satisfying local rows a=(a_1,...,a_m), define the composite F_a = F[m,a_m] o ... o F[1,a_1]. For each variable, its first occurrence eliminates the nonblank domain points, the intermediate/last checks eliminate its surviving blank-origin path exactly if any occurrence selects a different bit, and the final occurrence restores the blank. Therefore F_a is a submap of the fixed target B={(blank_i,blank_i):i=1,...,r}; it equals B if and only if all the choices are globally consistent. A full target product corresponds to an actual original accepting source trace, not just the consistency of separate gate rows.

Build, before future certificates, samples independent uniform permutations pi_0,...,pi_m of ALL 3r domain points (not necessarily preserving coordinate blocks). For each row publish the explicit partial-map table

    P[j,a] = pi_j o F[j,a] o pi_(j-1)^(-1).

Use a canonical serialization listing each public domain point's destination or an undefined marker. Define the hidden target table

    B* = pi_m o B o pi_0^(-1),
    pad = KDF(ctx, Encode(B*)),
    E = sigma_cancel XOR pad.

KDF gives exactly the capability length; domain separation and ctx include claim/statement/capsule, native VK and message. Publish P tables and E, erase/protect masks. There is polynomial overhead O(m r) table entries for constant-arity rows, with O(log r) bits per entry, plus the mask generation and native pad.

Open(w) computes the original V_x trace, chooses its local rows and composes the P tables in order. For every qualifying original w, all intermediate permutations telescope and the product is exactly B*. Hash its canonical serialization to recover sigma_cancel. This is a literal serialized PPT correctness construction with one fixed pad and no per-witness setup, hidden evaluator, online party or canonical common source witness. The honest check of V_x(w) does not provide security.

## 2. Full-public attack by relational union: no inverse, frame recovery or trace extraction

The attacker treats each published partial-map table as a binary relation between consecutive copies of D. Form the relation U_j = union over rows a of P[j,a]. Compute ordinary Boolean relational composition U = U_m o ... o U_1 using dynamic reachability. No inverse, private permutation, group generation, linear span, representation supplied by another adversary, or source hash break is used.

Relational composition distributes over union on both sides. Inductively,

    U = union_(all row sequences a) (P[m,a_m] o ... o P[1,a_1])
      = union_a (pi_m o F_a o pi_0^(-1)).

Every F_a is a submap of B, even for inconsistent rows. Thus U is always a submap of B*. If V_x has ANY qualifying original witness then some F_a=B, so U contains B*, and hence U=B*. This equality holds for every choice of frame permutations, even completely dense arbitrary nonlinear relabelings of the 3r points. It also holds for some FALSE constraint systems, when each individual variable has a globally occurrence-consistent row selection but the selections for different variables cannot be combined. For example, four two-variable clauses excluding each of the four possible assignments separately are globally unsatisfiable, yet each variable can consistently take 0 with a separate choice of satisfying rows across clauses. This example is a diagnostic for the compiler, not a claim of an admitted FALSE original Bitcoin/Syscoin instance with that property.

Compute U by initializing the identity relation and composing with U_j one layer at a time; naive Boolean matrices cost O(m (3r)^3) time and O(r^2) working space, polynomial. On every hard-TRUE instance U is exactly the serialized hidden target partial map. Recover the dealer's *exact* sigma_cancel by E XOR KDF(ctx,Encode(U)); the full public native VK/message, auxiliary information, related capsules, source commitments and retained source coins do not invalidate this attack. No source certificate was needed to compute the target. Any extraction theorem for this construction would consequently give a source witness finder from the public setup distribution on hard-TRUE instances; on distributions where honest setup (including native capability generation) is independent of a witness and efficiently sampled, this contradicts the stipulated hard-TRUE search hardness. This is a classical polynomial attack, hence also available to QPT. It is not a QROM theorem or a claim of hardness of a particular deployed chain state.

The mathematical distinction is between the ordered word predicate F_a=B (which DOES enforce global consistency for a single word) and public access to all transitions (which allows one different word for each surviving domain point). Arbitrary global relabeling of a polynomial explicit domain cannot remove this closure. This is not the low-degree private-coefficient attack, and does not rely on frame inversion. It is a form of coordinate splice at the level of relational reachability, and establishes that the claimed noninvertibility does not actually avoid the closest cross-trace family. Reject before implementing fixtures or changing the number of points, masks, KDFs or coefficients.

## 3. Repair attempt: single jointly authenticated state, not a disjoint union

Replace D by the CARTESIAN PRODUCT S={blank,0,1}^r, use the same local transitions simultaneously, and define a row as undefined if ANY affected register is undefined. A sequence of rows now has a nonempty full-state path iff it is globally consistent; its whole composed map, when nonempty, has exactly the one pair (blank^r,blank^r). There is no longer an individual variable domain point for the union attack to combine. For an explicit product-state transition table the union attack still holds, but its naive representation/algorithm is exponential; more importantly Build is exponential too. Do not implement the table.

Try to serialize the masked product map using hash-only permutation circuits. Let pi_j be a keyed permutation on encoded full-state bitstrings, e.g. a conventional hash-based Feistel permutation, and define partial row programs

    T[j,a](z) = pi_j( F[j,a]( pi_(j-1)^(-1)(z) ) )

with undefined propagation (restrict to valid encodings). This is classical PPT in circuit representation, and honest Open starts at pi_0(blank^r) and applies the selected row programs. The fixed secret endpoint would be pi_m(blank^r), with pad KDF(ctx, endpoint). The exact terminal point is known to Build. As serialized ordinary circuits, however, the descriptions contain the mask keys and inverse/forward calls. The attacker can read pi_m's key or run its public forward subroutine on blank^r and compute the endpoint directly. This attack applies without a valid source trace. Even forward-only disclosure of pi_m, independent of inverse disclosure, suffices. Hiding the subroutine/key in a black-box program is not a classical serialized algorithm and assumes the missing cryptographic primitive.

A distinct one-way-label repair is to set L_j(s)=H(ctx,j,k_j,Encode(s)) with independent secret k_j and publish row tables that do not disclose k_j. The required public transition is

    T[j,a](L_(j-1)(s)) = L_j(F[j,a](s))

on every valid reached state (and must not deliver the actual terminal label for undefined/inconsistent sequences). Publishing L_j's seed makes the terminal label public; keeping seeds secret leaves this exact transition unimplemented except via a table on the relevant state space. There is no justified polynomial bound on the number of distinct reached states for the full verifier. Replacing the target label by a public hash of the previous label and local row yields a history-dependent terminal label; distinct accepting witnesses need not reach the same dealer-selected endpoint. That would reintroduce the latest global-tag correction equation, so reject this variant without another tree/correction experiment. A compact implementation with keys not readable from public descriptions and an independently justified joint simulation would be needed; it has not been constructed.

The Cartesian-product change is an exact global-consistency repair at the mathematical state-machine level, NOT a PPT cryptographic repair. It makes all-or-nothing state transitions explicit and identifies the exponential/secret-frame boundary without claiming a generic lower bound. Do not proceed by a tensor product expansion, larger register set, different finite permutation masks or another affine basis; those do not solve the serialized hidden transition.

## 4. Precise handoff

The only surviving operation of this route would be a truly serialized PPT hidden-frame/whole-state transition evaluator with all-or-nothing consistency and a dealer-known accepting endpoint that is NOT directly evaluable by inspecting any public row program. Its construction must avoid pointwise union recovery without an exponential Build or hidden ideal program. Its simulator must jointly account for all rows, endpoint ciphertext, original source data, context/native VK/message, retained coins, related capsules and selective openings; arbitrary QPT recovery and accepted native forgery (including alternative same-message signatures) require a reduction without volunteered traces. No such evaluator, simulator or native release security proof was supplied. The explicit polynomial construction is broken; the whole-state repair is only a semantic compiler.

Preserve the three independently sufficient original grounds, exact relevant BTC work, finite authenticated burn refutation, qualified Syscoin incompatibility/tag-fault and actual LC depth, R316 correction, R225 slot-global versus activation-bound native scope, N-of-N preauthorization/erasure and pre-funding graph/capsule correctness and DA. No online release authority, new Core/deployment claim, native signature implementation or generic hash-only impossibility.
