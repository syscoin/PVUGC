# Root-scoped pair joins — construction preflight

Date 2026-12-20 local. Actual starting PR: syscoin/PVUGC #1, open/draft/unmerged, research/pq-wkem-validation-20260918, ae3a5f2fb04db4515ebd6b0ac1e411fbdb7a573a. Read PR metadata and recent returned substantive comments including R225; read latest head commit filename and exact CHALLENGE_TRANSPLANT_PREFLIGHT_20261220_dff1f12.md, blob 2c45c6be69dd129d8c105dc93cdaa8e320a235d3. Bounded same-repo commit-message searches for tweak, self-garbling, witness commitment returned no results; not a novelty proof. Target path checked absent at start (404); PR head rechecked unchanged. No external search, Core source claims, actual consensus fixtures, native signatures, or computational tests. This is analytic candidate selection, not an implemented cryptosystem.

## Operation and change before implementation

Need one classical-PPT serialized capsule for the entire ORIGINAL relation R_x, yielding the same frozen safe native cancellation capability from every qualifying original witness. Keep all three independent grounds, exact context and authentication, no future source issuer or source-witness-dependent Build. R_x denotes the bounded deterministic verifier with the actual policy, not a new easier predicate. No change to endpoint scope or R225.

The previous challenge-transplant approach required a cross-relation response translator; instead try keeping all computation inside the source relation and binding *every* wire label to a complete witness commitment r. The mathematical change from occurrence-local labels or independent per-input masks is a same-root two-port join producing an output token for that very root, not a reusable semantic label. A public, domain-separated hash commitment r=H(trace,ctx,w) could bind a canonical serialized complete witness or trace. Even if binding is sound, r alone certifies neither R_x nor any wire value. Attackers can choose r for arbitrary invalid witnesses. Root binding is intended only to prevent mixing states belonging to different executions, not to replace verification.

Assume temporarily that a label L_i,b(r) can be computed from the relevant original input or preceding gate result only, and that opposite semantic labels at a fixed r are inaccessible unless both corresponding actual executions at that same r exist. This is an unimplemented premise; ordinary public Merkle-opening checks do not enforce it cryptographically. Analyze the join and its public serialization even under this favorable premise.

For binary gate g with predecessors p,q and row (a,b) with c=f_g(a,b), a candidate public port evaluator should compute

    U_g,a,b(r,L_p,a(r)) = M_g,a,b(r)
    V_g,a,b(r,L_q,b(r)) = M_g,a,b(r) XOR L_g,c(r)

where M is an independent lambda-bit keyed mask function, with typed domains for gate, row, occurrence and capsule. Matching-root XOR yields the root-specific output L_g,c(r). Independently random masks at distinct roots would foil the most immediate split-root cancellation, conditional on the joint distribution of all other material. Unlike a fixed row key, the join should not grant a callable capability for another r. Each row for the same semantic output must yield the SAME L_g,c(r) at that root so downstream fanout can use one label per wire/value/root. Final accepting label must analogously release the same native payload for every root, not simply a root-specific random value. No security asserted from the conditional mask argument.

## Explicit serialization attempt 1: fixed row key plus root-derived output

A compact alternative would choose K_g,a,b independently of r, make U=M(r), V=M(r) XOR K, and publish E_g,a,b = Enc_K(s_g,c) for the seed of a root-specific label PRF. Opening a matching row recovers s_g,c, then computes L_g,c(r)=PRF(s_g,c,r). Build need not enumerate roots; all rows with output c could encrypt the same s_g,c. This is classical PPT *assuming* public port converters. However:

    (U(r0), V(r0), E) -> K -> s_g,c
                                     -> PRF(s_g,c,r1) for any r1.

Thus even perfect matching-root soundness of the two-port XOR is not sufficient. A row legitimately exercised for one invalid full witness can issue its result at every other witness root without authenticating the inputs at those roots. In the multi-evaluation setting many local rows are intentionally reachable although no complete accepted execution exists. The attacker is not required to call the honest Open, which would check r0=r1. A tag on E, a MAC under K, or domain separation of the PRF does not protect the exposed seed. If E instead encrypts a root-indexed evaluator using K, the holder may read its implementation and invoke it at any r. The same issue occurs if the row unlocks a fixed downstream seed rather than returning the row key directly.

This is a portable local authorization, not evidence extraction, and it would reintroduce the recorded occurrence-mixing attack. Reject before fixtures or implementation. It is not a counterexample against the actual light client.

## Attempt 2: pointwise masks, direct root-bound output, no reusable seed

Retain the original U,V equations. In an ordinary hash-PRF implementation Build can choose independent seed m for M and seed l for L_g,c. But serializing the evaluator for V(r)=PRF_m(r) XOR PRF_l(r) as code with both seeds lets the recipient evaluate L_g,c at all roots directly. Replacing that code with a public seed for a separate hash PRF does not provide the required pointwise correlation; independent keys do not in general satisfy a prescribed XOR identity. Replacing labels with affine key-homomorphic functions would require new security in the model where adversaries know many correlated outputs and can choose roots; R327's low-degree evaluator route is explicitly excluded. Do not sweep it.

A public tweak of base labels also fails: if L_i,b(r)=L_i,b XOR H(tweak,ctx,i,b,r), the known mask can be removed and all root labels transport through the base label. If instead L_i,b(r)=H(tweak,ctx,i,b,r,L_i,b), the public-mask inversion shortcut is absent, but the conventional encrypted gate row

    C_g,a,b(0) = L_g,c(0) XOR H(row,ctx,L_p,a(0),L_q,b(0))

does not supply

    C_g,a,b(r) = L_g,c(r) XOR H(row,ctx,r,L_p,a(r),L_q,b(r))

for arbitrary new roots. The second hash input is generally different from the first, and no public translation identity follows from hash preimage/collision resistance. In an ideal independent random-function model, the two distinct hash outputs are independently sampled prior to the relevant queries; concrete SHA is not thereby proved ideal. Giving the translator the hidden labels to compute the new row pad is not a hiding construction. Giving it a fixed row seed has the portability problem above. A new joint simulation argument would be needed for any more structured translator. This is not a general impossibility claim for nonlinear translators.

One could derive output labels by H(row,ctx,r,L_p,a(r),L_q,b(r)) directly from the two root-bound inputs. This avoids the public correction entirely for a single row, but outputs for different input rows having the same c are generally distinct. To use them as downstream labels requires either an explicit row-normalization mechanism or propagation of all provenance variants. In the latter direct-enumeration scheme, a binary disjoint-input tree with all truth assignments allowed has 2^n possible input assignments at n leaves; if labels encode full distinct row histories (without merging), setup that explicitly enumerates all such histories cannot generally be polynomial. At a fixed r there is just one honest execution; this is a statement about the setup enumeration strategy across roots, not a universal lower bound for implicit evaluation. Hashing the provenance does not construct the missing normalization. A public canonical label computed solely from (r,g,c) would be obtainable without the inputs. Accordingly do not implement explicit row-history enumeration or public-label normalization.

## Concrete next criterion

A candidate worth implementing must supply classical-PPT serialized data for the paired converters (or a different actual nonlinear join) such that all fanout ports and all truth rows produce the appropriate SAME root-scoped token when invoked on valid preceding tokens, yet never confer an unrestricted seed or a transferable row authorization. It must also instantiate the input labels from original certificates rather than from an honest-code assertion about a commitment opening. Finally it must implement the root-dependent accepting-token-to-common-native-payload operation without exposing a root-independent portable seed before acceptance. These requirements are jointly necessary; supplying only a root-salted label family or a pair of ideal PRF evaluations is not an advance.

In the simulator, many locally reachable rows across invalid traces are allowed; they need not be rare and cannot be simulated as independent hidden labels once their seed or reusable row key is exposed. A joint QPT simulator must handle public serialized converters, native VK/message, related capsules, auxiliary information, chosen roots and malicious source-coin retention. An arbitrary QPT recovery need not output a row, a representation or any commitment opening. Even perfect individual root-binding or independent-mask security would not prove the required extraction/independent-break statement for the complete public view. There is no such proof here.

No change to the original relation, tag/maturity policy, endpoint assumptions, or activation scope. No implementation or tests claimed, no ordinary PR progress comment, no deployment or qualifying constructive result. Preserve solely as a candidate preflight and exact handoff; do not spend another run on fixed row-key portability, public XOR tweaks, or naive independent-PRF replacements.
