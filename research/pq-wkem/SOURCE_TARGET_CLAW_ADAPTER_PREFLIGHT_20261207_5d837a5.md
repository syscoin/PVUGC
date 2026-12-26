# Original-source target-claw adapter and hidden-opening repair preflight — 2026-12-07

NONQUALIFYING. Research notes only, no ordinary PR comment. This does not implement the missing release gate. The serialized adapter below is an attempted alternative, not a new cryptographic assumption or a claimed general impossibility.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open, draft, unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, initial and rechecked head 5d837a55f46189396f5aee329e99c13196eded54. Read metadata, last three substantive discussion entries through R225, and exact prior note GLOBAL_WITNESS_SHIFT_INVOLUTION_PREFLIGHT_20261207_dce77a1.md (blob 451a9a84cb41f8fd247d7e9966d59679a85486ac). Narrow commit-message searches for secret sharing, chameleon, collision adapter, claw and lossy returned no results; not a novelty guarantee. No entire PR diff, web, new Core assertions, source change, native signing or agents. Destination on rechecked head returned NOT_FOUND / HTTP 404.

Missing operation is to serialize a classical-PPT transformation that lets any qualifying original certificate recover the same frozen native cancellation capability, with an arbitrary-QPT full-view simulator/extractor. The mathematical change tested here is to turn the COMPLETE original source relation directly into a public target-claw function, then try a hidden-opening hash encapsulation using the claw. Unlike the preceding global-shift preflight, the source adapter itself has no private interpreter, secret reversible frames, or occurrence labels, and the claw on the source branch contains an entire original certificate. Unlike R327 it is not a private coefficient evaluator. We attempt the collision-to-key transfer as a concrete serialization and analyze both its public recovery and useful completeness. No local-label or affine variant is tested.

Let x be the actual claim-bound source statement and R_x its bounded original canonical verifier, retaining the three independent OR grounds (greater exact relevant BTC work, finite authenticated burn refutation, qualified SYS inconsistency or tag fault at LC depth). All original anchor, relevance, burn, amount, recipient, reserve, replay, window, maturity and deadline checks stay in R_x. Type and length encode witnesses injectively. We do not instantiate a new source verifier, change the relation, or infer any new Core behavior. ctx includes all required binding, exact native message and checking key, and a distinct capsule ID. In the following mathematical model, H0, H1 and H2 denote disjoint random-oracle namespaces, distinct from the source and native ones. H0 and H2 output k bits, H1 outputs the fixed L-bit length of the safe cancellation capability S. Use canonical domain/length encodings. All source, native and auxiliary data precede and are independent of the fresh random k-bit r; any dependence on S itself is included in the native baseline. This is an honest single-target QROM preflight, not a theorem about concrete SHA.

## 1. Fully public target-claw adapter

The attempted serialized capsule is:

    Build(x,ctx,S):
        r <- uniform {0,1}^k
        y = H0(ctx,r)
        E = S XOR H1(ctx,r)
        return C = (x,ctx,y,E)

    F(C,t,v):
        if t == 0 and len(v) == k:
            return H0(ctx,v)
        if t == 1 and Canonical(v) and R_x(v) == 1:
            return y
        if t == 1 and Canonical(v):
            return H2(ctx,v)
        return failure

F is a public classical-PPT program with all constants explicit. Build can evaluate the target on the dummy branch without any source witness. Every qualifying original w is an alternate preimage F(C,1,w)=y, irrespective of which ground succeeds or its intermediate state. The full input (1,w), not just a Boolean success flag or a local trace fragment, is the source-side opening. The two branches are disjoint. The dummy opening (0,r) is not public. This is a target-preimage construction, not an ordinary native hash collision.

There is a useful distinction between the security of a target opening and the security of the intended capsule. If an adversary outputs an accepted target opening on the source branch, checking R_x directly extracts the original certificate or the output is an invalid-witness target hit H2(ctx,v)=y. Under the stated fresh-domain QROM independence, the probability of the latter is at most 2 q_2 2^(-k/2) + 2^(-k), with q_2 quantum H2 queries (loose bound). To see this, condition on y and the independent data, sample G uniform at every address over all k-bit outputs except y, then independently replace each G value by y with Bernoulli probability 2^-k. This yields a uniform H2. In the G-prefix hybrid every query state is independent of the replacement set, and expected squared mass on the set is 2^-k. The unitary difference at each replacement has norm at most twice the square root of this mass. Jensen and telescoping bound the change in output-event probability by 2 q_2 2^(-k/2). In the G experiment, a final classical guessed address hits the independent replacement set with probability 2^-k. Include all queries to this fresh namespace, not just those attributed to F. This is a bound on a concrete classical output, not extraction from an arbitrary key-recovery algorithm.

A source opening can be checked publicly and is already original evidence. The reduction does not rely on a private oracle, a volunteered internal representation, or intermediate-label consistency. But a claw does NOT automatically reveal r or H1(ctx,r).

## 2. Attempted collision-to-key transfer and joint-view simulation

The proposed missing operation was to use the common image of F to transport the dummy-branch decryption key to the source branch. The natural common-image KDF has explicit Open:

    Open_image(C,w):
        z = F(C,1,w)
        if z != y: return failure
        return E_image XOR H1_image(ctx,z)

where Build would instead use E_image = S XOR H1_image(ctx,y), with a separate KDF domain. This is correct for every source witness, but because y is public, anyone computes the pad without a witness. The check in Open_image is optional honest code, not cryptographic source authentication. Reject this variant before running fixtures.

The hidden-opening repair is the original Build above: E = S XOR H1(ctx,r). A legitimate Open would need to convert the target claw to H1(ctx,r), without r. It is not enough to hash w or hash a representation of the collision: those are different KDF addresses. Here a direct full-public QROM comparison establishes the extent of the failure, even when an honest caller is explicitly GIVEN an original certificate w.

Sample r uniformly, y uniformly in {0,1}^k, u uniformly in {0,1}^L, and let E=S XOR u. Program H0(ctx,r)=y and H1(ctx,r)=u; sample all other oracle values uniformly. This has exactly the real Build distribution. The full explicit evaluator F is computed from public x,ctx,y and the oracles. In the independent experiment, instead sample both H0,H1 without programming. The serialized C, the native VK/message, the actual witness supplied as auxiliary data, and the full program F have the same explicit form. In that independent experiment r is independent of all of these, and of the entire adversary query state.

For any QPT A (including a proposed Open) making at most q queries to H0 and H1 total, compare the programmed and independent experiments by a prefix hybrid. At each changed call the pre-query state has the independent prefix, and expected squared mass on the hidden address is at most 2^-k. Use the unitary norm bound 2 sqrt(mass), Jensen and the triangle inequality; no rewinding or query log. Thus for any fixed efficiently testable native acceptance/recovery event,

    |Pr[win_real] - Pr[win_independent]| <= 2 q 2^(-k/2).

This includes queries made inside the public F and arbitrary joint coherent calculations. If A is given an original w independent of r, F(C,1,w) returns the public y; this does not affect the hidden-address bound. In the independent experiment E is a uniform OTP ciphertext independent of S and of the other explicit public data, apart from native correlations already present. Denote by p0(w) the probability of the target native acceptance/recovery event in that experiment with w given. For a uniform independent L-bit payload with exact recovery as the event, p0(w)=2^-L. For an actual native signature the baseline is separately required to be small; if w or a sibling already reveals the same native capability, no such claim follows. Ordinary EUF alone is not an exact/same-message recovery theorem.

Hence the hidden-opening candidate can satisfy a strong hiding statement precisely because it cannot provide useful completeness. If original evidence alone cannot independently forge the native capability, then even an honest evaluator supplied with the entire original certificate cannot decrypt in practical time. The public target-claw extractor does not turn a key-recovery event into a target opening. This is a failure of the attempted collision-to-key adapter, not a proof against nonblackbox constructions or source-specific WE in general.

## 3. Repair preflight: related target images / challenge-indexed openings

Could one use a chameleon-like family of target images to permit rekeying without publishing the dummy opening? Try y_z=H0(ctx,r,z) with salt z, and F_z(C,1,w)=y_z on valid w. A polynomial explicit table of (z,y_z) is samplable by Build and yields exact source openings for those salts. But the entire image vector is public; every pad computed from the published image vector and public context is likewise public. Giving a prover an adaptive salt z derived from its original evidence does not let the existing table return H0(ctx,r,z) at new z. In the independent-hash experiment the fresh r remains hidden given the programmed table; with disjoint salt encoding and p prepublished salts, the same query hybrid bounds distinguishing a table of p programmed values from independent values at the hidden r prefix (the changed subspace is contained in the addresses with that prefix). No p multiplicative loss is required for this loose query bound. Any extra nonpublic target value at a new salt needs its own independently implemented evaluator. A public seed that simply generates every target image reveals the images to everyone, while a seed that enables only valid-source-dependent evaluation is the missing gate. Neither is a concrete transfer. This repair fails at selection; no table-size or salt sweep is useful.

A native-signature transfer via an F collision has a separate type mismatch. F is a derived off-chain function, not the fixed native hash/signature verification function. Publishing a usable signature for the actual native cancel message already grants cancellation. Substituting a harmless message and trying to transfer its signature by an F collision has no justified relation to native verification; it would require a native forgery or actual relevant native hash collision, not merely the derived target opening. A new on-chain verifier or changing native hash is excluded. This is not a claim that every witness-based chameleon construction is impossible.

## 4. Handoff

The attempted alternative eliminates local-splice ambiguity at the explicit source-claw interface, but the collision-to-key step fails. The exact next missing operation is an independently constructible, public, hash-only transformation from a qualifying ORIGINAL target opening to a fixed hidden native capability, rather than a publicly known target image or an independently hidden dummy preimage. The explicit target-claw construction is PPT and its restricted output extractor is justified in QROM, but no arbitrary key-recovery extractor, useful complete Build/Open, native signature or malicious setup is produced. Do not treat it as a breakthrough, or pursue related image-table parameter sweeps. The two repairs were rejected by algebra/public inspection and a static oracle hybrid; no executable checker or benchmark was invoked.

Original scope unchanged: one initiator, any original qualified challenger, all three OR grounds; R316 only coverage regression; no Core/source/deployment assertion. Full source admission, claim/anchor bindings, graph/capsule binding and preauthorization, pre-funding correctness/DA, one-honest N-of-N erasure, native same-message exposure, independent auxiliary/multi-capsule security and explicit R225 endpoint choice remain obligations. No online release authority, on-chain proof verifier, generic NP or concrete-SHA theorem. No policy/safety denial encountered in reads. Preserve this note only, no ordinary PR comment.
