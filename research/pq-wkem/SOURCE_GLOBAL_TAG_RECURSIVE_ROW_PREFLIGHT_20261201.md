# Global exact-witness tag and recursively delegated row authentication — 2026-12-01

Nonqualifying, analytic construction preflight; no WKEM, no ordinary progress comment.

## Scope and selection

Actual start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head ce074309a52cc3f1488e68c29bb1990b950195f2, tree c27f7cbbbd8a52c4f593854304343fc66d1b99cc. Read PR metadata, recent substantive comments (R225 etc.), exact head filename, SOURCE_PLANTED_XOR_CLAW_LIFT_PREFLIGHT_20261201.md (blob 1377eaf126603f564be99694a1b6ba418e464dc7) and SOURCE_MPC_TWO_VIEW_COMPLETION_PREFLIGHT_20261201.md. Narrow commit searches for nonmalleable, non-malleable, split-state, residual, randomized encoding, recursive correction, tag tree, GGM tree and path-labelled returned no matches; not an archive-wide novelty claim. Rechecked head and absent destination (404 NOT_FOUND). No web, unrelated repo, checker execution, subagents or duration claim.

Missing operation remains a classical-PPT pre-witness Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) with the same fixed native capability for every qualifying original w, plus joint full-public FALSE/hard-TRUE arbitrary QPT recovery and accepted-forgery reduction. V_x below is the complete bounded original three-ground verifier, not an easier source language.

Mathematical change: attempt to replace occurrence-local reusable labels by a *single exact canonical whole-witness tag*, with independently bit-restricted input keys and hash-only recursively delegated row ciphertexts. Unlike an occurrence label or an independently selected salt, the tag is the entire fixed-length witness encoding (so a holder cannot pick two different tags for two occurrences and call them the same tag). Let intermediates be path-specific instead of insisting that all rows with the same semantic output agree for a given tag. This is intended to avoid the R289 cross-tag mixing and avoid an exponential table of per-tag gate corrections. Before scaling, check whether actual row authentication and the common terminal capability survive this change. No low-degree private-coefficient evaluator, independent planted puzzle, or independent-label-only security claim.

## 1. Serialized input-key attempt

Let T be the fixed-length canonical bounded witness encoding of length n, including actual source evidence and all required statement bindings. Use separate hash domains and a binary seed tree F(s,b)=H(domain,s,b), lambda-bit seeds and outputs. For each wire i and desired input bit b, sample two independent root children s[i,b,0], s[i,b,1]. Interpret the secret tree for input wire (i,b) as first testing bit i, then traversing every other coordinate of T in canonical order. Publish only s[i,b,b], retaining/erasing the other child. The leaf label L[i,b](T) is the corresponding repeated seed-tree evaluation. For public input derivation use only the published child for b=T_i. Setup overhead O(n lambda); each leaf evaluation O(n) hashes. No table of all T and no online issuer.

This is an actual bit-restricted input-label derivation: the root of the wrong subtree is not published, and evaluating the public child at the same suffix does not calculate the independently selected label in the missing subtree. This observation is not a QPT reduction: later capsule correlations could leak the missing child. The per-wire order differs (each wire tests its own bit first), so it is not a shared global seed tree whose descendants are all public. Revealing one common parent seed for all input labels would immediately abandon this restriction. Honest source evaluation always knows T; all correctly addressed input labels are therefore available to any caller for that T, whether V_x(T)=0 or 1.

## 2. Recursive row correction attempt, with path-specific labels

For each Boolean gate g and input bit row (a,b), sample public independent seed P[g,a,b]. For a tag T, define p[g,a,b](T) by traversing the ordinary seed tree in canonical tag order. It is a real public PPT function with a constant number of initial seeds per gate. Try the transition

    k = H_row(ctx,g,T,a,b,L_left,L_right)
    L_out = p[g,a,b](T) XOR k.

The context includes the exact capsule/statement/native VK/message. Unary gates are analogous. Using honest bits and labels this defines a deterministic whole-source path computation; different rows may yield different L_out even when their semantic output bits agree. Because a tag represents a single complete witness, an honest caller needs only its one actual row at each gate. Thus the earlier requirement for three zero rows of an AND gate to decode to the same fixed label at each tag is deliberately dropped. This avoids that *correctness* equation, but does not establish authenticated states.

In particular a wrong semantic row chosen with the honest predecessor labels also returns a length-lambda output, and the next gate can use it. There is no validity information in the resulting random-looking label. A public caller may choose a semantic row inconsistent with the label's provenance. Checking that its announced bits are correct by separately running V_x is not cryptographic state authentication.

Repair attempt: add a second independent public seed A[g,a,b] with tree expansion alpha[g,a,b](T), and accept the row only when

    H_auth(ctx,g,T,a,b,k,p[g,a,b](T)) = alpha[g,a,b](T).

For a fixed tag and fixed reached row whose exact H_auth input has not been queried or programmed in setup, this equation holds with probability 2^-lambda in the independent random-function experiment. This remains true conditioning on the seed-tree expansion, row keys and row bodies, because the authenticator domain is independent. Consequently even an honest correctly routed tag does not pass a single fresh such authenticated row with overwhelming probability. It is not a matter of larger tag trees. The conclusion is restricted to this independently delegated authenticator, not all possible correlated hash constructions. A setup that explicitly programs a specific tag's authenticator has changed the premise; a separate proof would be needed to generate the correct correlated authenticator for every future tag with polynomial setup.

Alternatively compute alpha directly as H_auth of k and the row body at public evaluation time, rather than using the independent expected value. This satisfies the equality identically for incorrect semantic rows as well. It does not authenticate the row. No hidden oracle or public trace acceptance wrapper is allowed as the repair.

These are distinct problems from two independent legitimate labels being mixed: path-specific labels eliminated fixed semantic state commitments altogether, so even the provenance of a single row choice is unbound. Reintroducing per-tag fixed semantic labels requires the following actual equations for the correction trees:

    p[g,a,b](T) = L[g,f_g(a,b)](T) XOR H_row(ctx,g,T,a,b,L[left,a](T),L[right,b](T))

for the authenticated rows, together with corresponding authentication tags. Merely defining tree seeds independently does not make these equations hold. Computing the right side from secret seeds is not a serialized public algorithm. A public derivation that reveals the secret wire seeds must be audited for wrong-subtree recovery, and a public derivation that accepts arbitrary local labels must be audited for false row acceptance. Do not substitute a new ideal evaluator for these equations.

## 3. Terminal closure independently fails

Even if the source computation could use the path-specific transitions correctly, its final reached L_out(T) is generally tag-dependent. To release one fixed key K (or frozen signature bytes), the natural terminal row would need the dealer to correlate a public correction P_end(T) to the actual predecessor path:

    P_end(T) = K XOR H_row(ctx,end,T,actual_row,actual_predecessor_labels).

Independent delegated correction seeds do not enforce this equation. For any fresh H_row input independent of the chosen public correction and K, equality has probability 2^-lambda. Computing the hash along the actual path is public given T; it does not make the dealer's K available or make the correction tree take its required value. Publishing K or permitting a caller to choose an arbitrary P_end does not implement a protected common value. A hardwired public acceptance bit cannot supply the missing correlation. Precomputing corrections for every acceptable tag abandons practical PPT Build.

No full capsule simulator follows from the input-only restriction. A valid simulator would have to account jointly for wrong-subtree secrecy under all public correlated row functions, semantic provenance, the one common terminal value, retained source coins, native checking key and message, related capsules, selective openings, arbitrary QPT coherent attacks and same-message alternative native forgery. The two independent-row equations above fail even before that proof obligation. No claim that the full native capability is recovered by the unauthenticated-row attack: the attempted terminal decoder itself is unconstructed.

## Handoff

Do not scale this independently delegated correction/authenticator tree or vary its seed length. The nontrivial next operation, if this route is retained, is an actual hash-only joint sampler of tag-correlated row bodies and authenticated provenance that (i) does not require per-tag dealer computations, (ii) does not make wrong-subtree labels or wrong-row credentials available, and (iii) preserves the exact fixed accepting terminal value. Input restriction without that operation is not reusable garbling, nor does it compose with the independent planted-claw carrier. The tag is a canonical encoding of the original certificate, not a substitute certificate or proof of a common preimage. Nothing here requires a greater Syscoin-work comparison, a second notary, or a winning fork.

Original exact BTC work, finite authenticated burn refutation, qualified Syscoin inconsistency/tag-fault, claim relevance, LC maturity and R316 correction, R225 slot-global/activation-bound scope, N-of-N preauthorization and erasure, pre-funding graph/capsule correctness and DA remain unchanged. No new Core source/deployment assertion, native implementation, general impossibility theorem, or QROM/concrete SHA security claim.
