# Context-bound hierarchical state tokens — public switch repair preflight (2026-12-01)

NONQUALIFYING. No completed ORIGINAL-source capsule, no ordinary PR comment or notification. Static derivation only; no checker or native tests executed.

## Provenance and selection before implementation

Actual start: syscoin/PVUGC PR #1, open draft unmerged, branch research/pq-wkem-validation-20260918, SHA 9d937152f2b3fb0e54c814cc3e9e8379fc85bb85. Read metadata, recent substantive discussion including R225, exact head commit metadata and SOURCE_RANDOM_ALPHABET_QUOTIENT_PREFLIGHT_20261201.md (blob c8e39470b891d0667b18ea017ea9b0644d63f04b), and R327 blob ab7602bfc54403bf68294034557206f62d69a5dc. First blob read and first create-file invocation had argument-schema validation errors (no writes); corrected parameter name. Rechecked unchanged head and unique destination absent (404). No whole PR diff, web, other repository writes or new Core source claims.

Missing operation: serialized classical PPT Build_inc(x_W,S) before future original witnesses exist, and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, with same frozen native safe capability and full-public QPT simulator/recovery/forgery proof. All three original grounds remain independent OR branches.

Closest attacks: R289 mixes incompatible witness labels; the preceding note quotients full randomized wire alphabets; R327 interpolates low-degree pads. Explicit mathematical change: index each private state label by a binding commitment to the ENTIRE witness. Use independently keyed hierarchical hash PRF trees and context-preserving state switches. A leaf token does not itself expose the token at any other root. Test whether such a switch can be publicly serialized without leaking a re-rooting key. No additional implementation of the already-failed carriers.

## 1. Concrete attempted switch compiler

For each state u sample independent uniform lambda-bit s_u. Define P_u(empty)=s_u and

    P_u(pb)=H("node", capsule_ctx, u, pb, P_u(p)).
    L_u(r)=P_u(r).

Use unambiguous domain separation; context r is an ell-bit commitment to the whole witness, with fresh salt so roots for fixed witness bytes are uniform in the RO model. Local openings authenticate each tested bit to r. The public opening check alone does NOT cryptographically gate secret recovery.

An edge e=(u,v) must implement, before knowing r,

    Switch(C_e,r,L_u(r),opening_e)=L_v(r)

for all valid local openings and correct source tokens. The final release edge must return one independently sampled K, D=S XOR ExpandHash(capsule_ctx,K,len(S)). A locally composable edge is required to work even when its valid input token was obtained externally. Assuming such tokens cannot be manufactured merely because the honest traversal checks the whole witness is circular.

Explicit compiler attempt: choose prefix depth d, and for all length-d p publish

    T_e[p]=P_v(p) XOR H("wrap",capsule_ctx,e,P_u(p)).

If source tokens carry P_u(p), decrypt and descend to the exact target leaf. Size O(2^d lambda) per edge. For d=O(log lambda), this is serialized PPT but reveals the target prefix key, which generates labels for other contexts in the same subtree. This fails even if granted perfect local opening checks; the raw public unwrap in the actual proposed compiler also bypasses the check. At d=ell the table is exponential. Reject this variant without fixtures.

Distinct repair: provide ONLY the source leaf and no prefix key; attempt an arbitrary nonlinear public classical hash switch. Unlike the previous local-alphabet tables this does not give full Cartesian labels, and unlike R327 no polynomial dependence on invalid traces is assumed. Test the correctness of the independent-tree premise itself.

## 2. Shallow frontier exposure for the independent-tree repair

Classical random-oracle model (not a concrete SHA theorem). Build makes <=B oracle queries, chooses independent state seeds before queries, and can publish arbitrary polynomial-length C_e. Classical public evaluator makes <=E calls. The later r and local opening, and source tree leaf, have no dependence on unqueried target-tree keys except via C_e and the oracle; in particular no externally correlated target node is supplied. This is a restricted candidate model, not a claim to cover all malicious auxiliary inputs. Grant correct local openings. The commitment salt is fresh and chosen independently of setup.

A true target-tree query is an oracle call to the node domain with its actual parent key. Set d=ceil(log2(8(B+1))), ell>d. The probability any setup query specifying a prefix of depth >=d lies on the random r path is <=B*2^-d<=1/8. This union bound includes wrong-parent queries too, hence certainly covers true ones. Use independent commitment and node domains; with hash-derived roots also charge setup guessing the fresh salt (B/2^saltbits).

Outside that event no target node at depth >=d on r's path was queried by setup. In classical lazy sampling, the first correct query at depth >=d on this path is either at depth d, and its input contains the actual depth-(d-1) parent key, or it jumps over an unqueried ancestor and guesses its independent uniform lambda-bit key. The latter event, and returning the unseen target leaf without a correct query, can be bounded by O((B+E+ell)^2*2^-lambda), conservatively including accidental hash collisions. Formal sampling: assign each node value uniformly at its first true-parent query; until that query any guess at its value succeeds with probability bounded by the number of guesses divided by 2^lambda. Other state trees and domain-separated oracle outputs are independent until an accidental collision. This uses honest classical algorithms, no QROM lifting.

Consequently leaf correctness >=1-epsilon implies probability >=7/8-epsilon-negl(lambda) of an evaluator query containing the actual target prefix key at depth d-1 (possibly also shallower keys). The target master seed need not be exposed; the hierarchy was specifically selected to avoid that stronger exposure. A classical attacker runs the serialized evaluator itself and records its own calls, not adversary-volunteered internal state. Collect candidate parent keys from queries on r's path at parent depth <=d-1. Descend each to r and compare to returned leaf; the correct key is in the list on the good event. Accidental wrong-key matches are bounded by the polynomial oracle collision probability; alternatively keep all polynomial candidates and test downstream using the public endpoint.

A correct prefix key of depth <=d-1 generates L_v(r') for ANY r' in its subtree. Choose a different witness and independent salts until the short prefix matches, expected <=2^(d-1)=O(B+1) trials; polynomial budget O((B+1)*lambda) gives negligible sampling failure. No full commitment collision or invalid opening needed. This step depends on randomizable commitments; a rigid nonrandomizable source root would require separate analysis. The proposed salt-based context permits these trials.

This is a correctness-to-exposure preflight in the independent-tree family. It is not generic hash-only impossibility, a concrete SHA attack, or a QROM security theorem. The classical attacker suffices to reject this family in the specified idealized model.

## 3. Composition regression

Minimal FALSE read-twice path: start -> v tests x=0; v -> accept tests x=1 on the same committed bit. Choose genuine r0 for x=0 and use publicly startable token to invoke first switch. Trace it as above. Sample genuine r1 for x=1 in extracted short prefix. Compute L_v(r1) and invoke second edge with actual valid opening. If final release is composable from its correct local input token and opening, fixed K and S follow. Both openings are genuine; no complete witness satisfies both. This creates the incompatible label by CROSS-ROOT key exposure rather than giving both local labels at a single root. The false fixture is a compiler regression, not a real BTC/SYS challenge or native forgery; no claim that every possible original verifier has this exact two-edge path. If a cryptographic global predicate at final edge prevents this attack, that predicate is still the missing operation.

## 4. Joint-tree repair assessment and exact handoff

Correlate state trees through Q(r), e.g. L_u(r)=H("state",u,Q(r)). Revealing Q(r) lets public evaluation switch but exposes ALL state labels at that root, including unreachable ones. With only L_u(r), independent hash outputs do not provide sibling labels. Derive state tokens as hash children along allowed edges instead: this is a concrete forward operation, but different allowed predecessor paths must converge to a common successor token. Giving each full path its own state loses polynomial size and still requires same-K release convergence. Reject these simple variants without more fixtures.

Next equation: a JOINT distribution of root-specific state labels and serialized public transition handles mapping L_u(r) to L_v(r) on locally admissible edges, with genuine convergence of valid paths and no exposed short-prefix re-rooting key or sibling/unreachable state key. The independent-tree proof does not cover such joint correlations. Need cryptographic gating by actual original source evidence and joint full-public simulation, not an honest-code check, hidden key-switch service, common context token or secret program containing the target seeds. No such compiler or simulator was constructed here.

Original scope retained: qualified same-anchor BTC greater exact cumulative work; finite authenticated missing/invalid burn authorization; qualified SYS inconsistency/tag fault at actual LC depth. No new claims on Core, no old tag ambiguity, no R316 stale coverage mischaracterization. Full claim/window/ancestry/native/capsule bindings, R225 endpoint choice, one-honest N-of-N erasure and useful completeness, aborts, malicious source coin retention, auxiliary input, sibling capsules, selective openings, arbitrary QPT recovery and accepted native forgery. No real signing, activation, deployment, online release issuer or on-chain verifier. Preserve failed structural repair only; no qualifying advance.
