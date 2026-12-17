# Implicit source-walk coalescence as a common release carrier — preflight (2026-12-02 UTC)

NONQUALIFYING. Static construction and repair iteration; rejected before fixture implementation. No checker execution, native signing, new Core claims, or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, actual start and rechecked head 66fab4cec30feefa637eaaff806209c67a3f97ee, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion including R225, head commit file metadata, exact GLOBAL_METRIC_SIDE_INFORMATION_PREFLIGHT_20261202.md (blob 2ef739b6fef8e0019531a22c6bbecf0a653d541f), NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md, INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, and SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md at that head. New destination returned 404. No web, literature or new Core source claims.

## 1. Selection and concrete serialized algorithms

Missing operation: classical-PPT Build_inc(x_W,S) before future original witnesses exist, public Open_inc(C,w)=S for EVERY qualifying original w, and joint full-public QPT recovery/accepted-native-forgery reduction. S is one fixed safe native cancellation capability. R_x is unchanged: independently sufficient qualified greater exact BTC work, finite authenticated burn refutation, or qualified SYS history inconsistency/tag fault.

Closest recorded attacks: R289 incompatible local-label splicing, R327 interpolation, independent hierarchical tree shallow-prefix exposure, and public unary commuting-action enumeration. Mathematical change: use implicit random-map coalescence, rather than explicit per-source paths, label switching, commuting sender/receiver actions, or a low-degree secret evaluator. Different complete certificates enter different global states; they need not supply the same label or preimage. Sender plants encrypted release landmarks along hash walks; the opener uses the full certificate as a walk entry and reaches any landmark. Unlike unary exponentiation from a public fixed state, landmark states themselves are not published and the initial state is meant to depend on the full original certificate. This is a candidate release foundation, not a speed/packing optimization of a secure carrier. Test correctness and raw-access security before further work.

Use distinct length-delimited hash domains for entry, walk, index, wrap and payload. For preflight only, independent classical random functions on these domains, not a concrete SHA theorem or an adaptive QROM claim. Let n be state bits, lambda be key/index security bits, m be a polynomial landmark budget, L be a polynomial walk-length budget. Context ctx binds the full original claim and capsule ID. Choose the context before secret sampling and keep source-domain hash computations separate from these fresh carrier domains. Candidate:

    Build(x,S):
        K <- uniform lambda-bit key
        select hidden n-bit landmark states v_1,...,v_m
          by sampling seeds and iterating T(v)=H_n("walk",ctx,v)
          (polynomial total queries)
        for each distinct v_i:
            I_i = H_lambda("index",ctx,v_i)
            E_i = K XOR H_lambda("wrap",ctx,v_i)
        D = S XOR ExpandHash("payload",ctx,K,len(S))
        publish C=(x,ctx,[(I_i,E_i)],D,VK,M,...)

    Open(C,w):
        v = H_n("entry",ctx,canonical_encode(w))
        for j=0,...,L:
            I = H_lambda("index",ctx,v)
            if I matches a stored index:
                for matching E_i:
                    K' = E_i XOR H_lambda("wrap",ctx,v)
                    S' = D XOR ExpandHash("payload",ctx,K',len(S))
                    if NativeVerify(VK,M,S'): return S'
            v = T(v)
        return failure

An honest-code R_x(w) guard may reject malformed evidence but must NOT be relied upon for cryptographic release. In the raw algorithm an actual landmark state, even supplied directly, suffices. Native checking is included because alternate accepted signatures matter, not merely exact S recovery. No online sender or private oracle evaluator is assumed. If the trajectories coalesce at a stored landmark, honest decryption works independent of which landmark is reached. Both algorithms are polynomial for stated budgets. No all-witness coalescence property has been established.

## 2. Fresh whole-certificate entry does not coalesce in polynomial time

For the specific independent-domain implementation fix an original qualifying w independently of the fresh carrier randomness. Its source verification may use the source hash domain; this does not make its entry-domain output correlated with the walk. Condition on the complete classical setup transcript on which Build did not query the final entry input (ctx,w). Then v_0 is fresh uniform n-bit. This is precisely the future-unqueried witness case the scheme must support. If Build knows or queries a specific w the bound does not apply to that witness. Setup may adaptively choose its landmarks from its own walk queries, not merely uniform independent landmarks.

Let A be the set of plaintext landmark states and all states queried as inputs to the walk function by Build; |A|<=m+B where B bounds setup walk queries. At step zero Pr[v_0 in A]<=|A|/2^n. Until Open hits A or repeats a prior walk state, each next walk-function output is independent uniform in the classical lazy-sampling model. A repeat outside A before hitting A forms a deterministic cycle outside A and cannot later reach a landmark. Consequently, by a union bound over fresh draws, Pr[hit a true landmark by L] <= (L+1)(m+B)/2^n. This also covers setup deliberately storing an endpoint of a long sampled trajectory. The conditioned transcript must include all actual setup queries for this argument; no adversary is asked to provide its own hidden state.

An index match to a different state can occur due to a hash collision. For this candidate Build computes its indices at actual stored landmarks and does not select trajectories conditional on unqueried index outputs. To cover setup querying extra index values, include its index-query input states in A as well, and take B as the total setup carrier-oracle query budget. Outside A, fresh distinct opener indices are independent uniform, so the probability of any spurious match by L is at most (L+1)m/2^lambda. Repeated states repeat the same index. The raw Open cannot return except on an index match. Hence the success probability for the fixed unqueried witness is bounded by

    (L+1)(m+B)/2^n + (L+1)m/2^lambda.

This is a correctness bound, independent of the native verifier's strength. Even permitting the lucky spurious match to return an accepted signature does not improve the bound. It does not analyze arbitrary QPT attackers or concrete SHA; classical correctness already fails for n,lambda security-sized and polynomial budgets. Nor is it a universal impossibility of source-dependent coalescing maps. In particular it does not cover an actual global source compiler that correlates entries with the setup's hidden landmarks. That compiler is the missing operation.

Trying polynomially many public walk salts and selecting one using setup-observed walk collisions still falls under the conditioned transcript argument for unqueried final entry and the selected walk domain. Merely choosing a salt on observed setup paths cannot condition a fresh unqueried entry to be in their catchment. If the salt affects the source relation itself, the fixed-w experiment must be revisited; requiring independent new salt-mining evidence is not the original relation.

## 3. Explicit coalescence repair, and the raw-access test

Try reducing the state to k bits before iteration, so that an implicit random map has a large basin relative to polynomial walks. The index and wrap outputs remain lambda-bit:

    v_0 = H_k("entry",ctx,w)
    T(v) = H_k("walk",ctx,v).

The first change mathematically evades the negligible-hit bound if k=O(log lambda), but the following arbitrary classical attack then costs O(2^k + m) hash/table work plus at most m times 2^k native checks:

    for v in {0,1}^k:
        compute H_lambda("index",ctx,v)
        for each matching stored E:
            derive K', decrypt D, test NativeVerify(VK,M,S')
            return an accepted S'

For any valid capsule containing even one correctly formed landmark, enumeration finds its genuine v and yields S or another accepted signature. This is an accepted-native-forgery event even if an earlier different accepted signature is returned. For exact S recovery use a public exact-capability hash if the experiment supplies one, or retain the list of candidates; list output is not itself a single-output exact recovery proof. Attack uses no original witness, no source-hash inversion, and no query log or representation of a QPT adversary. It applies even when the original relation is FALSE. If Build emits no landmarks on a false instance, one would need a PPT false-instance decision procedure or a new compiler, not an honest-code claim that the relation is false. Regardless, on hard-TRUE x with landmarks the attack still succeeds. Increasing k to superlogarithmic without changing the fresh-entry distribution restores the negligible-hit bound for polynomial budgets; no parameter sweep needed.

Second repair: keep n security-sized but use a many-to-one public reduction pi to a small basin label b, preserving high-entropy residual u. Force repeated walks to agree on b while leaving u hidden, e.g. v=(b,u), T(b,u)=(F(b),H("residual",ctx,b,u)). If index and wrap depend only on b, direct enumeration of b gives the same attack. If they depend on (b,u), even arrival at the correct b does not provide a hidden landmark residual. With independent random residual updates, fresh u follows the same unqueried-state collision bound conditional on the public b path. Revealing a correction K XOR H("wrap",ctx,b,u_i) for only the setup residual u_i does not release under a different u; replacing the wrap by a public b-dependent pad restores enumeration. A genuinely correlated residual update could avoid these cases but must be generated and evaluated with actual public algorithms, not assumed as a hidden basin oracle.

Using valid PoW target output prefixes as b does not authenticate their preimages. Anyone can supply a numerical value in a public target interval. A fixed ancestor digest in the public baseline is similarly not secret side information. These are reasons not to substitute an easier source relation for the complete certificates; no new claim about actual consensus or source security.

## 4. Unclosed equation and next selection

The potentially different path left here is a compact, non-random coalescing map F_C together with a source-dependent entry compiler V_C(w) satisfying, for every original qualifying w,

    exists j<=poly(lambda): F_C^j(V_C(w)) in hidden release basin B_C,

with Build able to install a common K there without knowing future witnesses, no public way to sample a point of B_C directly, and an actual joint simulation/extraction argument for arbitrary computation on the serialized C. A public predicate recognizing B_C, public reachability, or a program which first runs the original verifier and then enters a known basin is not this cryptographic operation. This is an exact repair target, not an independently justified primitive. It would need to be supplied for the entire original relation, with native verification and the source/auxiliary correlations included. Do not run more random-map, landmark, dimension or walk-length experiments; reject the concrete variants above before implementation. No actual coalescing source compiler or simulator was obtained.

Full scope remains unchanged: qualified same-anchor BTC exact work; actual relevant SYS claim-prefix ancestry, complete independently authenticated carrier for tag faults and LC maturity; finite burn refutation, not missing ordinary membership paths; R316 stale-reference/coverage only. R225 slot-global vs activation-specific native message remains an explicit endpoint choice. One-honest N-of-N preauthorization distinct from source and notary, graph/capsule binding and useful correctness/DA before funding, malicious setup/abort, source coin retention, auxiliary input, related capsules, selective openings, exact signature vs same-message accepted forgery, timing and enforceable inclusion all remain necessary. No deployment, generic impossibility or qualifying result.
