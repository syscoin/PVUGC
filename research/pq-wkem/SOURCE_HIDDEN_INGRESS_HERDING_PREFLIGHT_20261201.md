# Hidden-ingress hash graph and source-herding preflight — 2026-12-01

Nonqualifying construction/repair iteration; no completed WKEM, ordinary PR comment, or notification.

## Selection and provenance

Actual start syscoin/PVUGC PR #1, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, head eedc50ec67429405048029bc043021832f73070d. Read PR metadata, recent substantive comments including R225, exact head commit (SOURCE_JOIN_RECORD_CAPABILITY_PREFLIGHT_20261201.md), and exact-head SOURCE_STACK_WEIGHTED_TRANSITION_PREFLIGHT_20261201.md, SOURCE_WHOLE_WITNESS_SALTED_RECONCILIATION_PREFLIGHT_20261201.md, SOURCE_SIGMA_CHALLENGE_SWITCH_PREFLIGHT_20261130.md, SOURCE_TOTAL_PERMUTATION_PREFLIGHT_20261130.md, SOURCE_CIRCUIT_PAIR_POLARITY_PREFLIGHT_20261130.md, SOURCE_PAIRED_TREE_RELEASE_PREFLIGHT_20261130.md. At selection rejected public reversible frames, circuit-pair polarity, additive path weights, raw constrained-PRF normalization, proof-response transfer and paired-tree shared corrections; existing attacks apply and no fixtures were expanded. No archive-wide novelty claim. Rechecked unchanged PR head and destination absent (404 NOT_FOUND). No web, other repository, new Core source assertion, subagent, executable cryptographic checker, or native test. Static construction/repair and conditional probability calculation.

Missing operation: Build_inc(x_W,sigma_cancel) classical PPT before unknown future evidence, and public Open_inc(C,w) returning the SAME frozen exact safe native capability for EVERY qualifying ORIGINAL w. V_x is the full bounded original three-ground verifier including source authenticity, relevance, claim/anchor, work and LC depth. No replacement source relation or auxiliary work predicate. Required proof is arbitrary QPT full-public FALSE/hard-TRUE recovery and accepted native forgery reduction, including auxiliary inputs and sibling capsules.

Mathematical change: try merging complete-witness-dependent secret ingress states through a public graph whose edges are indexed by hash commitments to hidden node states, rather than matching public complete trace IDs, reconciling independent row values, or sharing raw state potentials. A public graph vertex address does NOT grant its decryption key. This removes the immediate public endpoint-potential/record-mask extraction premise. The key question is whether a qualifying ORIGINAL witness itself can construct a hidden ingress state in PPT without an independent puzzle, and whether the full serialized capsule can be simulated. Reject direct public-state injection and independent bridge grinding before coding.

## 1. A serializable hidden-state graph carrier

Use injective context/domain encodings and a diagnostic independent uniform lambda-bit K, not an entropy assumption on a native signature. For each node v choose an independent lambda-bit state s_v; root state is K. For a directed forest with every ingress node's parent path ending at root, publish a record for each nonroot node:

    A_v = H("address",ctx,s_v)
    E_v = s_parent(v) XOR H("edge",ctx,s_v)
    T_v = H("check",ctx,s_v,E_v).

Publish root address H("address",ctx,K), all records (unordered), and the capability payload masked by a separately domain-separated expansion of K. Include node/record type and bound context as necessary; reject ambiguous duplicate addresses in Build. This is ordinary public classical syntax. An evaluator knowing an actual s_v can locate its record, verify T_v, recover its parent state and repeat until the root address matches, then decode the payload. It can use any ingress state; no common leaf, no transferable independent local predicate labels, no linear conservation law. The graph has polynomial size when its nodes do. The root address and full public ciphertexts are part of the adversary's view. A public hash address alone is not an opening; arbitrary replacement by a different bit string changes the addressed query except for an actual collision.

This is only the graph carrier, NOT a source release or a joint QROM proof. In particular, the honest builder knows the ingress states and must erase/protect them; revealing any usable state gives the capability immediately. Access to one root-reaching edge decryption key is sufficient irrespective of the verifier. The carrier cannot itself distinguish genuine source provenance once an ingress key is known.

## 2. Attempt to instantiate source ingress through hash herding

To permit distinct future witnesses, choose M polynomially many independent hidden ingress states and make the entire graph terminate at K. A direct leaf derivation L(w)=H("leaf",ctx,Canonical(w)) would need at least one of these hidden ingress keys to equal L(w) for every qualifying original witness. Build does not know the future witnesses. It is possible to construct a table for known finite witnesses by choosing their leaf keys, but that is not Build for this problem and may give the dealer the very evidence assumed hard.

The proposed herding repair is to use a public witness-specific bridge block b and a fresh hash domain:

    y = H("bridge",ctx,Canonical(w),b)
    require H("address",ctx,y) in {A_1,...,A_M},
    then enter with y.

The second hash permits public checking of bridge success without exposing the hidden ingress states. Unlike a public target-state bridge, a mere copy of an address does not give a decryption key. If it worked with a classical PPT algorithm b=Bridge(C,w) for every genuine w, the serialized graph evaluator in section 1 would indeed produce the same K for them. Using whole canonical w rather than a freely injected digest also avoids treating arbitrary local source labels as independently authenticated.

Try the standard hash-herding repair of publishing a target intermediate state instead of its commitment. It fails immediately: the target is itself the graph decryption key, and the adversary enters without a source witness. If a public bridge endpoint is not itself an ingress state but there is a public continuation from it to one, that continuation gives the same attack. Do not implement this variant.

For hidden targets, literal generic bridge search is not a PPT source operation. In an independent random-function diagnostic, fix a qualifying canonical w before fresh bridge-domain answers, with x and metadata selected before those answers. Condition on a complete classical Build transcript and on the distinct chosen hidden ingress keys. For each fresh bridge query whose address was not queried in Build or previously, y is independent uniform. The probability that any of q such answers equals a hidden ingress key is at most qM/2^lambda by the union bound, even for adaptive query choices. This concerns actual key matches, not mere hash-address collisions (which must be separately accounted for and do not necessarily decrypt the record). It is valid also for an observer given the complete setup tape for the sole purpose of bounding those fresh oracle answers; it is not a graph confidentiality experiment given that tape. Previously queried bridge inputs must be treated separately. If a successful bridge input is precomputed and the public capsule reveals enough to evaluate it without original evidence, the public attacker gets a usable state. If inputs are precomputed for particular complete witnesses, they do not furnish an every-future-witness algorithm; a concrete succinct correlation for the remaining witnesses is still needed. We do not claim that arbitrary setup-correlated hints must expose the precomputed inputs.

The crucial problem is the honest correctness probability on future witnesses, not merely a hiding bound. Even a legitimate w gives no special capability to invert the fresh bridge-domain function; the union bound is the same conditional on that w. Grinding with extra nonce trials would be a new independent puzzle, expressly forbidden. A search over all hidden states, a larger graph or a precomputed generic hash diamond does not change this issue. A conventional herding construction matches a public target state; here that very state must be hidden or the public graph already releases. No quantum bound or claim about concrete SHA is derived from the classical diagnostic.

## 3. Attempt to reuse original consensus computations

Instead of a fresh bridge function, one might use a digest from the actual original evidence as y. This would avoid independent grinding if its output distribution were already correlated with the hidden ingress states. The original verifier's acceptance does not supply that correlation merely by verifying a hash or a target comparison. If the ingress keys are publicly computable digest values (including a fixed accepted prefix or a published semantic commitment), the attacker can inject those values directly into the graph. If they are the preimages rather than digest values, Build must construct the actual encrypted graph edges using those preimages before the evidence exists. An address equality or source verification result does not provide that computation. A separate public check of the original evidence before executing graph traversal leaves raw graph ingress callable. No assumption is made that all three original grounds share a particular mining digest or common source preimage. No new Core source facts are asserted.

The tempting repair is to publish witness-dependent hints enabling Bridge to output one of the hidden ingress states only on actual ORIGINAL evidence, using the same graph. For arbitrary future w the exact missing operation is now:

    BuildIngress(x_W,{s_1,...,s_M};rho) -> public I
    Ingress(I,w) -> s_j for some j, for EVERY V_x(w)=1.

Together with a joint simulator and unauthorized-ingress/recovery reduction this would genuinely implement source release, but I and Ingress are unconstructed. Ordinary hash herding, known preimage commitments, public target states, and an honest verifier if-check do not implement it. Assuming a hidden evaluator for Ingress simply restates the original problem. A proof of secrecy of the independent graph-node labels would not cover their necessary source-derived correlations; do not pursue graph packing or a standalone label theorem.

## Disposition

The hidden-state graph carrier has a concrete serialized traversal and exact common-output semantics given a secret ingress key, but the attempt to instantiate ingress via ordinary herding fails the original every-witness PPT requirement. No original source-dependent release mechanism or full-public QPT simulator is established. Reject public target disclosure, independent bridge grinding, and complete witness-table variants at selection. Do not repeat by larger hash trees, state counts or hash widths. A next candidate must implement the original source correlation and its simulator, not refine this carrier.

Preserve the three independently sufficient original grounds, actual LC coverage and R316 correction, R225 slot-global versus activation-bound endpoint choice, native same-message accepted forgery distinction, one-honest N-of-N setup/erasure and malicious setup useful completeness, auxiliary/multicapsule security, no online authority, no extra puzzle, and off-chain source verification. No deployment or general impossibility claim.
