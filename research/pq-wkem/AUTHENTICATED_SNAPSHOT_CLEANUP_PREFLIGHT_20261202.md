# Authenticated snapshot cleanup with global state tokens — construction preflight (2026-12-02)

NONQUALIFYING. Static construction and repair analysis; no executed fixture, native signature, source consensus test, new Core claim or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged; actual start and rechecked head 3a4a0036482d20949bbe934041d053151afbb6d9, branch research/pq-wkem-validation-20260918. Read actual PR metadata, recent substantive discussion including R225, head commit filename, GLOBAL_OCCURRENCE_LEDGER_PREFLIGHT_20261202.md (blob 411bcc54c9cc5d33e356dd01c1fb854e15ee3410), WHOLE_WITNESS_CONSTRAINT_PROPAGATION_PREFLIGHT_20261202.md, TRACE_INDEXED_CYCLE_DISCLOSURE_PREFLIGHT_20261202.md, PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md, INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_PREFLIGHT_20261202.md (actual filename INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md), SOURCE_WALK_COALESCENCE_PREFLIGHT_20261202.md, SOURCE_PROJECTIVE_IMAGE_TEST_PREFLIGHT_20261202.md, PUBLIC_GARBLING_RENEWAL_PREFLIGHT_20261202.md, SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md and NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md at the actual head. New destination checked absent (404). No web, external literature, complete PR diff or other repository writes.

## 1. Selection: common terminal machine state rather than common witness or common local labels

Missing ORIGINAL operation: classical PPT Build_inc(x,S) before future evidence exists, public Open_inc(C,w)=S for EVERY qualifying original w, and arbitrary-QPT joint full-public recovery/accepted-native-forgery security. S is one frozen safe native cancellation capability. R_x remains the independently sufficient OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest failures: R289 incompatible labels, R327 invalid-trace interpolation, preceding disjoint occurrence ledger normalization, and previous trace-indexed independent functions. Explicit mathematical change: use a deterministic bounded verifier machine with a single common INITIAL snapshot s0 and a single common ACCEPTING terminal snapshot sA, including program counter and all memory. The latter is reached by a cleanup phase that erases the input and scratch state only after actual acceptance. This avoids demanding a common hidden token at unrelated witness-indexed final states. Instead attach a token to the ENTIRE snapshot and seek an authenticated update operation that changes the token with the snapshot. No low-degree evaluation, independent local label product, or disjoint permutation factors. The target is to compile the actual update operation and its joint simulator, not merely a public execution proof.

Fix a canonical bounded verifier with a finite input length n (pad and length-encode certificates) and polynomial-size snapshots s. A public step relation Vstep(s,e,s') checks the machine transition, including all source authentication in its actual execution. At initial input loading, the machine is allowed to load ANY candidate certificate bytes; rejection occurs in later steps. This property can be arranged by the compiler without accepting any malformed certificate. It is a deliberate property of this candidate's transition interface, not a new Core or LC claim. A canonical rejecting terminal state is distinct from sA. For the reasoning below use an injective canonical encoding of complete snapshots as state identifiers r(s); it has polynomial length. A Merkle root plus authenticated openings could be used for a practical implementation, but not needed to justify the diagnostic candidate. Distinct input-load snapshots have distinct identifiers. Public machine steps and cleanup by themselves do not authorize cancellation.

The intended Build samples secret seed k or state token randomness, constructs compact transition handle A, publishes initial token T(s0), ciphertext D=S XOR ExpandHash("payload",ctx,T(sA),|S|), x, ctx, endpoint VK/M and other public metadata. Open loads w and executes the machine; at every valid step the serialized handle must implement

    Update(A,r(s),r(s'),e,T(s)) = T(s').

All tokens refer to entire snapshot identifiers, not independent choices of wire labels. For every genuine accepting run, induction gives T(sA), independent of the accepting original w. The source check is part of the intended token transformation, not merely an if-check after recovering S. The important distinction is between (a) correctness of honest machine execution and (b) whether the serialized token update cryptographically restricts arbitrary computation to valid source paths.

## 2. Concrete history-independent nonlinear transport

Take public root-dependent Feistel permutations F_r on 2lambda-bit strings. For example three rounds (L,R)->(R,L XOR H("round",ctx,r,j,R)), using lambda-bit hash outputs and canonical encodings. The inverse is explicit, no group-hardness premise. Sample uniform tau of 2lambda bits and set T(s)=F_r(s)(tau), with notation F_r(s) meaning the permutation indexed by r(s).

    Build:
        sample tau
        t0 = F_[r(s0)](tau)
        tA = F_[r(sA)](tau)
        D = S XOR ExpandHash("payload",ctx,tA,|S|)
        publish (x,ctx,t0,D,endpoint,canonical machine and round rules)
    Update:
        check Vstep(s,e,s')
        return F_[r(s')](F_[r(s)]^(-1)(t))
    Open:
        execute all machine steps on w; update token along them
        at sA use resulting token to decrypt D

This is a serialized classical-PPT candidate with a nonlinear token transformation. All accepted executions give the same exact capability. An attacker cannot combine independently selected cell-state tags because there are none. However the whole transition map has a publicly computable root-to-root extension; the guard is optional to arbitrary computation. Directly compute

    tA = F_[r(sA)](F_[r(s0)]^(-1)(t0)).

This bypasses every machine transition on TRUE and FALSE. It uses no hidden factor decomposition or affine trace interpolation, only the actual public nonlinear update formula. A Merkle opening or proof of Vstep can be mandatory in the honest API but cannot prevent the above computation on the serialized public rules. Binding the context to the exact native message and hashing the terminal token do not help. Reject this realization; no fixture necessary.

## 3. Repair: secret-keyed complete-snapshot tokens, not public transport

Replace the public Feistel potential by a secret keyed hash token

    T_k(s) = H("snapshot-token",ctx,k,r(s)),  k uniform lambda-bit.

Do not publish k. D now wraps S using T_k(sA). The proposed repair would publish a general classical hash-based A that transforms one valid global state token into the next only when the step is authentic. Unlike section 2, an unaided public inverse or root-to-root map is not specified. Unlike the earlier independent hierarchical tree switch, there is one common secret and no short-prefix subtree token. Test the *preacceptance input-load operation itself* rather than another label table.

Consider the classical random-function model for the snapshot-token domain, separate from source hash computation and payload expansion. Build may query the oracle at arbitrary inputs, at most B total queries, and serialize arbitrary polynomial-length A. Let its input-independent initial state and accepting terminal state be fixed, and its inputs include x and S. A successful public transition algorithm U must satisfy its promised local correctness from the published initial token for EVERY legitimate input-load transition s0 -> s_z, z in {0,1}^n, even when the full original relation is false. Let s_z explicitly include the loaded z; all such state identifiers are distinct. A single load step can copy the whole bounded input in polynomial time; no need to invoke a real consensus verifier. If desired it can be a public macro consisting of ordinary valid steps. Assume local correctness at least 1-epsilon for independently uniform z, including setup and algorithm randomness. This is a property of the candidate interface, stronger than an end-to-end accepting-run-only guarantee.

After Build choose z uniformly and run the public U on the real load transition with the published t0. Let q_z be the exact target-domain query ("snapshot-token",ctx,k,r(s_z)). Conditional on Build's tape, k and its entire query transcript, at most B distinct z have their exact target point previously queried. Thus probability of this event is <=B/2^n. This bound requires the fresh z chosen independently of setup; no adversarial source distribution assumption. Outside that event the value at q_z is fresh uniform in the classical lazy-sampling experiment, independent of Build's public data, including its queried initial and terminal tokens, and other oracle values. The first evaluator query at q_z, if any, necessarily contains k. If no such query is made, the probability of outputting the correct fresh lambda-bit token is at most 2^-lambda (by deferring sampling at q_z until after U returns). This also covers U's arbitrary classical computation and other domain-separated oracle queries.

Consequently a classical adversary running U itself sees the exact target query with probability at least

    1 - epsilon - B/2^n - 2^-lambda.

It does not require adversary-volunteered representation or internal state. The public honest evaluator is classical, and the attacker observes its own oracle calls. Record candidate keys from calls in the snapshot-token domain for r(s_z); for each candidate k' compute H("snapshot-token",ctx,k',r(sA)), unmask D, and check the exact frozen native message/VK (or additionally the exact capability commitment if supplied). When the true k appears, the exact S is obtained. This attack is polynomial given PPT U and B. For n sufficiently large relative to log B the success probability is large. No original witness is needed: loading a uniformly random candidate is a legitimate preliminary step even on FALSE, and the adversary never executes a successful full source verification.

This is a concrete attack on the proposed arbitrary-auxiliary public compiler for a *single master-key hash snapshot-token family with all-valid-step correctness* in the classical RO experiment. It is not a concrete SHA theorem, generic WE impossibility, a QROM extraction claim, or a statement about secret-dependent correlations in an unconstructed different token family. A classical attacker suffices to defeat the intended QPT security of this candidate. The attack does not require independent intermediate labels, shallow tree-key exposure, disjoint commuting factors or additive interpolation. It uses a genuine preacceptance transition and the fresh whole-snapshot token equation.

## 4. Repair boundary and next exact operation

One could restrict U so that it works on the load step only when supplied a complete genuine accepting original w. That removes the correctness premise used in section 3, but does not supply the hash-only release: one then needs an actual public serialized U whose token recovery is itself gated by the full original relation (not an optional Vstep or R_x guard). In particular, publishing k or a root-specific token for the known common terminal state restores direct payload recovery. Independent tree state tokens have the different previously documented prefix-key leakage; do not repeat with another tree depth. Giving a hidden evaluator access to k is not a public implementation.

A potential useful role for cleanup is to simplify a future non-factorizable token carrier: all original accepted runs may finish at the same machine configuration, while still having unrelated witnesses and no shared source preimage. But this only reduces the *correctness* target to one known terminal identifier. It supplies no secret transition or security by itself. The exact remaining equation is a publicly serialized, full-source-gated snapshot transition or whole-run evaluation whose endpoint token is common and whose entire public distribution cannot be exploited via initial load, arbitrary root-to-root transport, or incompatible state labels. It needs a joint simulator/reduction, not a proof restricted to canonical executions. Do not repeat the public Feistel potential with more rounds, or the single-master-key token with larger snapshots/fixtures.

## 5. Unchanged source and endpoint scope

No new source admission claim. Preserve exact same-anchor BTC cumulative-work comparison, finite authenticated burn refutation rather than missing ordinary Merkle path, and qualified inconsistent SYS histories or independently authenticated complete relevant tag-fault carrier at actual LC maturity. R316 remains stale-reference coverage only. R225 slot-global versus activation-specific native authorization choice, one-honest N-of-N erasure/setup distinct from initiation and observers, malicious setup/abort and capsule correctness before irreversible funding, graph/capsule binding, native checking-key/context correlations, retained source coins, siblings and selective openings, exact recovery versus arbitrary same-message accepted native forgery and enforceable inclusion all remain. Neither candidate achieves the full public release, no qualifying missing advance.
