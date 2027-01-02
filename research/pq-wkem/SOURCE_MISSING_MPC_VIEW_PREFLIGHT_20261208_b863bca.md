# Source-controlled missing MPC view reconstruction — 2026-12-08

NONQUALIFYING construction/repair preflight. No original-source WKEM or full-public QPT proof.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start and rechecked head b863bcaa4b69cc13d078551895327345ca8b4828. Read actual PR metadata, recent substantive discussion through R225, and the exact-head SOURCE_SHA_ROUND_TRANSPORT_PREFLIGHT_20261208_c7deca9.md (blob 9280a71523efe7826ff50b0069ac777a47d2efd5), SOURCE_GLOBAL_CLAW_RANGE_PREFLIGHT_20261208_c7a4a22.md, SOURCE_MASKED_BOOLEAN_TRANSITION_PREFLIGHT_20261208_ed51115.md, SOURCE_HASH_CONTINUATION_PREFLIGHT_20261208_e027f8f.md, SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md and SOURCE_PLANTED_RECONFIGURATION_PREFLIGHT_20261208_5715818.md. Narrow commit searches for "view reconstruction", "unopened share", "witness-indexed decoding" and "MPC-in-head commitment" returned no matches (not evidence of novelty). New path absent at rechecked SHA (NOT_FOUND HTTP 404). No whole PR diff, external literature, web, new Core claims, source tests, code execution for mathematical fixtures or agents. Static derivation only.

Missing original operation: witness-free classical-PPT serialized Build_inc(x,S), public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, same frozen safe native capability S, arbitrary QPT full-public FALSE/hard-TRUE recovery and accepted-native-forgery security.

Mathematical change: try a **missing-view decoder** using the fact that two XOR shares of a globally committed MPC-in-the-head input leave the third share determined by the complete witness. Unlike R289/R303 no independently reusable occurrence labels are issued. Unlike the prior Sigma challenge transfer, no second accepting native transcript is required; decode a hidden bit by reconstructing a committed view and testing both candidate bit values. Unlike round transport, this needs neither hash-state equivariance nor a reversible verifier. A complete witness, not an individual gate fragment, is the candidate reconstruction input. Test actual serialization before attempting a full proof-circuit implementation. The closest split-mask attack does not establish the following global-commitment completeness failure.

## 1. Serialized missing-view bit capsule

Grant a bounded canonical ORIGINAL relation R_x(w), including all three sufficient grounds, complete source authentication, relevance and actual maturity. No actual source verifier is constructed in this note. Let T_y(s) be a native capability possession relation for the exact safe message/VK (possibly binding a hash of the desired exact signature). Build knows s=S or a suitable independently held native witness. Define the augmented OR relation on padded vectors W=(branch,w,s) by

    U(W) = (branch=0 AND s=0 AND R_x(w))
           OR (branch=1 AND w=0 AND T_y(s)).

Canonical zero padding and distinct branch bits prevent accidentally identifying different branches. Adding the native branch is only an internal construction attempt; it must not be an alternate ORIGINAL challenge.

For a single random bit b of an independently sampled lambda-bit wrap key K, Build chooses W_*=(1,0,s), uniform independent equal-length XOR masks r1,r2, and computes r3=W_* XOR r1 XOR r2. It chooses a public random salt rho and publishes

    c = H_0(ctx, index, rho, r3, b),
    C_b = (r1,r2,rho,c).

Hash inputs are injectively encoded and domain separated. Wrap S by D=S XOR XOF_1(ctx,K,len(S)); repeat the bit capsule with independent masks/salts for all key bits, bind native VK/message and context. This is an actual classical-PPT serialized Build. The candidate Open receives an original w, sets W(w)=(0,w,0), computes

    r3'(w) = W(w) XOR r1 XOR r2,

and tests H_0(ctx,index,rho,r3'(w),0) and H_0(ctx,index,rho,r3'(w),1) against c. If precisely one matches, decode that bit. Once all bits decode, unwrap D. In a standard committed-view protocol, r3' would be the candidate input-share portion of the missing view. Giving the opener public salts and omitting the remainder of the view makes this candidate strictly simpler than requiring reconstruction of an entire committed transcript. The failure here is not due to inability to supply a proof of the OR statement.

For any qualifying ORIGINAL w, r3'(w) XOR r3 = W(w) XOR W_* != 0 because the branch bits differ. Thus neither candidate hash input is the one used by Build. Equality of either hash with c requires a collision between distinct inputs. In an ideal random-function diagnostic with kappa-bit hash output, for a fixed w and fixed independent setup witness, probability <= 2*2^(-kappa); this is a classical correctness estimate, not a QROM proof for concrete SHA. Without assuming a random function, collision resistance also prevents a classical routine that, given the two openings, produces distinct matching inputs with nonnegligible probability. The honest construction cannot demand this from each original witness.

Replacing W_* by a simulated source witness vector does not fix universal correctness: the ordinary transcript simulator's committed bytes do not vary with the future w, and one committed XOR input share fixes a single complete W. If the bytes agree with one actual w, that is not evidence of agreement with every qualifying w. No ZK simulation guarantee asserts equivocation of a binding hash commitment. A simulator that programs the oracle is not a concrete honest Build. This is a fixed-global-share failure, not an independent-label splice or source consensus defect.

## 2. Concrete repair: project complete inputs before sharing

The simplest way to allow multiple distinct W to reconstruct the same hidden input share is to commit to a projection of the complete input rather than the vector itself. This is an attempt to preserve global binding while removing the need for an identical original witness, not a proposal to optimize an already-secure encoding.

Choose N independent public maps F_j: {0,1}^n -> {0,1}^t, after W_* is fixed, sampled from a pairwise-independent family (or domain-separated independent ideal hash maps truncated to t bits). For each j choose uniform public t-bit r1_j,r2_j, public independent salt rho_j, and publish

    u_j = F_j(W_*) XOR r1_j XOR r2_j   [not published in the clear],
    c_j = H_0(ctx,index,j,rho_j,u_j,b),
    C_{b,j} = (F_j,r1_j,r2_j,rho_j,c_j).

Open uses u_j'(w)=F_j(W(w)) XOR r1_j XOR r2_j and tries both bit values in each commitment, accepting a unique consistent matching bit. This Build and Open are both PPT for polynomial N, without an inaccessible evaluator, and the masks concern whole input projections. They do not issue local gate credentials. The proposal would recover the same b on every w that hits at least one correctly committed projection. Need to establish that it does so for EVERY original w, and that no outsider recovers b.

For distinct fixed W(w),W_* independent of the fresh public maps, Pr[F_j(W(w))=F_j(W_*)]=2^(-t). Union bound gives Pr[at least one true projection hit] <= N*2^(-t). With independent maps and exact pairwise-independence, the precise probability is 1-(1-2^(-t))^N. In the independent ideal H_0 diagnostic, unintended hash matches add at most 2N*2^(-kappa), for fixed w and independent map draws and distinct domain-separated commitment inputs. This is a classical correctness bound for this exact scheme, not extraction for a quantum attacker. It is enough that a single fixed qualifying original witness has negligible opening probability at t=lambda, polynomial N. The all-witness requirement is stronger, not weaker.

Try t small enough for a constant genuine hit probability. The necessary inequality N*2^(-t) >= constant makes 2^t polynomial if N is polynomial. A source-independent attacker now selects any one j, enumerates all u in {0,1}^t and both b, and compares public H_0 to c_j. It includes the genuine opening. In the random-function diagnostic the probability of any other match is <= (2^(t+1)-1)*2^(-kappa), negligible for t=O(log lambda), kappa>=lambda. Therefore the bit is publicly recoverable with polynomial classical work on FALSE or hard-TRUE, without w or any hidden state. Repeat for all lambda independent bit capsules and unwrap S. Even if hash collisions occasionally give several candidates, native verification is public; uniqueness in this experiment already suffices for the attack. The attack does not need to recover W_* or find an original certificate. This repair has an explicit completeness/public-recovery conflict, not an empirical threshold or a claim about all source-dependent projections.

If F_j is instead an arbitrary source-dependent nonlinear map, the independent-map hit bound need not hold. A projection F(W)=U(W) is shared by all valid original and native witnesses, but the shared value 1 is public. Any reader computes u_j=1 XOR r1_j XOR r2_j and tests both bits without a certificate. Hashing the known output changes nothing. The potentially interesting case would require a witness-free public projection description and Build-computable committed target, for which EVERY original witness computes a target from the public description, yet no unauthorized QPT can identify it (even given all related capsules and source coins). Merely asserting such a map assumes the missing common-value release. Neither these bounds nor the simple U(W) attack excludes a genuinely new, nontrivial source-specific projection.

## 3. Attempt to remove the fixed future input: MPC preprocessing rather than committed input shares

A more serious repair is to publish input-independent correlated preprocessing and reconstruct the third party's *online* view from an actual source witness. This would remove the requirement to hit the same fixed share for unknown future W. The target operation would be a serialized source-controlled missing-view reconstruction, not ordinary proof verification.

For concreteness use three additive shares over a finite field and one standard multiplication triple. Dealer chooses a,b and c=ab, distributes shares (a_i,b_i,c_i), i=1,2,3, summing to a,b,c. For semantic input wire values X,Y with shares X_i,Y_i, the online protocol opens

    d = sum_i(X_i-a_i) = X-a,
    e = sum_i(Y_i-b_i) = Y-b.

Party i computes Z_i=c_i+d*b_i+e*a_i, with public d*e added by one designated party. Sum Z_i=XY. The formula uses no discrete log/lattice. Try publishing parties 1 and 2's preprocessing and local states, hiding party 3's tape, so the complete original witness and actual source trace reconstruct party 3 and ultimately a hidden native-output share.

Even granting the entire unencoded source trace, X_3=X-X_1-X_2 and Y_3=Y-Y_1-Y_2 can be reconstructed when public shares are known. But d,e require the missing *preprocessing* masks a_3,b_3, which are independent of source input shares. The known trace gives no value for X_3-a_3 or Y_3-b_3 without them. Thus ordinary offline preprocessing is not already an executable public missing-view decoder. An online third party would supply precisely those messages, which is excluded.

A concrete attempted repair publishes a,b so that d=X-a,e=Y-b can be computed by any trace holder. This exposes a_3=a-a_1-a_2, b_3=b-b_1-b_2, and also c_3=ab-c_1-c_2. All triple shares are then reconstructable from the public capsule even without an original witness. This does not prove a general MPC impossibility; it disproves the claim that this particular serialization leaves an independent hidden multiplication-triple tape. If the third party holds additional independent secret input S or randomness, the repair has not produced its online messages. Those must be computed using an actual source-controlled public mechanism, not silently assumed. Publishing a secret-bearing routine is not such a mechanism.

Likewise prepublishing the two possible d openings for a Boolean X gives a public two-value set {-a,1-a}; this has no hidden high-entropy mask (at most two candidates, or, outside characteristic two, the ordered difference often uniquely identifies it). A full source trace is not a cryptographic credential for selecting rows; independent per-gate encrypted row labels would return to the recorded splice construction, not a new repair. Do not implement that variant.

The specific next equation on this route is a preprocessing scheme for which missing nonlinear online messages can be reconstructed only from a globally consistent ORIGINAL authenticated trace, and that yields a single native-output share for every such trace, with a joint simulator for all published preprocessing and arbitrary attempted reconstructions. Standard multiplication triples, static binding commitments, and random whole-input projections do not supply it. No hidden online party or trapdoor supplied by source signers is allowed. No claims about all MPC-based constructions or generic NP impossibility follow.

## 4. Scope and handoff

No full-public simulator constructed; the failures are either classical correctness failures or explicit public recovery in the described ideal experiments, before arbitrary-QPT security. No ordinary proof of knowledge or classical rewinding is promoted to an arbitrary-QPT extraction theorem. Domain separation and salts do not convert ideal random functions to concrete SHA theorems. Native VK/message correlations, malicious source-coin retention, selective openings, sibling capsules, malicious setup, all-contribution same-capability release and same-message accepted-native forgery remain unresolved.

Preserve all three independently sufficient original grounds: relevant same-anchor strictly greater exact BTC cumulative work, finite authenticated missing/invalid burn authorization, qualified Syscoin history inconsistency/tag fault at actual LC depth. No greater SYS work, extra notary, canonical witness, retained source secret, online issuer, independent puzzle, lattice/DL, new opcode or on-chain source verifier. R316 coverage-only; R225 explicit slot-global veto versus activation-bound native message. Preserve carrier/tag typing, real ancestry/claim-prefix/window/replay/graph binding, one-honest erased N-of-N distinct from initiation/challengers, malicious setup/abort and pre-funding correctness/DA, network and censorship assumptions. Do not count this preflight as a missing advance. No qualifying notification, ordinary PR comment, deployment claim or production change.
