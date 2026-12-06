# Noninvertible action / rebased source-path key agreement — preflight (2026-12-02 UTC)

NONQUALIFYING. Static construction iteration, rejected before fixture implementation. No native signature, consensus test, new Core claim, or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, actual head and rechecked head 3e33eca5c78a6a240e59a10e6e8322cc696acae8, branch research/pq-wkem-validation-20260918. Read actual PR metadata and recent substantive comments (including R225), head commit file metadata, exact INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md (blob 459e28f00b7c09c7e5a1da9770334de32be05272), SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md and PUBLIC_FSS_JOINT_KEY_PREFLIGHT_20261202.md at that head. Destination absent (404). No web or external research.

## 1. Selection: a noninvertible action instead of evaluator labels

The missing operation is the same classical-PPT Build_inc(x_W,S) and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, with full-public arbitrary-QPT recovery/accepted-native-forgery security. S is the fixed safe native cancellation capability. R_x remains the OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault. No replacement with an independent puzzle.

Closest recorded failures: R289 mixes local labels, R327 interpolates a masked evaluator, and the preceding commitment-transport attempt cannot translate a witness-specific overlap to a fixed setup commitment. Explicit mathematical change: make the entire certificate a path of public **noninvertible** transformations, and try to rebase that path from a fresh sender-derived state without publishing any per-step hidden label or coefficient. This is a candidate two-party key agreement with the source certificate as receiver-side information, not an assumption of a discrete-log group, inverse action, chameleon hash or generic WE. It would avoid the earlier splicing attack if a sound whole-certificate-to-path compiler and hidden rebasing action actually existed. Test the hash-only action rather than assuming either.

Consider a public initial state g and public endpoint x' (both context-bound). Suppose a classical compiler of an original witness w supplies a sequence a=(a_1,...,a_t), defining F_w=F_{a_t}∘...∘F_{a_1}, with F_w(g)=x'. A mapping from the ENTIRE original verifier to such an action, with original-certificate extraction from unauthorized paths, is NOT supplied by ordinary header hashing. Grant this premise temporarily to test the key agreement itself. In particular x' must not just be an arbitrary PoW target output or a commitment to unrelated data.

The proposed sender action T_s is sampled by Build before w exists. Candidate serialized algorithms:

    Build: s <- random; B=T_s(g); K=T_s(x');
           D=S XOR ExpandHash("payload",ctx,K,|S|);
           publish (ctx,g,x',B,D, native public endpoint data).
    Open:  compile w into F_w;
           K'=F_w(B);
           return D XOR ExpandHash("payload",ctx,K',|S|).

Correctness would follow from the cross-action equation

    F_w(T_s(g)) = T_s(F_w(g)) = T_s(x').

It need only hold for qualifying ORIGINAL w and the setup distribution, not all conceivable maps or inputs. Crucially every w must yield the same K, without requiring the same path or preimage. Full-public security additionally needs that arbitrary computation on (g,x',B,D,ctx,endpoint,siblings,aux) cannot recover S or forge without ORIGINAL evidence or independent justified hash/native break. Even perfect correctness of the square does not establish this. A novel action must construct both the square and a joint simulation/reduction. Merely postulating a hard commuting action does not meet the hash-only requirement.

## 2. Concrete hash actions and repairs

### A. Independent labeled hash steps

Use classical random-function idealization to test correctness (not a QROM security claim and not a theorem about concrete SHA). With canonical length-delimited encodings define

    F_a(z)=H("step",a,z)
    T_s(z)=H("step",s,z).

For one step with distinct fixed labels a,s and fixed g, assume both first outputs are different from g and each other. The final queries H("step",a,H("step",s,g)) and H("step",s,H("step",a,g)) are distinct fresh oracle inputs. Their equality has conditional probability 2^-lambda, where lambda is the output length. The excluded first-output coincidences have probability at most 3*2^-lambda by a union bound. Thus even the one-step square has probability at most 4*2^-lambda in this fixed-input experiment. If domain separation distinguishes the two action types, the same independent-final-output argument applies. Conditioning on a fixed already computed source path does not create a commuting identity: the sender must still justify the distribution of the rebased path queries, not infer an algebraic law from one path endpoint. This is not an adaptive-QPT bound or a claim about all possible hash-based actions.

The actual source header data are labels with predecessor-dependent hashes, not exponents in a common commuting action. In the proposed construction the opener instead hashes the same labels on a DIFFERENT predecessor state B. Even granting an authentic path from g, standard labeled hashes supply no identity relating that recomputation to T_s(x'). This is a failure of the concrete correctness equation, not a verifier soundness issue.

Try repair by publishing one correction Delta making K' XOR Delta=K. Build would need Delta_w=K XOR F_w(B), which depends on the future path. For two qualifying paths w1,w2 the same Delta works iff F_w1(B)=F_w2(B). The granted equality at g does not imply equality at B. A programmable per-path correction function that evaluates only on genuine evidence would be the missing release itself; no such function is constructed. Publishing Delta=K XOR B instead exposes K directly because B is public. A fresh hash of Delta does not turn a path-dependent correction into a common value.

### B. Force commutation using unary hash iteration

Let H0 be a fixed public hash update, F_w=H0^{n(w)}, T_s=H0^m. This genuinely satisfies the cross-action equation for all exponents and needs no inverse or secret evaluator. However:

* If the public path length n is fixed by the source context, anyone calculates H0^n(B), without inspecting any certificate.
* If n is secret but polynomially bounded by N, an attacker computes the chain B,H0(B),...,H0^N(B) once. At each index it derives a candidate payload and checks the publicly known exact signature hash (if supplied) or the exact native message/VK. It need not obtain any original source certificate. This costs O(N) hash steps and O(N) native checks, polynomial when honest explicit path evaluation is polynomial. Any alternate accepted native signature also suffices to break the endpoint. Even without an exact capability check, an accepted native signature is a publicly recognizable success event.
* If n is exponentially large in its binary encoding, honest Open using the specified algorithm is not classical PPT. A shortcut for computing H0^n on g does not imply a shortcut on the new B; one must construct the latter and establish that arbitrary computation of it requires an actual qualifying original source certificate. This is not justified by knowing n, a source chain's existing endpoint, or an unmeasured sequentiality assumption. An independently planted long iteration puzzle is excluded.

Further, mapping arbitrary source paths to this unary action has not been implemented; different header labels cannot be dropped from authentication. Even granting the mapping and commutation, the polynomial path-length case is exposed. This is an exact algorithmic attack on the stated repair, not a complexity claim about all noninvertible semigroups.

### C. Force cross-commutation by disjoint hash state updates

Try state (u,v), initial (u0,v0), F_w(u,v)=(f_w(u),v), T_s(u,v)=(u,t_s(v)). This is a second exact commuting construction allowing many source paths and nonlinear hash updates. The public values are x'=(f_w(u0),v0) and B=(u0,t_s(v0)). The final shared state is the public coordinate merge (x'_left,B_right). Both coordinates are already available to an arbitrary party with no source witness. Hashing the merge or adding domain separation does not hide it.

One could conceal the coordinates using a digest representation Enc(u,v)=H("state",u,v). But then honest action on the digest alone is no longer defined by the above update maps. To compute F_w on B's digest requires the concealed second coordinate or a public update operation preserving it. To compute T_s on the digest of x' requires analogous access to the first coordinate. Publishing those coordinates to make the operations evaluable restores the attack. A compact state representation supporting hidden-coordinate updates with the claimed action and full-public simulator would require a new cryptographic construction; hashing a tuple is not such an operation. No arbitrary-QPT claim from this example.

## 3. Simulator and source reduction obligations

The test is not whether a secret s can be recovered from B. For all these attempts the relevant K may be recoverable without s (B and C cases). Even granting s one-wayness, it is insufficient.

The target simulation is of the JOINT distribution of the entire serialized public action capsule, including the two public points, the payload envelope, checking keys, message, and correlated source/auxiliary data. It cannot simulate only Open outputs. If a later candidate yields a simulator from public context with coherent access to the original release function, the prior FSS note's straight-line changed-subspace bound could apply, conditional on the independently secure zero-release native baseline. In the unary and disjoint-coordinate repairs the simulator would have to explain the direct secret exposure without a qualifying certificate; replacing the public action evaluation with an ideal black box is not a justification.

A source-to-action compiler must also be sound for adversaries who choose arbitrary action paths or perform arbitrary computation, not just callers who submit a canonical original witness. For example, a path with a chosen length or with a chosen endpoint digest is not a BTC/SYS certificate. Publishing an honest-code guard R_x(w) cannot repair any direct K computation. No compiler, hash-only action security theorem, hard-TRUE extraction, or all-witness original Build/Open is established.

## 4. Precise handoff

Reject ordinary labeled hashes, public short unary iterations, and public independent-coordinate commuting updates before building fixtures. Do not run label, hash-length, iteration-depth or coordinate parameter sweeps. A distinct viable candidate in this family would have to provide a compact noninvertible *cross action* on the actual original relation: the sender action is generated with no future witness, a witness-dependent operation rebases from the sender's public state, every qualifying witness obtains the same key, and the **public descriptions** are jointly simulatable without making the key computable at a witness-independent public point. This is a mathematical repair target, not an assumed primitive; a generic group-action/DDH-style hardness assertion is not the permitted foundation.

Preserve full claim binding, exact source work and LC maturity, actual claim-prefix ancestry, independently authenticated complete carrier for tag faults, finite burn refutation, R316 stale-reference coverage correction, and R225 explicit native endpoint scope. No new claims about Core or deployment. Malicious setup, erasure, capsule correctness before funding, checking-key/context correlations, sibling openings, malicious source coin retention, native same-message forgery, and enforceable inclusion all remain obligations. No ordinary PR comment or notification-worthy result.
