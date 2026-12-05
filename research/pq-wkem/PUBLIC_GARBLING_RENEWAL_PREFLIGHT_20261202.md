# Whole-garbling public renewal as a source release carrier — preflight (2026-12-02 UTC)

NONQUALIFYING. Static construction/repair attempt, rejected before implementation. No native signatures, source consensus tests, checker execution, new Core claims or ordinary PR comment.

Provenance: syscoin/PVUGC PR #1, actual start and rechecked head b10ee874f83a961471911d9047159190b070b5a8, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive comments including R225, exact head commit file metadata, NATIVE_AUTH_PATH_GRAFT_PREFLIGHT_20261202.md (blob d297ac0707c3fc27f8e77ff4ea7c393901059355), INSTANCE_DEPENDENT_COMMITMENT_TRANSPORT_20261202.md, SOURCE_CONTEXT_TREE_SWITCH_PREFLIGHT_20261201.md, GLOBAL_METRIC_SIDE_INFORMATION_PREFLIGHT_20261202.md, NONINVERTIBLE_ACTION_RELEASE_PREFLIGHT_20261202.md and SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md at the actual head. Destination checked absent (404). No complete PR diff, external web, other repository writes or new source claims.

## 1. Selection before implementation

Missing ORIGINAL operation: serialized classical PPT Build_inc(x,S) before future certificates exist and public Open_inc(C,w)=S for EVERY qualifying original certificate, with the same frozen native capability and joint arbitrary-QPT security of the whole public distribution. R_x remains the independently sufficient OR of qualified greater exact BTC cumulative work, finite authenticated burn refutation, and qualified SYS history inconsistency/tag fault.

Closest failures: R289 mixing intermediate labels across incompatible witnesses; R327 invalid-trace interpolation; the context-bound independent tree switch's short-prefix key exposure. Explicit mathematical change: attempt to renew an ENTIRE dormant garbling into a new one-way label namespace for each evaluation, rather than switching isolated state tokens or publishing low-degree masks. No base garbling is publicly executable and no old labels are intentionally exposed. Fresh garblings would not share labels even across adaptively chosen different witnesses; test whether a public renewal operation can actually generate the new encrypted rows while retaining a hidden accepting output. This is not a speedup of an already secure compiler.

Compile the full finite original verification algorithm to a Boolean circuit V_x(w). No claim that this compilation by itself provides source-gated information. Let S be a fixed valid safe native signature; independent K of lambda bits is sampled by Build; D=S XOR ExpandHash("payload",ctx,K,|S|). Let each nonterminal wire u and bit b have independent hidden master label L[u,b]. Terminal label L[out,1]=K and L[out,0] independent random. Ensure the final gate has at least one accepting local truth-table row (append a final AND with a constant true input if necessary); this is a syntactic row, not a claim a full accepting input exists. Build publishes C=(x,ctx,D,VK,M,A) where A is a dormant renewal handle, to be constructed from the master labels and public circuit without the future witness.

For a fresh public lambda-bit salt rho, define actual renewed labels at nonterminal wires as

    l[u,b,rho] = H("renew",ctx,rho,u,L[u,b]).
    l[out,b,rho] = L[out,b].

Let a gate g with inputs u,v output t compute truth table f_g. The exact row ciphertext for (b,c) is

    pad[g,b,c,rho] = H("row",ctx,rho,g,l[u,b,rho],l[v,c,rho])
    R[g,b,c,rho] = l[t,f_g(b,c),rho] XOR pad[g,b,c,rho].

Use canonical encodings and disjoint oracle domains; all hash outputs lambda bits. Row index may be public or shuffled. The intended compiler would give

    Renew(C,rho) -> complete set of fresh encrypted gate rows G_rho
    Select(C,rho,w) -> correct input labels for w only
    Open(C,w): renew at fresh rho; obtain selected inputs; evaluate G_rho;
               if output label is K, decrypt D.

The terminal K remains fixed across salts so the original same-capability equation can hold. Select must not expose alternative labels in the same namespace. Grant even perfect input-label isolation for this diagnostic: it does not help the following separate issue. In particular no assertion that Select is actually constructed from original evidence.

## 2. Exact attempted renewal and a different exposure path

Base ciphertext at salt zero could be retained under an opaque handle. A natural public renewal would translate each old encrypted row with a correction

    delta_r(rho) = R[r,0] XOR R[r,rho],
    R[r,rho] = R[r,0] XOR delta_r(rho).

Old ciphertexts alone do not give the fresh row pad. Test arbitrary classical public computation of this exact correction/row output from a polynomial-length dormant handle A, not just a particular XOR formula. The following is an attack on *complete public row renewal* in the specified classical random-function model. It does not assume any old ciphertext, input label, master label, or representation is public, nor any way of combining two witnesses.

Honest Build makes B classical oracle queries; its public handle may contain arbitrary information computed from its transcript and private coins. Choose rho uniformly AFTER setup. Probability Build queried the "row" domain with this exact salt is at most B/2^lambda, since rho is independent and a query specifies a salt. Choose a fixed syntactic accepting row r* of the final gate. Its pad input Q* is determined by the two fresh renewed input labels. The independent "renew" domain can be viewed as pre-sampled for this analysis, so Q* is fixed given those labels, independent of the fresh value H(Q*) in the "row" domain. If Build did not query any row at rho, and a classical Renew run never queries Q*, its output for the exact accepting ciphertext K XOR H(Q*) is a guess at an unseen uniform pad. The chance of exact equality is at most 2^-lambda on that event: defer sampling H(Q*) until after the run, since its no-query transcript and the fixed K have no dependence on that value. The output correctness experiment must include this local row, even if the original instance is FALSE. Decoy oracle calls and arbitrary nonlinear processing of the handle do not affect this conditional argument. This is a classical honest-computation calculation, not a QROM bound or a theorem about concrete SHA.

An attacker invokes the serialized public Renew itself at rho and records its OWN classical oracle calls and returned rows. It needs no adversary's private state or volunteered query log. If Renew correctly produces the full garbling with probability 1-eps, it made the actual accepting row-pad query except with probability at most eps+(B+1)/2^lambda. Collect all oracle responses in the final-gate row domain at rho. For each final-gate ciphertext c' and each collected response p, try

    K_i = c' XOR p
    S_i = D XOR ExpandHash("payload",ctx,K_i,|S|)
    if NativeVerify(VK,M,S_i): output S_i.

For a correctly renewed table and the actual query, one pair yields exactly K and S. The polynomial search does not need to know the correct row ordering, input bits, master labels, or any complete original witness. If the actual format conceals row order, enumerate all polynomially many emitted gate rows; the same pair exists. An earlier different accepted native signature is itself an unauthorized forgery event. If the experiment demands exact S, an independently bound hash of S permits exact-candidate filtering subject to its own collision condition. Without that check, the polynomial list contains S; that alone is not a single-output exact recovery guarantee. The accepted-native-forgery experiment already disqualifies the candidate under its required premises.

This is not R289 cross-evaluation splicing: the attack uses a SINGLE fresh namespace, and no original input labels whatsoever. The terminal ciphertext itself is essential: renewal of a dormant complete table computes its pad in ordinary public execution. It applies even to a false full circuit with a syntactically accepting local row. It is enough to exhibit a classical attack on a claimed QPT-secure candidate; no classical extraction is lifted to arbitrary QPT adversaries. On a hard-TRUE ensemble where the original certificate is hard, the algorithm likewise never needs to obtain it. This model requires exact complete local-row correctness, not merely black-box evaluation on admissible inputs. It does not rule out all possible forms of reusable encodings.

## 3. Two repairs and the precise remaining equation

A. Renew the terminal label too: set K_rho=H("renew-terminal",ctx,rho,K). Let Renew additionally output D_rho=S XOR ExpandHash("payload",ctx,rho,K_rho). The same row attack recovers K_rho by XOR of the emitted accepting row and the queried pad; it then recovers an accepted S from D_rho. If Renew instead returns D_rho only on original evidence, its production is a new source-conditioned common-value release operation, not supplied by the public label renewal. A fixed D masked by K would not decrypt with the independently renewed K_rho; providing a public back-translation or correction also lets the attacker use the recovered K_rho.

B. Replace one-way renewal with a public label offset d_u(rho) shared by both labels of wire u. Set l'_u=L_u XOR d_u, pad'=H("base-row",ctx,g,l'_u XOR d_u,l'_v XOR d_v), and R'_g=R_g XOR d_t. This is a concrete table update without fresh row-pad queries. But the offset is public and label translation is invertible; acquired labels can be put back into the common base namespace and mixed, so the earlier incompatible-label attack applies unchanged when the original mixed-label premises hold. Reject before fixture implementation. Hiding the offset in an unavailable evaluator is not a serialized public transform.

One could lazily renew only the selected row after a global source certificate rather than a complete table. The exact missing operation then is a public, cryptographically source-gated row-renewal algorithm which does NOT expose the accepting row or its pad for any incompatible, forged or partial source trace, while still providing the same K for every original certificate. A conventional gate's local row choices cannot enforce this global condition. An optional verifier if-check around a full public row generator is bypassable. A true repair would have to make actual original evidence indispensable to computing new row ciphertext or pad information and give a joint simulator of the dormant handle, renewal and all auxiliary data; simply asserting the handle is a reusable garbling with exactly that access policy assumes the desired mechanism.

Handoff: do not repeat with more salts, gate types, wider labels, row shuffles or public reversible relabeling. The preflight isolates complete public renewal's distinct pad-exposure issue, not a secure compiler. Partial or witness-specific renewal needs an actual cryptographic global evidence correlation and full-public arbitrary recovery proof before implementation. No tests were run; no qualifying result.

Original scope unchanged: same-anchor exact cumulative BTC work, finite burn refutation not absence of ordinary membership path, relevant SYS ancestry and actual LC maturity, independently authenticated complete tag-fault carrier. R316 stale-reference coverage only, not an LC defect. No new Core source claims or deployment assumptions. R225 slot-global versus activation-specific native endpoint choice, graph/capsule correctness and DA before funding, one-honest N-of-N setup/erasure, malicious setup/abort, source-coin retention, checking-key/context correlations, selective openings/sibling capsules, QPT security and enforceable inclusion remain unresolved. No generic impossibility claim.
