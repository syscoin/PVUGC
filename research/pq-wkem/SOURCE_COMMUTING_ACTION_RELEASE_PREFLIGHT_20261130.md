# Commuting hash-action key agreement for original evidence — 2026-11-30

Nonqualifying analytic construction/repair iteration. No completed WKEM, deployment, consensus change, or native-signature test.

## Continuity and selection

Start 82db45411426181cb08df5430e500878a8469080, syscoin/PVUGC PR #1, research/pq-wkem-validation-20260918, open/draft/unmerged. Read actual PR metadata, last substantive comments including R225, exact head commit file metadata, SOURCE_CANONICAL_OR_PROOF_RELEASE_PREFLIGHT_20261130.md (blob b6e604c32c5812b77a34310344439d4da3162ee6), SOURCE_SIGMA_CHALLENGE_SWITCH_PREFLIGHT_20261130.md and SOURCE_TOTAL_PERMUTATION_PREFLIGHT_20261130.md at the start. Rechecked unchanged PR head and destination absent (404 NOT_FOUND). No web, new Core source claims, other repository access, agents, executable checker or measured duration.

Missing operation: pre-evidence classical-PPT Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) giving the identical frozen cancellation capability to EVERY qualifying original witness, plus arbitrary QPT full-public FALSE/hard-TRUE recovery and forgery security. V_x denotes the full original relation with all three independently sufficient grounds and the actual claim/maturity/binding rules. No replacement with an artificial puzzle.

Mathematical change: instead of requiring identical proof transcripts from a dealer trapdoor and a source witness (the immediately preceding preflight), try noninteractive key agreement by commuting actions on a shared public base state. The two parties compute different intermediate objects and need not reveal the same witness or the same proof. No transferable garbled wire labels, private coefficient evaluator, or concealed reversible frame decomposition is used; hence the previous fixed-transcript equality and local label splice attacks do not directly explain whether this candidate works. Test the actual full-public action evaluation and simulator before proposing source compilation.

## 1. Candidate equations and required source embedding

Let B be a public base, X=EncodeStatement(x,B) a public orbit point chosen without a witness. Require an efficient witness-to-action map w -> A_w such that A_w(B)=X for every accepted original w. Let dealer sample private t and an efficient action D_t such that A_w D_t = D_t A_w on the relevant orbit. Build computes Y=D_t(B) and S=D_t(X). Let K=H("action-key" || ctx || Encode(B,X,Y,S)). Use injective encodings, fresh setup coins, and domain-separated hash expansion; publish C=(B,X,Y,ctx,sigma_cancel XOR Expand(K,ctx,len(sigma_cancel))) plus any action parameters. Erase t. Open with w computes S'=A_w(Y) and the same K, unmasks the exact frozen contribution. Correctness follows directly:
 
    A_w(Y)=A_w(D_t(B))=D_t(A_w(B))=D_t(X).

Distinct w may yield distinct actions. There is no need for the action descriptions themselves to coincide, nor for the original evidence to reveal a fixed transcript/preimage. Build never needs to know a future original witness. The cancellation graph, safe native message and all other context must remain bound; no signature entropy is assumed.

This is a proposed interface, not an independent hash-based primitive or an instantiated source embedding. Even the existence of a public map x -> X with the desired orbit properties and efficient action encoding is unproved. In particular it is not sufficient for a valid w to give an action; an arbitrary efficiently computed action A with A(B)=X that commutes with D_t suffices to recover S, even if A has no original witness. The proof must handle this larger attack surface. Merely extracting the action from an adversary or checking V_x(w) inside honest Open would not suffice.

A possible joint simulator would take the actual public B,X,Y and all native/auxiliary data, replace the KDF output on the hidden tuple containing S by a uniform key, and bound arbitrary QPT recovery by an independently justified hash/native break or extraction of an ORIGINAL certificate. The simulator must generate the public action parameters without S if it relies on a hardness challenge; no QROM reprogramming or quantum extraction bound is claimed. The candidate fails the elementary full-public tests below, so no such simulator is available.

## 2. Concrete hash-iteration action, including a polynomial parallel repair

The literal hash-only action F^a for a domain-separated public deterministic hash iteration F on a finite state domain commutes with F^b. Thus if a source witness computed a bounded integer a(w) satisfying F^a(B)=X, and t were a secret dealer iteration count, the equations above would hold exactly with Y=F^t(B), S=F^t(X). This is an actual classical evaluator, but the source embedding is not known and one cannot use a new hash-chain puzzle as the original relation.

For a polynomial public upper bound L on a(w), there is a direct public recovery attack, irrespective of how difficult the original verifier is. Iterate B and Y in parallel, for i=0,...,L. Stop at the first F^i(B)=X and output F^i(Y). By determinism and commutation, F^i(Y)=F^t(F^i(B))=F^t(X)=S. This works even if the orbit has repeated states, and does not require the specific original action exponent, w, or any hash break. Making L exponentially large without a new fast-forward operation does not provide practical honest classical evaluation.

Attempt a repair using polynomial many parallel coordinates, so there are exponentially many possible action vectors despite short evaluation for each coordinate. Let B=(B_1,...,B_m), X=(X_1,...,X_m), Y=(Y_1,...,Y_m). Independently domain-separated public hash-iteration functions F_j act on their own coordinates. A_w is now a vector (a_1(w),...,a_m(w)), with each a_j <= L_j, and the dealer action D_t is (F_1^t_1,...,F_m^t_m). This enlarges the action space to product_j(L_j+1). Source verification can impose any cross-coordinate constraints on the actual w or exponents; only the honest source-to-action correctness equation is granted for this diagnostic.

The public attack searches each coordinate separately:
 
    for j in 1..m:
        p,q = B_j,Y_j
        for i in 0..L_j:
            if p == X_j: S_j = q; break
            p,q = F_j(p),F_j(q)
    S = Encode(S_1,...,S_m)

For every coordinate of any TRUE instance, correctness guarantees that the loop finds a match. For any match, including an earlier repeated state, q=F_j^t_j(p)=F_j^t_j(X_j). Hence the tuple is the dealer's exact shared state. Cost O(sum_j(L_j+1)) public evaluations and polynomial space, not product_j(L_j+1). The attacker need not show a globally consistent action vector or reconstruct an original certificate; it directly computes the same KDF input. In the hypothetical source embedding, if coordinate matches exist even on FALSE, it also opens there. If a coordinate has no match, this particular attack does not recover a complete tuple, but hard-TRUE security has already failed on all admitted TRUE instances with the stated bounds. This is not an assertion about the complexity of finding real source histories. No source verifier, PoW or signature is simulated.

The attempted repair by making each coordinate's hash key depend on the source witness loses the public common-function premise and the guaranteed commutation. Different keyed hashes need not commute. A proof for secret-dependent commuting generators would need actual public serialization and the exact source embedding, not a random-function assumption that ignores this constraint. This is the unresolved equation, not a construction.

## 3. A different commutative operation: authenticated set union

Consider state as an explicit finite set of hash tokens and action U_P(T)=T union P. Such actions commute for arbitrary token sets and require no bounded scalar orbit exponent. The same candidate gives X=B union P(w), Y=B union Q(t), S=X union Q(t)=X union Y. Thus S is public, independently of which source witness supplies P(w); arbitrary action extraction is unnecessary. XOR translations have the analogous public formula S=X XOR Y XOR B. Noncanonical witnesses and exponentially many possible action subsets do not fix the joint public view.

Attempt to compress sets into canonical Merkle commitments with private token openings. Denote R(T) the canonical commitment to T. The required new dealer operation is a public-state action

    D_Q(R(T)) = R(T union Q)

computed from R(T) and Q alone, with no unknown token openings; the original witness must similarly act on the dealer's root. If the ordinary Merkle representation does not provide such a root-only update, this is not an implementation of the candidate. For example an insertion into a sparse Merkle map with known token/key requires its authentication path (and appropriate old leaf), not just the root hash; the unknown set determines siblings. Merely providing the old path for B does not provide the path for X, which may contain arbitrary future-source-dependent changes. If the proposed repair publishes a general public merge of committed states R(U),R(V) -> R(U union V), the attacker merges X and Y and obtains the exact same S. A restricted private-action update which does NOT permit public merge is the only remaining operation in this version, and must be explicitly constructed with a real joint simulator and original-witness-to-action map. No such hash-only update is provided by the standard commitment algorithm. This observation is specific to these action choices; it is not a lower bound for all commuting actions or all cryptographic accumulators.

## 4. Disposition and next selection

No qualifying advance. Stop these concrete variants before larger fixtures or parameter sweeps: the honest equations in Section 1 avoid canonical-proof equality, but public evaluation in Sections 2–3 reveals the key or fails to serialize the actions. The hard-TRUE attack is straight-line, classical, and uses only the published candidate state; thus upgrading its hash to QROM cannot repair it. Do not promote the abstract commuting-action interface to a hash-only construction, do not assume a generic group-action hardness primitive, and do not substitute independent hash-chain work for any original ground.

A distinct next candidate would have to realize a source-to-action embedding in which the dealer can act efficiently on the public statement state, all qualified original witnesses can act on the dealer state, the shared outputs coincide, and no alternate action or direct public state combination permits recovery absent a certificate or justified independent break. These obligations must be jointly implemented, not assumed from commutativity. No claim that the interface is necessary for all WKEM constructions. Preserve all original three grounds, LC maturity and claim-prefix policy, R316 correction, R225 native endpoint scope, N-of-N malicious setup/capsule correctness and QPT auxiliary/related-capsule/forgery obligations. No ordinary PR comment or user notification.
