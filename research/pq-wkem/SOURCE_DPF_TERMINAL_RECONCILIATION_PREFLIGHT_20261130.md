# Original-source release via two-share prefix PRG reconciliation — 2026-11-30

Nonqualifying analytic construction/repair iteration. No completed WKEM or security theorem, no consensus or native signature tests.

## Selection and provenance

Start: syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918, head 30eca15aca28ec191ab6a2007106915e5f5b646d. Read PR metadata, recent substantive comments including R225, exact head commit metadata and SOURCE_COMMUTING_ACTION_RELEASE_PREFLIGHT_20261130.md at that commit (blob 78ccf5d540315889b06e1566d88bb66b9c929879). Re-read head before preservation; destination absent (404 NOT_FOUND). No external literature, web, additional repositories, new Core source claims, agents, executed local checker or measured duration.

Missing original operation: classical PPT Build_inc(x_W,sigma_cancel) before any future qualifying original evidence and public Open_inc(C,w) giving the identical frozen capability on EVERY accepted original witness; with full-public FALSE/hard-TRUE QPT recovery and native forgery security. Let V_x be the complete original verifier including all three independently sufficient challenge grounds, actual claim binding, timing, authentication and LC coverage; fix a public polynomial witness length bound n with injective padding and a rejecting parser. This is notation, not a replacement relation.

Mathematical change from transferable wire labels / R289 and the last commuting-action preflight: make the evaluator maintain an ordered PAIR of PRG seeds with an entire witness prefix as the only routing index, rather than obtaining separate local gate labels, using a two-share point-function style correction mechanism. Attempt to move global consistency into the transition recursion itself, and reconcile all accepted terminal pairs by ONE correction word. No additive private-coefficient oracle or commuting actions are required. Test whether the correction can actually be generated before future evidence and whether both publicly serialized keys admit shortcuts. A classical failure suffices to reject the concrete variant; no assumption of QROM security.

## 1. Explicit proposed evaluator

Let G expand a lambda-bit seed to two (lambda-bit seed, control-bit) pairs (G_0(s),G_1(s)); let F be an independently domain-separated terminal hash with lambda output bits. A state on side i in {0,1} at prefix p is (s_i(p),t_i(p)). Build would choose independent root seeds and t_0=0,t_1=1. For a prefix p, let the public correction data for next bit b be (a_{p,b},d_{p,b}), of seed length and one bit respectively. Eval is the following entirely public recursion, which uses both keys:

    (u_i,v_i) = G_b(s_i(p))
    s_i(pb) = u_i XOR (t_i(p) * a_{p,b})
    t_i(pb) = v_i XOR (t_i(p) * d_{p,b})

Here multiplying a bit by a string means either the all-zero string or that string. There is no independent choice of a wire label in honest Eval. Both seed states are uniquely determined by the entire prefix and serialized public correction function. Corrections can be separate per direction (more freedom than ordinary point correction); this does not yet specify a polynomial representation of the function p,b -> (a,d).

Desired terminal invariant for complete padded original evidence w:

    V_x(w)=0: (s_0(w),t_0(w))=(s_1(w),t_1(w))
    V_x(w)=1: t_0(w) XOR t_1(w)=1
              F(s_0(w)) XOR F(s_1(w)) = D

for ONE hidden D across all accepted w. Build samples uniform K and publishes z=K XOR D; Open computes the two terminal states and recovers K'=z XOR F(s_0(w)) XOR F(s_1(w)) when the control parity is 1. Publish an authenticated symmetric encryption of the frozen native contribution using K, bound to full context, safe native message, capsule and verification key. An honest implementation may reject invalid V_x(w), but security cannot depend on that check. On accepted w, the invariant gives K'=K irrespective of the source branch or witness; even the terminal pair itself need not be the same. On rejected inputs the differential is zero. The public z is not enough unless D is hidden. The ordinary decryption failure probability does not prove D hiding.

Unlike a single-target DPF this would have to reconcile an unknown, potentially enormous and noncanonical accepting set. Two independently hidden FSS keys would be a different model: here the public adversary has both roots and all correction data and can run either side, with arbitrary auxiliary information and native checking keys.

## 2. Constructive local correction and the live-prefix repair

For parent control parity 1, both input seed expansions are computable to a dealer who knows this parent state. Exactly one side is corrected. To make child b coalesce, choose

    a_{p,b}=u_0 XOR u_1
    d_{p,b}=v_0 XOR v_1.

To make a child live (parity 1), choose arbitrary a_{p,b} and d_{p,b}=v_0 XOR v_1 XOR 1. If parent is already fully coalesced then both corrected children stay coalesced for ANY common correction data, by deterministic evaluation. These equations are exact and do not rely on a hidden local label. Thus a prefix tree can in principle encode arbitrary accepting sets using coalescence for empty subtrees and noncoalescence for live subtrees. This is not a practical Build algorithm: it presupposes the extendibility predicate

    E_x(p) = exists suffix q of length n-len(p): V_x(p||q)=1.

Moreover the obvious repair of terminal parity by setting live iff E_x(p) destroys the desired hard-TRUE behavior: given both roots and public corrections, starting from the root choose any child of parity 1. If the current node has E=1 at least one child does; by induction the algorithm finds a qualifying ORIGINAL certificate in at most 2n expansions of pair states. It is a witness-finding algorithm, not an unauthorized recovery without a witness. It does not by itself contradict the recovery-to-certificate requirement, but it means a practical dealer could not justify hardness of TRUE under arbitrary capsule auxiliary input using this invariant. In particular generating the capsule plus the traversal solves the original bounded existence/search problem whenever TRUE. No inference is made that ordinary source witness search is always hard or that all possible WKEM must encode E.

Repair attempted: keep every prefix live, or allow dummy live prefixes until the final input bit; encode no E in internal control parity. This eliminates that greedy certificate-search shortcut. It also eliminates the need for a dealer to know E at each prefix. Only the final correction must check V_x itself, which is classical PPT. The exact outstanding operation is to serialize the seed correction data for final positions, not the Boolean V evaluation.

## 3. Final correction reconciliation, tested algebraically

At a final edge p,b with live parent and expansions (u_i,v_i), choose a pair (r_0,r_1) with the untouched side's seed fixed to its expansion u_j (where t_j(p)=0). The corrected side's seed is freely set by a_{p,b}=u_{1-j} XOR r_{1-j}; choose d_{p,b} to set terminal control parity to V_x(pb). For V=0 use the exact coalescing formula. For V=1 this demands

    F(r_{1-j}) = F(u_j) XOR D.

This is a new explicit source-conditioned terminal operation. For independent terminal hash F, choosing D in Build and then correcting the seed of every live accepted terminal pair requires finding a preimage of a different target for each distinct untouched seed. The dealer cannot freely choose both sides at this final edge (control parity 1), so an assignment of a fixed hidden pair of seeds to every accepted terminal edge is not available through the correction equation. It would require a new two-sided transition mechanism. Neither the local correction formula nor the availability of V_x supplies a hash inversion algorithm. This is a scope-specific failure of the candidate, not a hardness theorem about all source-specific release.

A proposed repair avoids preimages by choosing D only after the terminal pairs are computed, using one accepted terminal pair (if known). With two distinct accepted unordered nondegenerate terminal pairs chosen independently of terminal F, their XOR differentials agree with probability exactly 2^(-lambda) in a random function model: even if they share one endpoint, conditioning on that endpoint and one other value leaves a distinct independent uniform hash output. A single common z cannot then give correct decryption on both. This calculation is only for pairs independent of F; it is not a bound for adaptive correlated dealer states, and it does not establish QPT hiding. Correlated pairs must be constructed, not assumed. It suffices to reject a terminal-hash-after-independent-PRG repair, before larger examples or parameter sweeps.

Another repair is to publish a separate terminal mask z(w)=K XOR F(s_0(w)) XOR F(s_1(w)) for every accepted input. Then correctness is immediate, but a plaintext table of accepted inputs exposes actual certificates and an explicit table is not a polynomial Build for the original unknown accepting set. A public succinct mask generator would need exactly the missing noninteractive correlation: z(w) is publicly computable for valid ORIGINAL w, but the attacker cannot compute it at a false w together with that w's differential, nor extract K from its representation. The formula itself contains the secret K, and publishing K or a general mask function that returns that formula for rejected w leaks K immediately. A public if-check wrapping a representation with K is not cryptographic gating.

Try instead a last step that corrects BOTH seeds for accepted inputs to fixed secret r_0*,r_1*, choosing a separate correction on each side. This makes the equation hold without hash inversion, since D=F(r_0*) XOR F(r_1*). But the public evaluator requires a function of the source input that outputs both correction strings:

    a_i(w)=G_b(s_i(p)).seed XOR r_i*   on V_x(w)=1.

The rejected branch must not expose this difference. Both expansions are publicly computable for any prefix; an algorithm extracting these corrections without a valid input immediately obtains the hidden pair. Encoding r_i* inside an ordinary public conditional program gives the adversary the pair regardless of V. Encrypting the correction with a key derived from a valid witness only shifts the release obligation to that key; the dealer does not know all such keys. This repair thus gives no serialized public Build/Open independent of the original missing gate. No claim that arbitrary secret-dependent two-sided corrections are impossible.

## 4. Simulator target and disposition

The intended full-public hybrid would sample roots, correction representation, terminal correction z, native key/message/context, auxiliary source data and siblings, and replace the real capability encryption with an encryption under an independent uniform key. It would need to show that even conditioned on all corrections and arbitrary source-dependent auxiliary input, obtaining K or a valid forbidden native capability entails actual original evidence or a separately justified QPT hash/native break. Since the proposed correction generator is absent, this distribution cannot be sampled or reduced to an independent hardness instance. Ordinary two-key DPF privacy with one share hidden does not apply when both are public. No QROM programming, extraction, or same-message signature-security claim is made.

Stop this candidate rather than implementing larger DPF trees, random differential experiments, a canonical accepting witness, or assuming private ideal correction evaluation. The mathematical repair by retaining dummy live paths avoids the early greedy search, but terminal reconciliation (the explicit hash-preimage or hidden two-sided correction equation above) is still missing. This is distinct from R327's low-degree additive coefficient family; no rank theorem or standalone packing optimization is proposed. Next selection should not be another per-prefix PRG correction variant unless it constructs the terminal equation with a jointly simulatable source-dependent public representation. Preserve R316 correction, all original three grounds and timing/LC/claim-prefix binding, R225 slot-global versus activation-specific native endpoint, malicious N-of-N/capsule correctness, sibling and auxiliary input obligations. No ordinary PR comment or user notification.
