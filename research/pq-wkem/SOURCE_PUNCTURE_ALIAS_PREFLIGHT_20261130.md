# Puncture-first source projection and alternate-seed repair — 2026-11-30

Nonqualifying analytic construction/repair iteration. Not a completed WKEM, a new Core finding, or a deployment recommendation.

## Selection and provenance

Actual start d0c363eb8c304eaa58f5965b684ffd3f6cd2c58c, syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, head commit file metadata, exact head SOURCE_DPF_TERMINAL_RECONCILIATION_PREFLIGHT_20261130.md (blob a76d9d3c1ba6877653dce1634b0e22922a8a4198), preceding SOURCE_COMMUTING_ACTION_RELEASE_PREFLIGHT_20261130.md and SOURCE_SIGMA_CHALLENGE_SWITCH_PREFLIGHT_20261130.md at their pinned refs. Re-read unchanged head; this destination absent (404 NOT_FOUND). No external web/literature, new Core claims, other repositories, agents, executed checker or measured duration.

Missing original operation: classical PPT Build_inc(x_W,sigma_cancel) before future evidence, public Open_inc(C,w) for EVERY qualifying ORIGINAL certificate, giving the identical frozen native capability, with arbitrary QPT full-public FALSE/hard-TRUE recovery and native forgery security. Let V_x be the complete original verifier including the three independently sufficient OR grounds and actual source authentication, claim scope, maturity and time rules. This notation does not instantiate or change the verifier.

Mathematical change from R289 transferable local labels and the preceding DPF multi-terminal reconciliation attempt: choose ONE punctured secret leaf at a public context index; make the entire original certificate authorize access to that leaf by a second, projected route. There are no independent intermediate gate labels to splice, no private additive coefficients, and no requirement to reconcile different random terminal hash differences across exponentially many accepted witnesses. Seek a concrete alternate seed computation that supports all noncanonical source witnesses without disclosing the leaf. Start with a standard single-target puncture, whose joint public-view simulator is independently definable; do not assume a source-conditioned unpuncture primitive.

## 1. Exact base distribution and simulator constraint

Let G:{0,1}^lambda -> ({0,1}^lambda)^2 be a domain-separated PRG. For a fixed public context index tau of length n=poly(lambda), sample S_0 uniform. For i=1..n compute (U_i0,U_i1)=G(S_{i-1}), S_i=U_i,tau_i, P_i=U_i,1-tau_i. Publish P=(P_1,...,P_n). This is a standard punctured tree key: to evaluate a leaf z != tau, take the first divergent position j, start with P_j, and expand along z_{j+1}..z_n. The target is T=S_n. Use a diagnostic independent uniform key K, z=K XOR T; a real payload would need domain-separated expansion and authenticated binding to full native and capsule context. Do not assume signature entropy.

A useful base reduction (not source release): if G is a quantum-secure PRG in the ordinary classical challenge-input model, (P,T) is QPT computationally indistinguishable from n+1 independent uniform strings. Hybrid from the root down, replacing each expansion along the distinguished path with an independent pair. At step i all earlier siblings and the incoming S_{i-1} are independently uniform, so a standard PRG challenge pair replaces (P_i,S_i); the reduction computes all subsequent expansions and the rest of the public distribution itself. The loss is at most n times the relevant PRG advantage. In particular this proof does not require quantum access to a hidden PRF oracle. It does not turn concrete SHA preimage/collision resistance into PRG security, and makes no QROM programming claim.

Suppose a repair publishes A sampled by a PPT algorithm from (x,tau,P,z,aux) and fresh independent coins only, and an honest public evaluator uses any valid original w together with those values. Here aux, w, x, native context and checking keys may be correlated with each other but independent of fresh tree seeds and diagnostic K; w can be nonuniform classical advice. Hybrid replaces (P,T) with uniform (P,T) and constructs z, A and all public values from that challenge. Then K is independent uniform conditioned on (x,w,tau,P,z,A,aux), since T is fresh uniform and z=K XOR T. Even the honest evaluator with the actual w recovers K with probability 2^-lambda in the hybrid. Thus correctness on such TRUE instances demands a new helper correlated with the punctured secret beyond this efficiently simulatable view. Publishing additional public outputs evaluated from P, even at exponentially many implicitly represented non-target indices, adds no such correlation when the honest evaluator is PPT. This is only a selection test for this candidate; arbitrary source-dependent helpers and adversarial source/setup correlations are outside its premises. It is not an impossibility result for original-source WKEM.

## 2. Concrete alternate-seed route

Instead of generating all auxiliary data from the punctured view, allow Build to use the private path states. Consider the last edge, with a=S_{n-1} and b=tau_n. Write

    p = G_{1-b}(a)       (published last sibling)
    T = G_b(a)           (hidden target)

Try to release using an alternate parent seed u(w) computed from the whole original source certificate, rather than the canonical preimage a. Honest Open expands u(w) and returns z XOR G_b(u(w)); check G_{1-b}(u(w))=p as a binding guard. The exact missing source-dependent equation is

    G_{1-b}(u(w)) = p
    G_b(u(w)) = T

for every accepted original w, where Build chooses a and helper A without future w, and u is computed by a serialized public PPT algorithm. The second equality, not the ordinary guard, is essential. This route would allow distinct u if the generator were specially correlated, and hence is not intrinsically dependent on canonical source witnesses.

Test the natural hash realization G_i(v)=H("seed-child" || i || v) with injective domain encoding. Under collision resistance, an efficient source evaluator outputting u distinct from dealer a with the required sibling equality immediately gives a collision (a,u) in the indicated child hash, to an algorithm that ran Build with known coins and has the same fixed original w. If it instead always outputs a, the candidate has reduced to release of one common dealer-selected hidden parent seed. The source relation does not contain that seed. There is no witness-to-parent map in ordinary GGM. This argument is not a proof that alternative non-injective generators cannot work; it identifies why the apparent multi-witness flexibility does not arise from ordinary hash expansion.

## 3. Source-bound sibling programming repair

Try to replace the random published sibling p with a genuine public original-source commitment R, so an authenticated opening rather than an invented OTS token controls the alternate route. Even grant a source relation with a single commitment (stronger restriction than the original OR relation). Build chooses a, publishes alpha=R XOR G_{1-b}(a), and uses shifted sibling

    J(v)=alpha XOR G_{1-b}(v).

Then J(a)=R without inverting a hash. For any alternate u with J(u)=R, cancellation gives G_{1-b}(u)=G_{1-b}(a). The public offset has not changed the preimage/collision equation. In particular supplying an authentic Merkle proof, chain suffix, or authenticated nonmembership witness for R does not supply a preimage of this shifted child hash. Encoding the source witness as u by a public hash does not establish the equality. If a specific source witness happened to satisfy it, the dealer would still need the second equality for all qualifying witnesses.

A different repair makes the sibling branch deliberately lossy:

    J_x(w) = R             if V_x(w)=1,
             H("reject" || ctx || w) otherwise.

Build and Open can compute this branch in PPT without a witness known to Build; it no longer imposes an unrelated preimage. Now try to realize a paired child map (J_x(w),B_x(A,w)) in which the other child equals the hidden T whenever J_x(w)=R via actual valid original evidence. Publishing B_x(A,w)=H(ctx||J_x(w)) gives a public target H(ctx||R). Publishing a keyed hash of J_x(w) with a public key does the same; exposing a secret-keyed hash implementation lets the adversary evaluate on R directly. Publishing only a hash commitment to its secret key leaves Open unimplemented. A public conditional containing a literal T is also not a gate. The required new operation is a projected evaluator for the SECOND child that uses the entire authenticated witness, returns T for all qualifying original w, does not expose it through its representation or direct evaluation on R, and can be serialized by a dealer knowing T and x but no future certificate. The lossy branch itself provides none of this. Do not interpret the puncture simulator of section 1 as simulating the new correlated helper.

One more concrete thought: have the dealer choose a second independent tree, publish its full root and seek an alternate path whose leaf equals T. If the second root is independent of the first target, its polynomial-time evaluations (even with a hardwired valid source witness independent of T) cannot reliably hit T by the base hybrid. If the dealer instead publishes the same hidden parent or a sibling subtree that contains the target along a publicly known path, the adversary can directly descend, no source needed. A secret-dependent cross-tree alias map would have to construct the missing second-child equation, not merely assert existence of a matching leaf. Do not pursue larger trees or random leaf-collision searches.

## 4. Disposition and exact handoff

No qualifying advance. The single puncture cleanly separates the missing source projection from ordinary PRG hiding but the actual alternate-seed repair either forces one dealer-generated seed or lacks a jointly simulatable paired-child generator. Ordinary QPT PRG security cannot both hide T and supply it from the punctured public view even to a hardwired source witness. A materially different next attempt would need a real correlated setup distribution beyond that view; it must not assume the second-child projection as a primitive already promising release. No representation-only extraction, source authentication by an optional if-check, or claims about arbitrary hash-only constructions. No implementation of native release, malicious setup, sibling/auxiliary composition or source predicates. Preserve all three grounds, actual LC coverage and R316 correction, R225 slot-global versus activation-bound native endpoint, frozen cancellation message, useful completeness, and QPT recovery/forgery obligations. No ordinary PR comment or notification.
