# Paired-seed frontier transfer preflight — 2027-01-02

Nonqualifying symbolic construction screen. Start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, 953702ce5c205603dce46df6824c8a7f907d009d. Read actual metadata, recent substantive comments (R225 latest), exact head commit, OFFLINE_BEAVER_RESPONSE_PREPROCESSING_PREFLIGHT_20270102_3e2189e.md (blob 44db3d26a0c8e433233e39ea399d6ee7baa925c8) and COMMITTED_OR_PROOF_TRANSCRIPT_TRANSFER_PREFLIGHT_20270102_ad21253.md. R289/R303/R327 and corrected R316 remain regressions. No new Core facts, no external literature or web search, no claim of archive-wide novelty.

## Selection and exact missing operation

Try a two-seed function-secret-sharing style public encoding of the full original verifier, rather than independently obtainable wire labels, additive syndrome evaluation, proof-opening transfer or offline Beaver responses. The intended change is a synchronized pair of states along the ENTIRE canonical original witness prefix, with paired expansion that cancels identically in rejecting subtrees and releases one fixed signature at accepting leaves. Both evaluation keys must be public. Only jointly consistent prefixes are evaluated; this would avoid mixed intermediate-wire labels if the correction schedule can actually be built without enumerating the whole source tree. The open operation is explicit below; the missing operation is a serialized polynomial-time correction generator for all live prefixes of the unchanged original predicate V_x. Screen that generator before implementation; do not assume function secret sharing for arbitrary circuits or security of one share implies security of both.

Let every canonical bounded original witness have a padded n-bit injective encoding (including branch type and lengths). V_x includes all original authentication, claim relevance, depth and exact work rules. Noncanonical encodings reject. Consider the function F_x(w)=sigma if V_x(w)=1, and the all-zero string otherwise; this is the desired exact release, not an easier verifier. Bind context and capsule ID to all expansions. Let G(s,b)=(g(s,b),h(s,b)) expand a lambda-bit seed to a lambda-bit seed and a control bit using a domain-separated hash. Let J(s) expand a seed to the signature length. Start with two independently random seeds and control bits t0=0,t1=1. A proposed compact Build outputs these roots, a seed/control correction pair (a_i,beta_i) per depth and chosen branch, and a terminal correction d. For party j, on bit b at depth i update

    s'_j = g(s_j,b) XOR (t_j * a_{i,b})
    t'_j = h(s_j,b) XOR (t_j * beta_{i,b}).

The old t_j is used for both updates. Open traverses the actual original encoded witness in both machines and outputs

    J(s_0) XOR J(s_1) XOR ((t_0 XOR t_1) * d).

Here multiplication of a bit and a string means either zero or that string. Equal paired states stay equal under all further bits; hence pruning is irreversible. The terminal computation gives zero when both states equal, without relying on an optional after-the-fact V_x check. On every valid leaf the intended invariant is t_0 XOR t_1=1 and d=sigma XOR J(s_0) XOR J(s_1). This is a concrete attempt to encode F_x, not yet a Build algorithm.

## Multi-prefix correction compatibility

Suppose two distinct live prefixes p,q at depth i have control-bit difference one and both must prune their child b (because no completion of either child is an original witness). For prefix p exact equality after that transition requires

    a_{i,b}=g(s_{p,0},b) XOR g(s_{p,1},b)
    beta_{i,b}=h(s_{p,0},b) XOR h(s_{p,1},b).

The same equations with q must hold simultaneously. This is not a matter of choosing different correction bases: there is exactly one required correction per active seed pair for a given child. With four distinct seed inputs, fixed before an independent ideal expansion is sampled, the probability that the two required corrections agree is 2^(-lambda-1). This probability is illustrative of the independence case only; it is NOT a bound for adaptive chosen/correlated seeds, quantum adversaries or concrete SHA. If the four inputs are not distinct, use the actual XOR equality rather than that probability. Even if all branch pruning equations hold, two accepting leaves p,q need

    J(s_{p,0}) XOR J(s_{p,1}) = J(s_{q,0}) XOR J(s_{q,1})

for one common d. The usual single-active-path correction procedure gives neither equation across arbitrary simultaneously live prefixes. Build cannot merely use a single path for an arbitrary future witness, and cannot compute whether each subtree has an accepting original continuation by calling the verifier on a prefix.

## Attempted residual-state repair

Allow independent corrections at each exact residual verifier state r, representing the remaining accepted suffix language after a prefix. At Build, assign each such state a fresh paired seed/control state; route incoming edges to the assigned state, prune dead states. If there is a public deterministic layered graph of polynomial total size with explicit binary transitions, compute each party's correction to the prescribed successor using its own expansion XOR the successor seed, and similarly for control. This removes the preceding conflicting shared correction constraint by using per-edge, per-party corrections (the equal-state cancellation invariant must now be enforced by construction at dead states). One can compute terminal corrections per accepting state, giving the same sigma. This is a straightforward correct table construction for the explicit graph, not a claim of a secure function-sharing primitive.

But the graph itself gives an efficient ORIGINAL witness search: breadth-first traversal from the root, retaining predecessor and bit for each reached vertex, returns an accepting n-bit path whenever one exists. Layering and deterministic transitions ensure that the recorded path is a canonical complete original witness if the graph is exact. Thus this compact explicit-graph route cannot cover hard-TRUE statement distributions in which finding an ORIGINAL witness is computationally hard. It may be correct for easy relations; that is not the requested result. Even hiding the original residual-state names while leaving all reachable public transitions and accepting-state tests available does not change the traversal. In a full prefix tree this traversal and the setup table can both be exponential, so the argument is NOT a polynomial witness search for the original verifier circuit.

A single-active-path encoding likewise requires Build to know an accepted string; and if the two roots and exact prune invariant are public, the unique non-pruned child can be followed at each depth when all off-path children are equal and the live child is unequal. This uses the joint keys, not a break of a one-key PRG property. It is not an attack on arbitrary dense, implicitly represented live frontiers.

The genuine remaining repair would require succinct correlated expansion of the two seed machines for the ORIGINAL verifier, where live frontier transitions are not publicly enumerable in polynomial time but each original witness induces them, and terminal output differences normalize to one precommitted d. Neither independently sampled hash expansions nor the per-edge table supplies this generator. Giving a secret evaluator or a public V_x check followed by a separately readable sigma would be circular. Reject this specific compact shared-correction proposal before larger fixtures; no another seed length/branching factor sweep.

## Full-public simulation and limits

The individual seed key privacy normally sought in a two-server function-sharing setting is irrelevant when both roots, all corrections and terminal data are public. The above equations are honest-generation constraints, not an arbitrary recovery-to-witness reduction. Even an efficient correlated correction generator would still need a joint QPT simulator including native checking key/message, auxiliary source data and malicious retention, sibling capsules and selective openings, plus separate native forgery handling. No construction of that simulator is supplied. No new claim about the LC, source policy, native signatures, setup graph, DA or network. No checker invoked: symbolic pre-implementation screen only; no empirical or cryptographic security claim. Do not repeat by changing the seed expansion or explicit table size. Next investigate a materially different serialized evaluator or a justified nonenumerative correlated frontier generator that does not itself assume the desired source-conditioned transfer.

Path checked absent at the start SHA (404); PR metadata re-read before a non-overwriting single-file preservation operation. No ordinary PR comment or automation change. Publication is preservation only.
