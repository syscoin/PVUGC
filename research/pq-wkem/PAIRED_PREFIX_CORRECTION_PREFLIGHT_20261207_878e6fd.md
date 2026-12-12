# Paired-prefix seed correction preflight — 2026-12-07 UTC

NONQUALIFYING: no original release construction. Do not notify or treat as completion.

## Scope and selection

Actual syscoin/PVUGC PR #1 was open, draft, unmerged, head 878e6fd188a661fd4982c1f2ec96256d9737912f on research/pq-wkem-validation-20260918. Read the exact preceding SOURCE_CORRELATED_SAMPLE_TRANSPORT_PREFLIGHT_20261207_fb1fb8e.md, blob 58f6e21069618f857569162179e223b2be8dc3e6, and the recent substantive issue discussion through R225. A narrowly scoped commit-message query for DPF returned no matches; this is not a novelty guarantee. Destination returned NOT_FOUND at the rechecked start head. No new Core claims or external research.

Missing operation: compile the original bounded three-branch source verifier R_x into a witness-free hash-only classical-PPT Build of a public paired-seed evaluator, which releases the same fixed native cancellation capability S on every original qualifying witness. False and hard-true arbitrary public recovery/accepted native forgery require actual certificate extraction or an independently justified QPT break.

Mathematical change from R289 and prior correlated-sample transport: use synchronized seed expansion along a SINGLE entire witness prefix, with the two evaluator states sharing a correction word at each level. Unlike independent wire labels, this attempts to carry global input consistency structurally, using prefix-derived state rather than a local gate output that can be transplanted. Unlike a hidden-seed transport between independent hash domains, both evaluators' seeds are available and honest traversal is explicit. Need compact corrections without enumerating the source witness space. The following tests are symbolic preflights of that operation, not another independent-label experiment.

## 1. Concrete paired correction candidate

For a bit of S, use two publicly serialized root states (s0,t0),(s1,t1) with lambda-bit seeds and one-bit controls. Initially t0 xor t1=1. Domain-separated hash expansion G_j(s) supplies two child seed/control pairs (g_{j,b}(s), u_{j,b}(s)), b in {0,1}. For each depth j and branch b the builder publishes a correction word C_{j,b} of lambda+1 bits. Public traversal on an actual encoded original witness w applies

    z'_{i,b} = (g_{j,b}(s_i), u_{j,b}(s_i)) xor t_i C_{j,b}
    z_i = (s_i,t_i), i=0,1.

Equal states remain equal under every subsequent branch, regardless of correction. Let D_{p,b} be the XOR of the two raw child states for prefix p. The new pair difference is D_{p,b} xor (t0 xor t1) C_{j,b}. An active prefix has t0 xor t1=1. To prune an inadmissible continuation at an active prefix (e.g. a locally invalid source trace transition), exact collapse requires C_{j,b}=D_{p,b}. To preserve an active child, the last bit of D_{p,b} xor C_{j,b} must be one.

Unlike ordinary dual-label garbling, a successful honest traversal doesn't need to pick arbitrary internal labels: it runs both root paths on the same entire bit sequence. This is not yet security against a malicious user with both roots and all correction words; it only describes honest traversal. A working Build would have to establish the paired invariant for ALL original witness paths simultaneously, not sample one accepted path.

At terminal depth n, candidate output for a capability bit is

    O(w) = h(s0(w)) xor h(s1(w)) xor (t0(w) xor t1(w)) V

with a fixed public final correction bit V. Here h is an independent domain-separated output bit function. Dead equal states give zero, so encode S by trying to force O(w)=S on every accepting path. Repeat with independently framed domains per bit or use vector output. The source verifier's result is NOT allowed as a post-output conditional; it must determine which paired paths actually have the releasing state. This is a complete public evaluator for given tables, but no correct polynomial table generator has been supplied.

## 2. Solve the correction equations before implementation

For a single designated path known to the builder, choosing the off-path correction at each depth using that path's two raw states is straightforward. That does not help this problem: Build has no future evidence and cannot choose one privileged witness.

For two active prefixes p,q at the same level whose same child branch b must collapse, the one shared correction is required to equal BOTH D_{p,b} and D_{q,b}. For a fresh G_j domain with four distinct seed inputs independent of that domain, the XOR differences are independent uniform lambda+1 bit strings in the ideal random-function model; the equality occurs with probability 2^(-lambda-1). This conditional calculation is ONLY for such fresh distinct seeds (not a bound for adaptive arbitrary Build or concrete SHA). The exact equality requirement itself has no probability assumption. The same issue is possible even if one uses branch-specific rather than shared-across-branches corrections. For active paths a control-bit contradiction can arise as well.

The independent final h mask yields a second equation: for all accepting p, V=S xor h(s0(p)) xor h(s1(p)). For two distinct terminal pairs with four fresh distinct seeds independent of h, their one-bit masks agree with probability 1/2; vector masks of L bits agree with probability 2^-L in that restricted model. The equations cannot be satisfied by ordinary single-path DPF correction generation. This is a correctness failure before public security. No claim of a universal hash-only impossibility follows.

## 3. Attempted repair: dynamic corrections with paired-prefix consistency

Replace the static correction with a polynomial public function F(x,p,z0,z1,b). At a locally invalid transition choose F=D_{p,b}; at any locally valid one choose F=D_{p,b} xor Delta(p,b) where Delta has final bit one. Then the next pair difference is precisely Delta, while the two individual seeds retain their hash-expanded value in the share whose control was zero. This is an explicit public, witness-free way to prune prefixes without an exponential correction table, provided local validation can actually run on the complete prefix. It does NOT establish secrecy. The honest traversal has polynomial runtime because it follows one path only.

Try to choose Delta to make the terminal value fixed independently of the witness. For any desired terminal pair difference d and one remaining raw child state a from the control-zero share, the other child is a xor d. The final correction requires

    h(a_seed) xor h(a_seed xor d_seed) = S xor V

on every accepted path with active control. If we set d_seed=0, the left hand side is zero, forcing V=S in the public capsule. If we instead use fresh independently sampled d_seed, the masks differ across future accepted paths; a single V does not reconcile them. If we compute d_seed by searching for the equality, the search target S xor V is precisely the secret-dependent value the public evaluator was meant to conceal. Publishing it releases S, while supplying a secret search evaluator assumes the missing operation. For L-bit independent ideal h, an ordinary random search for a prescribed independent mask has expected 2^L trials in that model, and the original witness is unrelated to that newly invented search task.

A second version tries to keep the terminal seed pair globally fixed by normalizing the two seeds to constants per verifier state. With the above single correction, the control-zero share's raw seed cannot be changed by F; forcing both individual seeds to a fixed pair requires an additional correction for that share. If both corrections are public and dynamically computed using the desired states, evaluating the normalization at the accepting state directly reveals the pair, regardless of authentic prefix. If constants are hidden, the normalizer is an unimplemented source-dependent evaluator. Static per-state tables only help if the full necessary state space can actually be materialized polynomially and arbitrary state entry cannot be forged; merging histories with insufficient state reintroduces the recorded consistency gap, and complete-state enumeration is not an accepted solution.

Thus the dynamic repair does remove the single-word pruning constraint at the honest evaluation level, but it leaves the EXACT original missing equation at terminal value reconciliation, with a hidden target and all accepted prefix-dependent seed pairs. It also has no extraction from adversarial use of intermediate states, so correctness alone would not be enough. Do not implement larger DPF fixtures, adjust output size or retry the same static correction with extra bases. This repair is rejected before implementation under the selection rule.

## 4. Handoff and full-public model

A candidate worth implementing next must genuinely construct the secret-dependent terminal normalization without exposing the normalized pair or target publicly, without querying an ideal evaluator, and without knowing the future original witness. Alternatively it must change the release representation so terminal reconciliation is not required at all. A source commitment, authenticated root, local pass bit or proof of a verifier execution is not such a normalization. A standard two-key function secret sharing privacy guarantee with one share hidden is irrelevant here: both roots, all tables and all other capsule data are public. Any reduction must preserve their joint distribution with native VK/message, correlated source coins, other capsules and selective openings. No claim that public recovery necessarily traverses the evaluator honestly or provides an accepted prefix.

Keep the original OR relation and all admission, relevance, claim binding, maturity and finite-evidence requirements. Do not change R316's coverage-only correction; no greater SYS work or second notary for branch 3. Keep native endpoint slot-global or truly activation-bound per R225, useful completeness before irreversible funding, N-of-N setup and erasure independent of challenge quorum, all contributions released by one original witness, and QPT exact recovery versus same-message accepted forgery obligations.

No actual code/checker, agents, native signing or QPT experiment was invoked; the explicit dynamic correction was algebraically rejected at the secret-dependent terminal step. The conditional random-function observations are not concrete SHA or QROM theorems. No production changes, new source assumptions, ordinary PR comment or qualifying notification. No continuous work between executions claimed.
