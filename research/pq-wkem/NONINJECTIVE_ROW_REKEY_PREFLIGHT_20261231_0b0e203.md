# Noninjective certificate-indexed row rekeying — construction preflight, 2026-12-31

Research only; nonqualifying. Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start 0b0e203d96ec7d9b1e377771c5854e0ba22c4d37. Read PR metadata, recent substantive comments R153/R176/R177/R225, exact head commit metadata and its RESIDUAL_STATE_EDGE_TRANSPORT_PREFLIGHT_20261231_d28a624.md (blob af1cb13d0e79bfcaff660789784856c3a0bfe017), and NONLINEAR_REVERSIBLE_TREE_WRAPPER_PREFLIGHT_20261231_46b642b.md (blob 6fd2cbf46646b53658d4300a8c62346e5b8d9476). Exact new-file lookup at start SHA returned NOT_FOUND HTTP 404, as expected for a fresh path. No external literature, new Core claims, agents or executed checkers. This is a candidate-specific analytical derivation, not a novelty claim over the entire archive.

## Selection and intended construction

Missing operation: classical polynomial Build before future original source certificates exist; public Open on each full qualifying certificate obtains the same frozen safe native cancellation capability. Retain the entire original relation R_x, all three OR grounds and claim/source/window/endpoint bindings. R289's closest attack is mixing labels from incompatible executions; a reversible frame can be translated back to its underlying labels. The mathematical change tested here is **noninjective**, certificate-indexed label projections, with a public row-local ciphertext transformation that works without recovering the underlying labels. In contrast to the residual-state graph, retain the polynomial verifier circuit, not its expanded exact state graph. A projection is intended to remove the ability to translate a recovered label back to the underlying label. This is a proposed source-dependent gate implementation, not a speed or bandwidth optimization.

For a bounded canonical entire-certificate encoding w set d=H(context,w). Let underlying independent labels be lambda-bit strings. Test projected labels F_d(L) of mu bits, with 0<mu<lambda, e.g. a domain-separated truncated hash. An underlying two-input garbling row is

    c = u XOR P(a,b)

where a,b are underlying input labels, u is the underlying output label, and P is a lambda-bit hash pad in the gate/row/context domain. Intended projected row is

    c' = F_d(u) XOR Q_d(F_d(a),F_d(b))

where Q_d is a mu-bit hash pad in a separate domain. Evaluation with the two projected inputs should recover F_d(u), with no access to a,b,u. Attempt a single published row string c and a public algorithm T with

    T(d,c,F_d(a),F_d(b)) = c'.

Build should not need to enumerate d or future witnesses. If such a transform existed and could be jointly simulated, a certificate-specific garbling would at least have an actual public rekeying operation rather than only reversible wrappers. The eventual source input label acquisition and terminal correction still need implementation; grant them temporarily only to test the necessary middle-gate operation. In particular giving both base input labels publicly is rejected at selection: anyone could project both alternatives into the same chosen d, so whole-certificate hashing by itself does not prevent the known label mixing. This is not a proposed Build that uses an ideal source evaluator.

## Row correctness preflight

First test the uniform row-local transform without additional metadata depending on hidden a,b,u. It may use the public hash domains, context, gate/row identifiers and d. Fix these domains and a particular projected pair (alpha,beta). Let (a,b) and (a*,b*) be two underlying pairs mapping to (alpha,beta); let p=P(a,b) and p*=P(a*,b*). Correctness for every underlying output label u requires, by substitution of u=c XOR p,

    T(d,c,alpha,beta) = F_d(c XOR p) XOR Q_d(alpha,beta).

The second underlying pair implies the same equation with p* for every c. Thus

    F_d(z)=F_d(z XOR p XOR p*)       for every z.

This is an exact functional identity for an arbitrary deterministic transform; T need not be linear, invertible, or computationally bounded. A randomized exact transform obeys the same condition for each supported output (or fixing correctness-preserving coins). The necessary period subgroup of F_d must contain the span over F_2 of every such difference p XOR p* within the projected-pair fiber. The dependence on the projected inputs is already allowed; no assumption that T sees only c.

For a uniform independent random function F_d:{0,1}^lambda -> {0,1}^mu, the probability that it has a nonzero period is at most (2^lambda-1)*2^(-mu*2^(lambda-1)): for each fixed nonzero delta the domain partitions into 2^(lambda-1) disjoint pairs and all pairs must have equal outputs. This is a distributional classical calculation for the specified random-function projection, not a concrete SHA or QROM theorem. Noninjectivity of F_d guarantees a repeated projected input. Choose two distinct underlying pairs in the same fiber by a deterministic function of F_d, without P. Their independent P pads coincide with probability 2^-lambda. Consequently the exact universal transform fails with probability at least 1 minus the sum of the two exceptional probabilities, in these independent ideal domains. The calculation concerns a compiler required to work uniformly over all label choices, not an attack on one actual sampled row or a proof against schemes with extra row-dependent auxiliary data. It does not imply that finding the underlying pairs from a public capsule is easy. It is not a bound on approximate correctness for a randomly sampled label tuple.

## Attempted repair: use a quotient-compatible projected pad

Replace the nonlinear random projection by a public surjective linear map M_d of rank mu, so it is still noninjective and one might hope to make ciphertext rekeying homomorphic. In this case a necessary condition is

    M_d(P(a,b)) = M_d(P(a*,b*))

for all pairs with equal projections. If the pairs in a fiber number N, independent uniform underlying pads satisfy this condition with probability 2^(-mu*(N-1)). This is exact: condition on the first projected pad, and each other independent projected pad must match it. For the full lambda-bit input pair and same rank-mu projection on both coordinates, N=2^(2*(lambda-mu)). Domain separation between P and M_d is required for that calculation; selecting M_d adaptively from the pads is not covered.

There is a concrete algebraic way to meet the correctness condition: choose P itself so that its projection factors through the projected pair, i.e. M_d(P(a,b))=S_d(M_d(a),M_d(b)). Then publish a transform

    T(d,c,alpha,beta)=M_d(c) XOR S_d(alpha,beta) XOR Q_d(alpha,beta).

It yields precisely the required projected row. However the same underlying P must satisfy the factorization for every future d. If instead P is changed per d, Build needs a fresh row c_d=u XOR P_d(a,b), and the proposed single-row transform has not generated these. One could publish the base pad P(a,b) as a per-row translation token, recovering u=c XOR P(a,b); this exposes the underlying output labels of every row including the accepting output, defeating the garbled-output protection when the terminal key is derived publicly from that label. This would require a wholly separate source-bound terminal release, not the proposed rekeying repair. Neither choice provides jointly safe source-specific input acquisition or a terminal correction.

More general row-specific auxiliary data could escape the universal-transform identity. In that case the two underlying pairs used in the derivation might have different tokens and hence different T inputs. The next constructive problem is to give actual polynomial-time serialized tokens, computed once from the fixed rows, that enable all d-specific pad transport without exposing both projected input alternatives for a fixed d, and whose full public distribution is simulatable. Merely assuming a private oracle for T, a source-specific pad translator, or an obfuscated conditional label generator would assume the missing operation. Likewise independent random-function analysis of the row pads is not a native-signature correlated, related-capsule QPT proof.

## Decision and handoff

Reject the universal truncated-hash row transform before implementation by its exact correctness identity; do not run more projection dimensions, hash-placement, or quotient-rank experiments. The quotient factorization is a necessary algebraic repair in a restricted row model, not an original-source release advance. A candidate using additional correlated row tokens must specify their actual Build/Open and simulator, rather than claim this calculation rules them out. No tests were needed or run for these symbolic identities; no native cancellation signature or complete capsule produced. No source premise, original OR branch, malicious setup obligation, corrected R316 coverage-only status, R225 endpoint scope, R289/R303/R327 regression, or full-public QPT requirement is altered. No ordinary PR comment or user notification.

Preservation method: unique new file via contents API, branch rechecked immediately before creation; this endpoint has no expected-head argument. No force update or replacement. Commit and byte readback are to be checked separately.
