# Source stack-machine weighted transition release preflight — 2026-12-01

Nonqualifying construction/repair iteration. Not a completed WKEM; no ordinary PR comment or notification.

## Selection and provenance

Actual start syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 78ed1acdd0861d14d530bbf402478869a297a4e6. Read PR metadata and recent substantive discussion including R225, exact head commit metadata, SOURCE_WHOLE_WITNESS_SALTED_RECONCILIATION_PREFLIGHT_20261201.md, and exact-head atomic query cover, OR transcript fork, DPF reconciliation and puncture-alias preflights. Narrow filename checks for weighted/optimization/flow and prior complement approaches; no archive-wide novelty claim. Rechecked unchanged head and destination absent (404 NOT_FOUND). No web, other repository, Core source claim, executable checker, subagent or duration claim. Static derivation and explicit four-rule negative control below.

Missing original operation: classical PPT Build_inc(x_W,sigma_cancel) before future source certificates, public Open_inc(C,w) with the SAME exact frozen native capability for EVERY qualifying original certificate. V_x denotes the entire original three-ground bounded verifier with actual claim/context/source authentication, depth, replay and timing; no change to that relation. Full public native/context/auxiliary/sibling view and arbitrary QPT recovery/forgery remain necessary.

Mathematical change: compile the complete verifier to a bounded stack-machine computation and attempt a path-weight release through its actual execution. Use a single ordered execution carrying the entire original evidence rather than separate local predicate tokens, independent hash pads, or R327 low-degree evaluator over a supplied trace. A single honest path telescopes to a common secret even with different witnesses and stack histories. The exact selection test is whether the endpoint weight is determined by the publicly serialized rule incidence without executing an authenticated path. Evaluate a nonlinear full-configuration hash potential repair if so. Reject before implementing any known public-linear or raw-mask variant.

## 1. Classical algorithms for the explicit candidate

A bounded deterministic verifier can be simulated by a finite two-stack machine (or an ordinary tape machine represented by left/right stacks). Fix x and the polynomial witness/time bounds; supply canonical w as the input bit sequence, consumed by the simulated parser. Reject malformed input and require exact end of input. Machine rules include their state, stack guards, symbol pushes/pops, and input read labels. Normalize accepting runs to a distinguished accepting state A with empty stacks, through a cleanup phase reachable only from verifier acceptance. Initial state 0 has empty stacks. States can incorporate the polynomial time counter if desired; the construction does not need to enumerate configurations. Only the public finite transition rule descriptions are stored. This is a generic compilation notation for the real V_x, not an implementation or test of the source checks.

Take a finite field F of size sufficient to encode a uniformly random key block K, or multiple independent blocks. For each control state q choose a secret scalar a_q. For each stack j and symbol h choose a secret scalar b_(j,h). Enforce a_A-a_0=K. The private potential of a configuration c is

    P(c)=a_state(c)+sum_j sum_{h in stack_j(c)} b_(j,h),

counting multiplicities. For each public transition rule r, let v_r be the integer vector with state change +1 at q', -1 at q and the net counts of symbols pushed minus popped on each stack (zero in other coordinates). Let theta contain the a and b values. Publish one weight d_r=v_r dot theta in F for each rule. For any actual application c -> c' of r, d_r=P(c')-P(c), including empty tests and input guards which have no contribution to the potential. Bind the rule program and capsule to full ctx. A proposed payload is authenticated symmetric encryption of the exact sigma_cancel under a key expanded from K in a separate domain.

Build samples K, samples theta uniformly subject to the endpoint condition, computes all d_r, and encrypts. The putative Open simulates the full original verifier on w, summing the weights of the actual transitions, including the cleanup. If accepted, the sum is P(A,empty,empty)-P(0,empty,empty)=K. Thus the weight equation itself gives every-witness same-key correctness for this idealized explicit compiler; neither a common source state nor exponentially many transitions indexed by entire stack configurations are required. The candidate is not secure, as shown next. Merely refusing to return a sum for rejected execution does not provide a security boundary.

## 2. Selection test: arbitrary public rule combination bypasses order and guards

Let e be the coordinate vector +1 at A and -1 at 0. For ANY accepting path, with rule multiplicities n_r, conservation of state and stack counts gives sum_r n_r v_r=e. Hence on every TRUE instance e lies in the F-linear span of the public v_r, irrespective of the difficulty of finding an accepting path.

An attacker solves the public linear system

    sum_r alpha_r v_r = e

by Gaussian elimination. If solvable, output sum_r alpha_r d_r = e dot theta = K and decrypt. The coefficients alpha_r need not describe a real path, be nonnegative, respect input labels, or respect stack top/order or guards. This is a straight-line classical PPT recovery from the capsule itself; no volunteered representation or query log is used. It gives recovery on all TRUE instances, even if no original witness is provided. It also gives recovery on any FALSE instance for which the public rule incidence span contains e. Hard-TRUE security would therefore require an independent reason why the linear solve also yields an original certificate, and no such reason follows from this construction.

A small explicit false diagnostic for the carrier (not an original bridge witness): states 0,1,2,3,A, one stack initially empty, rules

    0 -> 1 : push A_symbol
    1 -> 2 : pop B_symbol (requires top B_symbol)
    2 -> 3 : push B_symbol
    3 -> A : pop A_symbol (requires top A_symbol).

There is no accepting execution: the second rule cannot follow the first. Yet the sum of all four public incidence vectors is e, since each symbol has net count zero. Consequently the sum of their four weights is K on EVERY setup tape. No source forgery, hash break or native checking-key correlation is needed. This diagnostic concerns the machine carrier, not a claim that this particular four-rule machine is the actual original verifier. Adding a time coordinate does not fix the example: the same sequence of syntactic rules advances time consistently while violating the stack guard.

For precision, the rule-weight distribution itself is perfectly independent of K if e is outside the span: then some vector z in the kernel of the map theta -> (v_r dot theta)_r has e dot z != 0. Scale z to e dot z=1; translation by (K'-K)z bijects the theta hyperplanes for K and K' while leaving all published d_r unchanged. If e is inside the span, the preceding attack is exact. This is a statement about the weight distribution, not the full native view or arbitrary hash-only WKEM. Integer-valued variants with exact additive potentials admit the same reconstruction over Q when e is in rational span, even if the attack coefficients are not integers. Do not implement a larger machine or increase the field dimension: this public conservation attack applies unchanged.

## 3. Nonlinear repair preflight: hash the entire authenticated configuration

To avoid the public incidence combination, replace the local additive potential by

    P_s(c)=H("configuration-potential" || ctx || s || Encode(c)),

where s is a private fresh lambda-bit setup seed and Encode is injective including control state, time if present, complete stacks and input position (or the full relevant tape). The public evaluator is now intended to use per-transition differences

    Delta_s(c,r)=P_s(Next(c,r))-P_s(c)

in an additive group of lambda-bit words, with Next defined only on admissible applications. The endpoints are fixed, so Build knows D=P_s(A)-P_s(0) without knowing an accepted execution and can publish K-D. For every accepted w, an exact sum of the actual differences plus K-D recovers K. Unlike the first candidate, the required weight is specific to the full configuration, not a public incidence vector. Distinct histories can use different full states. This genuinely removes the algebraic premise of section 2, but the following is the missing serialized operation, not an assumption to invoke:

    public EvalDelta(C,c,r)=Delta_s(c,r)

on actual source computations, with a jointly simulatable public representation, and no arbitrary path sum or raw endpoint potential access which permits unauthorized recovery. An optional honest check that c was reached by a valid prefix is not a cryptographic boundary.

Try the literal one-correction-word-per-rule repair. In an independent random-function diagnostic, fix two distinct admissible configuration pairs (c,c') and (u,u') for one rule, with four distinct hash addresses fixed independently of the new potential hash. Their differences are independent uniform group elements; probability that the same public correction is the correct difference on both is 1/|F| (or 2^-lambda for XOR). Shared endpoints need separate accounting but do not produce a generic equality. Thus ordinary nonlinear hashing no longer supplies the compact reusable rule weight in section 1. This is an honest correctness diagnostic under the stated independence, not a QROM proof or concrete SHA hardness theorem.

A full per-configuration table can of course store the differences, but does not supply a PPT Build over the potentially exponential configuration set. If the seed is public, both endpoint potentials are immediately computable and the public K-D reveals K without evidence. If the seed is kept private, giving only a hash commitment to it leaves EvalDelta unimplemented. Publishing a public helper that evaluates both endpoint potentials separately also directly releases K. Publishing an evaluator for their difference on ALL admissible local applications would need security against arbitrary concatenations of different histories and against evaluating other paths with the same endpoint sum, not just correctness on honest execution; no such serialized secret-function evaluator or simulator was found. A correction computed with a public seed instead of the private potential seed reintroduces the endpoint computation. Do not use a secret oracle, programmed oracle during actual Open, or an independently sampled substitute potential.

There is a narrower genuine next operation: provide a polynomial public representation of secret full-state differences whose only efficient endpoint-difference recovery is via a complete authenticated ORIGINAL run. It must be generated by classical Build before the future witness, preserve exact telescoping for every witness, and support arbitrary QPT full-view simulation/extraction. Ordinary hash-based potential evaluation or a constrained PRF releasing raw potentials does not implement that operation. No optimization or parameter sweep is appropriate until it is constructed.

## 4. Disposition

The explicit path-weight candidate has correctness at the algebraic level but is rejected by public rule conservation. The full-configuration nonlinear repair changes the leakage premise but cannot generate the public weights. No secure source capsule, full-public simulator, malicious setup/abort and useful completeness, native same-message forgery composition, arbitrary unauthorized hard-TRUE extraction, or practical endpoint graph is established. No new consensus facts. Preserve all three independently sufficient original grounds, actual LC coverage and R316 correction, R225 slot-global versus activation-bound message choice, no online issuer, and the existing hash-only/offline constraints. Do not promote this preflight to a qualifying advance or a general impossibility theorem.
