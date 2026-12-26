# Joint output fibers: source-conditioned exact constraint serialization — 2026-12-09

NONQUALIFYING static construction/repair iteration. No practical original WKEM, native cancellation signature or QPT theorem. Do not report as a missing advance.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open, draft, unmerged, same-repository branch research/pq-wkem-validation-20260918. Starting and immediately pre-write head 01ff537cf5a25096714c06d6fd9e8d7c3b70c5bc. Read metadata, substantive discussion through R225, exact head file SOURCE_CNF_ELIMINATION_PREFLIGHT_20261209_4d71d31.md (blob dbc2c340376eab0b2e02ba394ed08e54d32b2bad), and preceding SOURCE_REVERSIBLE_ORBIT_SERIALIZATION_20261209_1a9b461.md at 4d71d31b39dc2ea8c88f00f0e23348b65f3fbcfe. Narrow commit searches for joint CNF, output fiber, randomized constraints, resampling, output shares, rectangle, fiber, clause cube and saturation returned no results; these are not exhaustive novelty verification. New path absent at pinned head (404). Initial metadata call had a local schema argument-name error, corrected before the successful read. No external web, other repository, Core inspection, agents, native code or executed test claims. Single-commit response did not expose tree/parent; use one new research-only file via contents API (not an expected-head lease), with exact head check and readback.

Missing operation: serialized witness-independent classical PPT Build_inc(x,S), and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, with identical precommitted safe native capability S and full-public FALSE/hard-TRUE arbitrary QPT recovery/accepted native forgery security. R_x(w) below means the exact ORIGINAL verifier over a canonical padded n-bit certificate, with all three independently sufficient grounds and all source/authentication/claim/maturity checks. No easier relation or change of witness semantics.

Mathematical change relative to the immediate prior independent-output CNF: use **nonunique jointly constrained output fibers and a public nonlinear decoder**, not a separate exact Boolean graph for each key bit. Whole-key terminal enumeration and the one-output-bit clause-cube implication no longer apply directly; there is no published reversible move tape, low-degree coefficient evaluator, or independently usable gate labels. Eliminate the original verifier's internal variables rather than publishing an anonymously renamed verifier netlist. Test the joint representation, including decoder and simulator, before allocating implementation work. The following are actual algorithms with explicit resource gaps, not an assumed SourceOpen or hidden private evaluator.

## 1. Joint permissive fiber compiler

Build samples a uniform k-bit K (independent of the source) and publishes M=S XOR Expand(K,ctx), together with the usual context/native check. Let r be an l-bit freely chosen output share, t a k-bit share, z=(r,t), and public Dec(z)=t XOR H_k(r), where H_k is domain-separated and truncated to k bits. On a valid original certificate the desired joint output fiber is

    V_K = {(r,t): t=K XOR H_k(r)}.

It has exactly 2^l members, a fraction 2^-k of the full output domain. Distinct original witnesses and share choices can yield different encodings of exactly the same K. On an invalid original certificate initially allow all z except a fixed public sentinel z_0. This near-full decoy fiber is independent of K, has exclusion density epsilon=2^-(l+k), and is one CNF clause when the source is FALSE. It is deliberately not an independent per-bit decoy graph.

Exact Build algorithm: compile the Boolean predicate

    G(w,z) = (R_x(w) AND z in V_K) OR ((not R_x(w)) AND z != z_0)

to a Tseitin CNF; fix its root true and eliminate every internal variable via exact existential resolution, retaining ONLY w,z. Canonicalization to the full set of prime implicates is possible by exhaustive enumeration (not PPT). A deterministic decoder of this exact canonical graph picks r=0^l, substitutes w,r and determines t by unit propagation on a valid w. Justification: for each t_j, the clause consisting of the negated fixed w,r assignment plus the forced t_j literal is implied by G. A prime implicate subsumes it, and cannot omit the t_j literal since the valid fixed w,r has an extension. Hence the substituted formula contains a unit for every forced t_j. Honest Open can check R, but correctness of the output fiber itself, not this check, is what would have to control release. Decode t XOR H_k(r) and unmask M.

This is a serialized exact compiler and public evaluation algorithm, but its Build complexity is not established polynomial. On FALSE, canonical G is literally the single sentinel-exclusion clause independent of K, so there is no semantic key-dependent graph leak. This does not establish full-public security of M/native correlations, an efficient canonicalization, or a QROM simulator. In particular, an invalid w has many possible output candidates and the public native check is still available. The hard-TRUE branch needs a construction that samples its graph without finding a witness.

### 1a. Fat-rectangle extraction (joint outputs, including nonunique fibers)

Generalize invalid fibers to arbitrary sets F_w with at least (1-epsilon)2^m members for every invalid w, m=l+k. Valid fibers have at most delta*2^m members, delta=2^-k above. Consider any exact CNF on w,z, no hidden variables. Remove tautologies and repeated literals. Each remaining clause forbids one rectangle Q_w x Q_z, where Q_w and Q_z are nonempty Boolean subcubes specified by negating the clause literals. If its z-side has b distinct fixed coordinates, |Q_z|/2^m=2^-b. For each w in Q_w the entire Q_z must be excluded from that w's fiber.

If 2^-b>epsilon, no invalid w can belong to Q_w. Construct an actual original witness by setting the input literals of that clause to false and choosing all unspecified input bits arbitrarily. This works for arbitrary coupled output constraints and does not use a source hash inversion assumption or an adversary's volunteered internal representation.

Conversely, if no such fat rectangle exists, fix any qualifying original w*. Its output complement has fraction >=1-delta. The union of all active clause rectangles at w* has fraction at most N_c*epsilon, where N_c is the total clause count. Exactness implies

    N_c >= (1-delta)/epsilon.

Therefore if epsilon is negligible and delta bounded away from 1, any PPT exact Build on a hard-TRUE input either produces an extractable original certificate via a fat rectangle or exceeds its polynomial size bound. For the sentinel example a non-fat rectangle excludes at most one z; otherwise it immediately gives a real witness. A source search reduction simply runs the putative PPT Build on any chosen S and scans the clauses for a fat rectangle. This is a construction/resource obstruction under the hard-TRUE premise, not unauthorized recovery (the extracted certificate is authorized). It is different from the previous independent-bit argument; the full output fiber can be nonfunctional and no per-bit decoy point is needed. No general impossibility for arbitrary circuit encodings or computationally secure WE claimed.

## 2. Matched-density nonlinear share repair

To remove the saturation premise, replace the invalid fiber by

    F_w = {(r,t): t=D(w) XOR H_k(r)},

with a public D (e.g. fixed zero as a first test). Both valid and invalid fibers have fraction 2^-k. Build still uses exact existential elimination; on valid w and fixed r canonical prime implicates still force t. The fat-rectangle threshold is now nearly one and gives no meaningful size barrier. The original operation is unchanged. This is the explicit repair to Section 1a, not increasing fixture size.

Test whether the hash share graph itself can fit compact joint clauses. Fix any known invalid padded w0. The restricted formula over r,t must describe the graph of H_k(r) XOR D(w0). In the ideal independent random function model for H_k, take D(w0) fixed independently of this oracle restriction (in particular D=0). A clause forbids a subcube rectangle A x B in r,t. For that clause to be sound the graph must avoid this rectangle. For a fixed nonempty rectangle the probability is exactly

    (1-|B|/2^k)^|A| <= exp(-|A||B|/2^k).

There are at most 3^(l+k) rectangles. Set T=(l+k) ln 3 + lambda ln 2 + 1. Union bound shows that except with probability <2^-lambda, no sound rectangle has |A||B| >= T*2^k. This holds simultaneously for all rectangles, including those chosen adaptively by a compiler that has seen oracle values. The complement of the graph has exactly 2^l(2^k-1) points. Any exact joint CNF restricted at w0 must cover that complement, hence needs

    N_c > 2^l(1-2^-k)/T

clauses on that event. Restriction cannot increase the number of original clauses. Thus a full-security-length random share r (l polynomially growing, e.g. l=lambda) causes exponential serialized size even on FALSE. This is a joint-output geometric bound, not the earlier independent-bit bound or a concrete SHA theorem. No QROM programming/lifting claimed. Taking l logarithmic avoids this particular bound but does not hide the source-conditioned constant; do not allocate a parameter sweep to that variant.

## 3. Concrete compact-hash repair: keep only key-independent hash trace outputs

Try avoiding the rectangle cost by retaining the actual deterministic hash trace u as an output coordinate, not an eliminated internal variable. A public Boolean hash circuit has a polynomial Tseitin formula T_H(r,u), with a unique trace u for each r. Use decoder t XOR Hout(u); publish exact graph

    T_H(r,u) AND
    [t = Hout(u) XOR (K if R_x(w) else q)]

with fixed public q, eliminating ONLY the original verifier's internal variables. This removes the random-hash graph size obstruction on FALSE: T_H and bitwise equality/XOR with q are a compact exact CNF there. There is no longer a random-function rectangle covering bound for the augmented trace graph. Valid evaluation can fix r, compute u locally, then decode t from the restricted prime implicates. This is a real syntactic repair, not a secret hash evaluator.

But now choose r0=0^l, compute u0 from the public hash circuit, and set t0=Hout(u0) XOR q. Substitute all those values into the published CNF. For every invalid w all clauses must hold. If K!=q, then for every valid w at least one residual clause must fail. Any non-tautological residual clause can be falsified just by setting its w literals false (an empty residual clause means all w valid). This gives an actual original certificate. If no residual non-tautological clause exists then either R is FALSE or K=q; the latter occurs with probability 2^-k and makes K public anyway. The reduction is classical, straight-line, and uses only the exact public formula and public hash computation. Thus this particular compact trace-output repair also cannot give a PPT witness-independent compiler on hard-TRUE without solving the original search problem. It does not assert an unauthorized recovery attack.

## 4. Remaining construction option and stopping boundary

A genuinely different continuation would use a *source-dependent* decoy trace, for instance u=Trace(H(w,r)), and a public D(w) with partial output restrictions computationally difficult to invert. This preserves PPT decoy sampling for a supplied complete original w, can keep the decoy graph compact, and neither the fat-rectangle argument nor substitution of a fixed q trace then applies as written. The exact new obligation is to produce a compact joint constraint representation G_{x,K} whose key-dependent clauses implement the valid fiber, and a public PPT decoder on every valid w, while the syntax does not give K or a reconstructible selector cut. A necessary subproblem is explicitly to control the clause-discrepancy relation

    public decoy graph(w,z) AND NOT C(w,z)

for each published clause C, since any satisfying assignment gives an actual original certificate when the graph agrees with decoy semantics on invalid inputs. For a public 2-CNF decoy graph this test is polynomial by adding the negated clause's literals as units; hence that simple repair only yields original search from Build on any hard-TRUE where a decoy pair is excluded. A general public hash trace may make the discrepancy test difficult; that fact alone does NOT show hiding of the serialized clauses or provide a compiler. Retaining the ORIGINAL verifier's trace and writing explicit selector/override gates instead would restore the previous netlist attack unchanged; do not implement that. Merely calling the hard discrepancy relation a primitive would be circular. No such compact G or joint simulator is constructed here. Do not rerun permissive fibers, independent random share graphs, fixed-decoy trace augmentation or another coefficient-basis variant.

A qualifying continuation still needs full-public FALSE and arbitrary hard-TRUE QPT recovery/accepted native forgery reduction including native VK/message/context, auxiliary data, source commitments, malicious source retention, siblings and selective openings; actual classical algorithms and every-original-witness same native capability. All three independent OR grounds unchanged (strictly greater exact relevant same-anchor BTC work; finite authenticated missing/invalid burn authorization; qualified Syscoin inconsistency/tag fault at required LC depth). R316 is coverage-only, not an unresolved LC defect. R225 slot-global versus activation-specific native message scope unchanged. No change to one-honest offline setup, all fixed contributions, malicious capsule correctness before funding, safe native graph binding, DA, propagation and enforceable timely inclusion. No source-consensus or deployment claim, no native signature or QPT theorem, no qualifying notification or PR comment. Static preflight only; no executed checker because the explicit candidate repairs fail before any practical implementation.
