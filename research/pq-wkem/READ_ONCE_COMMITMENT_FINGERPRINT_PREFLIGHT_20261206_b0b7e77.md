# Read-once release with commitment-derived streaming checks

2026-12-06 UTC (2026-12-05 local). Research-only construction/repair preflight; no missing-advance claim.

## Selection and provenance

PVUGC PR #1 was read as open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, actual starting SHA b0b7e771639f3d322b5952772e63e089455938a5. Read PR metadata, the last five returned substantive discussion comments (including R225), and the exact starting commit's single-file patch CONJUGACY_INVARIANT_RELEASE_PREFLIGHT_20261205_c11f4a2.md. No full PR diff, archive sweep, external literature/web, or new Core source claim. Refreshed PR metadata with unchanged head and checked the new path absent (404).

Missing original operation: serialized classical-PPT Build/Open releasing the same frozen safe native cancellation capability S for every complete qualifying original certificate, with full-public FALSE and hard-TRUE QPT security. Keep the exact three OR grounds, claim scope, authenticated source rules and real LC maturity, including R316 and R225. No requirement of a common witness preimage or an online issuer.

Mathematical change considered BEFORE implementation: eliminate the cross-witness label mixing at its root by using a single ordered, read-once transition path, with each bit of a full certificate/auxiliary consistency trace consumed exactly once. Rather than trying another algebraic secret encoding or shared frame, try to compress the verifier's live consistency state via randomized streaming equality checks. The explicit intended anti-splice property is that a reachable label corresponds to a complete prefix of one path; merging prefixes at a genuinely identical verifier state cannot create a false computation in a deterministic read-once verifier. The repair targets exponential state serialization, which is a foundation blocker, not a bandwidth optimization of a working original construction.

## 1. Actual candidate for a bounded finite-state verifier

Let V read exactly L bits of a canonical certificate, padding and length-bound as necessary. Its deterministic states at layer i are q in Q_i and transitions are delta_i(q,b); use a unique accepting state at layer L by adding a final deterministic edge. A complete path must verify every original source requirement, including projection of any auxiliary trace to an ORIGINAL certificate. Assume for the moment that all layer states and transitions are enumerable in polynomial time. This assumption is to be tested, not granted for the actual source.

Build samples independent lambda-bit labels ell_(i,q) for all layer states, and independent key K for the safe native capability. Publish ell_(0,start); for each layer publish shuffled rows containing two encrypted transitions for each state, e.g.

    index_(i,q,b) = H(index || context || i || b || ell_(i,q))
    mask_(i,q,b)  = H(mask  || context || i || b || ell_(i,q))
    row[index]    = ell_(i+1,delta_i(q,b)) XOR mask

with unambiguous encoding, domain separation and sufficient hash output length. A terminal row indexed and masked using ell_(L,accept) encapsulates K; D is authenticated symmetric encryption of S with the complete context. Open consumes bits in order, looks up each row and derives the next label, then attempts terminal recovery. A label is not handed out merely for a locally satisfied predicate. This is a concrete classical graph capsule, with an enumerable-build assumption; no claim of concrete SHA QROM security is made.

For the honest route, induction proves that each label is the one for the verifier's state after exactly that prefix. In a deterministic read-once machine, if two prefixes reach the same state at the same layer, any common continuation has the same acceptance result. Consequently the usual splice of two differently assigned occurrences does not create a false witness merely by combining genuinely reachable graph states: any accepting reachable path has an actual sequence of input bits. Labels may be copied and branched, but that fact alone does not falsify the path invariant.

However, if the graph is polynomial and public, an adversary can traverse both bit transitions from each reached label, deduplicate labels within each layer, and retain one predecessor per reached label. This uses O(sum_i |Q_i|) states and hash-table operations (up to representation/lookup costs), in the absence of accidental label or index collisions; choose lengths to make these negligible for polynomial sizes. If it reaches the terminal accepting label, backtracking gives an input accepted by V. It does not need to recover hidden state names or any setup secret. Thus an exact polynomial-size read-once verifier of the original certificate would itself give a polynomial witness search on its true instances. It is not plausible to take that representation for granted on the hard-TRUE source instances. This is not a proof that no particular source-specific exact small verifier exists, nor a full QROM reduction for the graph capsule. The original full-state graph is known to be exponential; the candidate only becomes a construction if the streaming repair below succeeds.

## 2. Streaming repair: hidden equality fingerprints

A tempting way to obtain small width is to replace a live register or two separated copies of an assignment by a fingerprint f_alpha(a) in a set of size p = poly(L,lambda). For example f_alpha(a)=sum_j a_j alpha^j mod p. A streaming machine can update its fingerprint with polynomially many states and compare it against that of a later copy. Choose alpha privately at Build and encode its transitions into the graph rather than publishing alpha. This eliminates the particular attack of choosing a discrepancy after reading a public fingerprint seed. It also retains a single read-once path, unlike independent local share/label evaluators.

But seed secrecy cannot fix the full-public graph distribution. Consider the exact FALSE consistency regression:

    read a claimed index j in [m];
    read a in {0,1}^m, then b in {0,1}^m;
    require a_j != b_j AND a=b.

The exact relation is empty. Replace only the equality by f_alpha(a)=f_alpha(b). The resulting deterministic read-once verifier tracks j, one selected bit, a small fingerprint/difference register, input position, and a finite control flag; its width is polynomial for p polynomial. For EVERY alpha and EVERY function f_alpha:{0,1}^m -> [p] with 2^m>p, there are distinct a,b with equal fingerprint, by pigeonhole. Choose j at a differing coordinate. The approximate machine accepts this trace. No special seed, public alpha, or ability to solve a hash preimage is necessary.

The graph adversary of section 1 recovers an accepting path and its terminal label in polynomial work even with hidden alpha, because it searches over state labels, not over all 2^(2m) input strings. Thus it obtains K and S on this FALSE regression. The attack is deterministic conditional on correct graph generation and no accidental label/index collision; for polynomial many random labels the latter event is negligible at adequate hash lengths. This is a compiler regression for equality of separated occurrences, not an assertion that a particular original FALSE bridge instance has exactly this syntax. A fixed-trace universal-hash bound does not prove soundness for the publicly searchable approximate graph.

There are two natural amplification options:

* Combine r independent fingerprints in one state. This preserves the single path but the naive width becomes proportional to the product of their ranges. For the equality regression, any combined fingerprint map with range smaller than 2^m admits a collision, regardless of the choice of secret seeds. Once the range is exponential the polynomial-state search argument no longer applies, but the explicit Build has lost polynomial size. This is not a lower bound on all possible compressed representations or on computational hash equality.
* Give each fingerprint its own small graph, and use independent key shares whose XOR is K. Each graph can be searched independently, yielding a possibly different colliding trace and its terminal share. The equality regression defeats every graph whose range is smaller than 2^m, so all shares are recovered. Increasing r alone does not reduce this adaptive false recovery. This returns to the incompatible-witness composition problem, despite each graph individually having genuine path consistency.

## 3. Repair of the repair: commit to all source bytes before challenge

Use rho=H(context || canonical whole trace) and derive all streaming challenges from rho, so the accepting traces for different tests should now be tied to one commitment. This changes the mathematical timing: a trace should be chosen before its challenges are known, rather than choosing a trace after a fixed seed. A normal public verifier could check rho and the fingerprint tests together. This is not itself a release mechanism.

There are two concretely different ways to attempt to realize it:

(A) Index the independently serialized graphs by rho. A graph keyed to a fixed rho does not cover every future qualifying trace, because Build cannot know that commitment in advance. Precomputing a graph for every rho is exponential. A public algorithm generating new graphs with the same secret terminal shares must not expose the terminal shares or allow the caller to select/retarget rho independently of the full trace. Supplying such a secret-keyed generator as an ideal operation is the missing construction, not a repair. Publicly reproducible generation from a public seed alone does not hide its terminal keys.

(B) Keep small graphs but provide rho as public external input or metadata, and check the hash equality outside the encrypted traversal. The terminal shares then remain recoverable using unrelated locally accepting traces; the extra honest check is bypassable. Even deriving challenge alpha from rho does not bind a graph's raw secret recovery to H(context || trace)=rho unless that condition is enforced INSIDE its transition/release relation. Treating an externally verified Merkle root as immutable metadata has the same issue. If the equality is enforced inside the graph, the graph must authenticate the full hash state or otherwise cryptographically implement a compressed transition on it; the proposed polynomial-state fingerprint does not do so.

One possible actual target for further work is an implicit, sparse transition capsule with a lambda-bit authenticated live state z and secret labels L_(i,z). A legitimate path should be able to compute only the next label for z'=delta_i(z,b); unrelated z or an invalid transition must not yield any accepting capability. In the explicit graph above the correction is

    H(mask || context || i || b || L_(i,z)) XOR L_(i+1,delta_i(z,b)).

This is computable by Build for each enumerated z, but not by an ordinary evaluator without either an exponential table or a new compact correlation. Exposing a seed that generates all labels permits direct generation of the accepting label. A path-key evolution L_(i+1)=H(L_i || b) avoids exposing that seed but makes the terminal label path-dependent; it supplies no fixed capability decoder. Using public registers alone plus an unrelated finite-state label lets the evaluator retarget the register. The required operation is compact transition authentication AND accepting-state release, jointly simulated for the complete serialized key. It is not enough to put the verifier in an honest wrapper. This formulation is a handoff, not a grant of the missing operation.

Source-specific anchoring is not a free fix: existing public anchors may bound portions of a trace, but the qualifying later competing Bitcoin tip and the later conflicting source observations are not generally fixed at Build. Restricting the graph to already known terminal commitments or to a single later witness would silently change the ORIGINAL every-witness obligation. No new source rule is asserted here.

## 4. Decision and full-public scope

Reject the small hidden-fingerprint graph before coding or running parameter experiments: the adaptive graph search works even with hidden seeds. The graph construction removes the closest local-label splice only when its states implement exact global consistency; the randomized compressed repair does not. Do not run larger state graphs, more fingerprint repetitions, or different hash placements absent a concrete sparse transition and common terminal-release mechanism.

No full-public simulator, concrete hash QROM theorem, arbitrary hard-TRUE recovery/accepted native forgery reduction, source-dependent every-witness common release, or malicious setup proof was obtained. The explicit graph correctness argument and classical FALSE attack are static mathematical checks only. No code, checker, source/native tests or QPT experiments were invoked. Native VK/message, related capsules, source-coin retention, selective opening, setup correctness and R225 native endpoint scope remain mandatory. No production, graph or source changes, and no ordinary PR comment.

This is a bounded unsuccessful construction/repair iteration, not an impossibility result for source-specific hash-only WKEM. The missing equation is a compact, publicly evaluable but non-retargetable transition correction on authenticated high-entropy source states, including a terminal release that returns the same S on every qualifying original path, without revealing a universal label generator.
