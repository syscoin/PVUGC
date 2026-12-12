# Paired-state transport and full-prefix binding preflight

2026-12-05. Research only; unsuccessful construction/repair iteration, not a qualifying release advance.

## Selection before implementation

Actual starting PVUGC PR #1 head 2b68531cd51a8839eb0713f8932b22ac3e63541a, open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion, exact latest commit metadata and WITNESS_ISOLATION_BUCKET_PREFLIGHT_20261205_f6424e2.md at this head (blob b8e3d9542e780809db89b2f39846fea96bcbd26f). Scoped commit searches for "coalescence", "prefix garbling", "paired seed", "branching program" returned no matches; this is not evidence of novelty across the entire archive. No external web, literature or new Core/source claims.

Missing operation: actual serialized classical-PPT Build_inc(x_W,S) and public Open_inc(C,w)=S for every qualifying ORIGINAL certificate w, with the same frozen safe native cancellation capability S, and FALSE/hard-TRUE full-public QPT security. Let R_x be the unchanged, complete original verifier, including claim relevance, native context and all three OR grounds. Use an injective, length-delimited padded bit representation w of length n; any padding must be checked by R_x. No canonical-witness assumption, no new source secret, no change to R316/R225.

Mathematical change versus local transferable labels (R289/R303): transport TWO secret-correlated state values along an entire certificate path, and collapse them to equality on rejected endpoints. Index state transitions by the *complete prefix* rather than a gate occurrence or an isolated local predicate. Thus the path-indexed form has no intended operation that combines independently available local output labels into a live next state. Unlike the previous singleton-bucket approach, it does not rely on witness counts or a setup-side aggregate; it attempts to factor a path-specific release correlation through a verifier transition system. The test is whether an actual public, compact transport of the paired state can retain global input identity without exposing a state-label recovery interface. No private evaluator is allowed. Below is the exact candidate and two repair attempts, rejected before fixture implementation when the equations fail.

## 1. Paired-state path transport

Let ctx bind statement, claim, capsule and native message/key. Sample K uniformly at lambda bits and encrypt the exact safe S with an authenticated DEM under K and ctx. Let F be a domain-separated lambda-bit hash. Model ideal F as a random oracle only for discussing the candidate; concrete SHA does not grant oracle programming.

For each prefix p of length 0..n, define two lambda-bit state strings A_p,B_p. At internal prefixes sample both independently. At a terminal w choose A_w uniform and set B_w=A_w XOR K if R_x(w)=1, or B_w=A_w if R_x(w)=0. For every prefix p and bit b publish the two correction words

    U[p,b] = A_(pb) XOR F(ctx,"left",p,b,A_p)
    V[p,b] = B_(pb) XOR F(ctx,"right",p,b,B_p).

Publish A_empty, B_empty, all corrections and DEM ciphertext. Open(w) starts from the roots and, for each b in the serialized certificate, reads the corresponding row and XORs the hash of the current rail state into its correction. Inductively both obtained values equal the designated pair for the actual prefix. At the terminal derive K'=A_w XOR B_w and try authenticated decryption. Rejection gives zero, acceptance gives the same K for all accepted certificates. Use nonzero K or handle zero-key collision in the security error. The honest path need not rely on an ordinary code check of R_x after exposing K.

This is an explicit but exponential candidate (2*(2^(n+1)-2) correction strings, plus roots and DEM). It is not the original practical Build. Requiring construction by enumerating all complete certificates would fail the resource constraint independently of whether R_x accepts many or few. No proof of joint security against arbitrary public-view attackers follows just from this inductive correctness. For FALSE, the table generation does not depend on K at all; that marginal observation is not a QPT native forgery/auxiliary-input proof. For hard-TRUE, exposed both roots allow arbitrary branching and joint rail evaluation; one would need to simulate the whole correlated table, including terminal same-K constraints and any cross-rail probing. No such theorem is claimed.

## 2. Attempt to merge transitions by verifier state rather than witness prefix

Let s(p) be a verifier state and delta(s,b) the next state. If a deterministic, read-once, exact verifier has M states per layer, replace p by (i,s) in the equations and choose a pair per such state. A single row then works for every prefix at the same state. This is explicit polynomial serialization if M and n are polynomial, and not an invocation of an unknown evaluator.

But if the public graph has polynomially many exact read-once states with publicly computable transitions and acceptance, reachability from its root to an accepting terminal returns an actual accepted certificate by ordinary dynamic programming. So it cannot represent an assumed hard-TRUE original instance with these properties. This statement is scoped to explicit enumerable states and exact read-once graph semantics, not all possible public encodings.

Try using a polynomial read-many branching program instead. Its edges read bit j(s) rather than always the next bit. The paired-state opener follows a graph path; both rail roots are public and rows can be selected independently of any supplied certificate. At a repeated read, the attacker can select a different b. An accepting graph path is not necessarily an accepting certificate. Even the false predicate b AND NOT b has an accepting inconsistent path (read 1 then 0), which recovers K directly if the terminal state is assigned the accepting pair. This is the already-known consistency/splice problem, so reject a bare read-many graph without testing it or sweeping parameters.

## 3. Attempt to retain read consistency using full-prefix state names

Instead of bare graph labels, keep a digest d of the entire prior read sequence, or a witness commitment root together with authenticated memory openings. For the purpose of the transport repair denote a transition from (s,d) to (t,d') by e. The proof obligations for d' include consistency with the original committed certificate, not just a hash of whichever bits the adversary supplied. Grant a correct public verifier of the required memory proof for this step; that alone does not protect secret-bearing row evaluation.

We want the following two equations from a single public row c^A_e,c^B_e, for every admissible digest transition at that edge:

    A_(t,d') = F(ctx,"left",e,d,A_(s,d)) XOR c^A_e
    B_(t,d') = F(ctx,"right",e,d,B_(s,d)) XOR c^B_e.

There are two distinct approaches to satisfying these equations.

(a) Make state keys depend on d and derive next keys by applying the above equations (rather than independently sampling them). This gives a compact forward transport without knowing d at Build. It avoids the immediate inability to compute path-specific intermediate corrections: the states themselves are generated by the transport. However at the terminal it must enforce

    A_(t,d') XOR B_(t,d') = K  if the complete ORIGINAL input accepts,
                             = 0  if it rejects.

The final difference is F(left,...,A_current) XOR F(right,...,B_current) XOR c^A_e XOR c^B_e. A fixed final row cannot in general make those independently hash-derived values agree across all histories arriving at e. In a random-oracle analysis, for two distinct previously unqueried final-input pairs with disjoint domains, the probability that their uncorrected differences coincide is 2^-lambda, even if the desired output is the same K. This is only a calculation for those independent distinct inputs, not an impossibility statement for structured or adaptively programmed inputs. Build would need an additional correction depending on the complete path, or a different, justified public transport primitive maintaining a secret-dependent invariant. If the final input pairs are instead forced to coincide across paths, demonstrate why this does not eliminate the binding that was introduced specifically to prevent inconsistent reads. No such invariant or simulator was obtained.

(b) Prescribe state keys as base state strings tweaked by d, then solve for shared rows. For a publicly reversible tweak such as A_(s,d)=a_s XOR F(ctx,"tweak-left",s,d), a single reached occurrence gives a_s by XORing the public tweak. It then gives every occurrence at that state, even those with digests never reached by a consistent source certificate. If B is similarly tweaked, both rails can be retargeted. This undoes the mathematical change from local labels. If instead the tweak is one-way, such as A_(s,d)=F(ctx,"key-left",a_s,d), an evaluator obtaining one occurrence no longer has the base key, but Build cannot satisfy the displayed correction equations with ordinary shared edge words in general. A public rekeying function for the unknown d and authenticated read opening must transport both correlated rails while preventing the holder of one occurrence from reaching an inconsistent occurrence. Publishing the base keys or a public helper with those keys as inspectable constants defeats that condition. Granting a secret-bearing protected evaluator is not an implementation.

A public memory-proof acceptance bit cannot repair either approach by an ordinary conditional: a malicious evaluator runs the row hash and XOR regardless of the branch. A proof of a transition is not a cryptographic input encoding for the secret-dependent transport. No assumption of a random oracle with secret programmable entries for all accepted memory openings is justified by an ordinary public hash implementation.

## 4. Handoff and full-public accounting

The precise unsatisfied transport operation is a *shared polynomial-size public transition description* which simultaneously (i) preserves the full original certificate identity/consistent reads, (ii) maintains the hidden same-K terminal difference on every accepting path, and (iii) admits simulation of both rails, their corrections, public native verification context and all related capsules without giving an attacker a state-retargeting interface. Unlike the prior isolation candidate, this attempt derives intermediate path-dependent states by public iteration, then fails at the terminal correlation and at consistent memory enforcement. Unlike R327 it has no hidden polynomial coefficients or invalid-trace coefficient oracle. Do not spend further runs increasing this trie's size, adding digest tweaks to a shared state, or testing bare repeated-read rows. An actual new terminal invariant and a cryptographically bound memory transition are prerequisites to reconsidering this family.

No practical original Build/Open, arbitrary recovery-to-original-certificate reduction, native accepted-forgery reduction, malicious setup proof, or composition theorem resulted. Independent QROM pad arguments do not establish the complete public-view distribution; native VK/message correlations, sibling capsules, source retention, exact versus alternate same-message native signatures and malicious setup remain mandatory. No source verification, native signature run, checker execution or code was performed: this was a static construction/repair preflight. No source policy, chain rules, graph or production changes. No ordinary PR comment. No general hash-only impossibility claim.
