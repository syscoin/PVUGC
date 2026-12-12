# Hidden-root polynomial gate transport — 2026-12-09

NONQUALIFYING construction/repair preflight. No original-source WKEM or full-public QPT proof.

## Selection and provenance

Actual syscoin/PVUGC PR #1 is open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start and prewrite rechecked head 7ec53ef206d844b7ebed06c764dc9e8602faab12. Read actual PR metadata, recent substantive discussion through R225, exact-head SOURCE_GLOBAL_PERMUTATION_CONSISTENCY_PREFLIGHT_20261208_3d24669.md (blob 50bcc06247280ea455298ea83246eebb9b81814b), SOURCE_FUSED_FSS_READ_MANY_PREFLIGHT_20261208_e20d610.md, SOURCE_MISSING_MPC_VIEW_PREFLIGHT_20261208_b863bca.md, and SOURCE_CONFLUENT_FAST_FORWARD_PREFLIGHT_20261208_969d479.md. Narrow commit search for "sum-check" returned no matches; not a claim of novelty across the branch. New path absent at rechecked head (NOT_FOUND HTTP 404). No web, entire PR diff, external literature, source tests, new Core claims, agents, or executable mathematical fixtures. Static derivation only.

Missing original operation: witness-free classical-PPT Build_inc(x,S), public Open_inc(C,w)=S for EVERY qualifying ORIGINAL certificate, same frozen safe native capability, and arbitrary full-public QPT FALSE/hard-TRUE recovery and accepted-native-forgery reduction.

Mathematical change from the R327 additive private-coefficient evaluator and latest explicit permutation action: encode a single *hidden evaluation point* t in a polynomial ring and transport masked Boolean computation through nonlinear polynomial gates. A complete valid source trace would generate a nonzero polynomial with hidden root t; exact root finding, not a linear extraction mode or a group action, would recover the wrapping key. Gates are composed on one assignment, not issued as independent encrypted rows. No secret evaluator is postulated. This is a distinct candidate release equation; the known relaxed-path attack does not itself explain the root leakage below. Check the full-public simulator before any implementation or larger fixture. A repair that forces local polynomial identities does return to the known splice and is rejected without scaling.

## 1. Actual classical polynomial serializer (symbolic full original relation)

Grant a bounded canonical verifier R_x(w) for ALL three independently sufficient ORIGINAL challenge grounds. A complete canonical deterministic computation trace may extend the witness. Encode each local transition equation and Boolean constraint by a constant-depth bounded-fan-in Boolean formula, and conjoin by a balanced tree, giving polynomial size and logarithmic depth in the full verifier circuit size. The satisfying augmented assignments project to original certificates; honest Open computes the unique trace from w. This is a standard representation argument, not an actual source verifier or a weaker challenge predicate.

Let F = GF(2^lambda) in a public basis, q=2^lambda. Field arithmetic is just efficient computation, not a hardness assumption. Sample uniform t in F. For each Boolean wire j sample distinct uniform scalar labels a_(j,0), a_(j,1) in F. For each external input bit j publish two polynomial labels

    L_(j,b)(X) = a_(j,b) + rho_(j,b)(X-t)

with independent uniform slopes rho. Only the expanded coefficients are published; neither t nor the scalar labels are separately published. Treat fixed circuit inputs as fixed public semantics, with the appropriate label polynomial. For NOT gates use a linear interpolation of the two input scalar values; for a binary gate g with truth table f(b,c), use the bilinear interpolation

    z = (U-a_(u,0))/(a_(u,1)-a_(u,0)),
    v = (V-a_(v,0))/(a_(v,1)-a_(v,0)),
    fbar(z,v)=f00+(f10-f00)z+(f01-f00)v
                 +(f11-f10-f01+f00)zv,
    G_g(U,V)=a_(out,0)+(a_(out,1)-a_(out,0))*fbar(z,v).

At the actual scalar labels this exactly implements the truth table, in characteristic two as well. Write G_g=A+B U+C V+D UV. For each coefficient k independently sample a uniform slope and publish the expanded polynomial k(X)=k+rho_k(X-t). Do not publish internal wire labels. Evaluation uses polynomial arithmetic without reducing modulo X-t (which would expose t). Any assignment produces polynomials P_j(X) by substituting its chosen input polynomials into these gates. Induction proves P_j(t)=a_(j,semantic bit). In particular, valid original w gives P_out(t)=a_(out,1). Invalid w gives a_(out,0), different from a_(out,1).

If gate depth is d=O(log verifier size), degree recurrence d_0=1, d_(ell+1)<=1+2d_ell gives d_d<=2^(d+1)-1, polynomial in verifier size. Use Bdeg=2^(d+1), and publish an independent accepting target polynomial

    T(X)=X^Bdeg + a_(out,1)-t^Bdeg.

Its leading degree exceeds every honest computed P_out, so P_out-T is nonzero for EVERY input (not just with probability over a target slope). The polynomial arithmetic and serialization are polynomial time and size, although not evaluated for real source circuit resource costs here. Build knows t without any original witness. Define domain-separated J=H_check(ctx,t), K=H_key(ctx,t), E=S XOR XOF_wrap(ctx,K,len(S)). Publish the statement, context, all polynomial data, J,E,native message and VK. In an ideal hash diagnostic take check output length 3lambda: probability any other field element has the same check value is at most (q-1)/2^(3lambda), for independent check domain and t. This is a correctness diagnostic, not a QROM proof for SHA.

Open computes the canonical trace, P_out and nonzero D_w=P_out-T. Enumerate its field roots, test J and unwrap with the matching root. No need to expose the root by a voluntary adversary representation. For every valid original witness, t is among the roots. For invalid honest input, t is not a root. Under the uniqueness event for J, the SAME exact S opens for every qualifying witness, no forced identical w. Hash-only independent cryptographic components; no lattice, DL, or other algebraic hardness assumption used.

Root enumeration itself has an exact deterministic polynomial algorithm here, not an exponential field search: take gcd(D_w, X^q-X) using modular repeated squaring lambda times. This gives the squarefree product of its F-linear factors. For each public F2 basis element e, split the current factors by gcd with Tr(eX)=sum_{i=0}^{lambda-1}(eX)^(2^i) modulo that factor. Distinct field elements r,s differ on at least one trace pairing Tr(e(r-s)) because the finite field trace bilinear form is nondegenerate. After all lambda basis elements the surviving factors are linear; read their roots. Polynomial degree, field ops and lambda bound the cost. This is exact algebra; no probabilistic factoring oracle assumed.

Thus this candidate has concrete honest functionality on the symbolic original relation, including a nontrivial completeness mechanism beyond merely checking R_x(w) and then returning an exposed key. The question is security for *all bytes* in the public capsule, not the fact that an honest invalid input fails.

## 2. Local hidden-root leakage — full-public attack

Consider any first AND gate whose two input label pairs are publicly available (two distinct input coordinates suffice, or two separately selectable ports). This is an admissible Boolean circuit fragment for the trace-verifier compiler. For its bilinear gate coefficients, the hidden scalar identity is

    C(t) + D(t)*a_(u,0) = 0,

because fixing its first semantic argument to zero makes the result independent of its second argument. Equivalently the public polynomial

    Q(X)=C(X)+D(X)*L_(u,0)(X)

vanishes at t. It has degree at most two. The slope of C is independently uniform conditional on all other gate and input polynomials and the hidden scalar labels/t. For fixed other choices, changing this slope changes Q by a nonzero multiple of X-t. Consequently Q is identically zero for at most one of q slopes. With probability at least 1-1/q it is a nonzero public polynomial with the secret root. The adversary enumerates roots as in section 1, tests J and unwraps E. No source certificate, hash inversion, native forgery algorithm, or chosen invalid-trace oracle is needed. The same effect can be written as the difference between the two publicly evaluated gate outputs when the first input is zero and the second is respectively zero and one; it factors as Q times the difference of the input label polynomials. Both outputs are semantically the same bit, despite their distinct polynomial representations.

The compiler can always be tested with a redundant first AND of two variable trace bits, its result subsequently ignored or conjoined in a tautology, without changing the original certificate relation; the described serializer does not protect this source-equivalent circuit. More importantly, the attack applies to any actual compiler instance exposing such a nonconstant collapsing local gate with independently lifted coefficients. This is a concrete classical attack on the specified serialization, not a general claim about every possible circuit encoding or a new source consensus flaw. For an exposed AND it recovers on FALSE and hard-TRUE statements equally. A hash check for the root assists rather than prevents the attack. The published native VK/message can additionally identify an accepted native signature, but no exact native implementation is tested here.

Another exposure arises without any known internal scalar label: if two complete public polynomial evaluations on known rejecting assignments are distinct as polynomials, their difference vanishes at t since both evaluate to the SAME a_(out,0). This is a conditional attack, not a claim that every pair of rejects has distinct polynomials. It is not the R327 additive extrapolation: a single nonzero polynomial with a publicly known semantic zero suffices, via deterministic root extraction.

## 3. Actual local-identity repair and its limit

A repair to the first leakage is to force all equivalent gate outputs to be IDENTICAL as polynomials, rather than merely equal at the secret evaluation point. For AND with exposed input labels L_u0,L_u1,L_v0,L_v1, choose an output-zero polynomial Z0 of value a_out0 at t and a polynomial W whose value at t is

    (a_out1-a_out0) / ((a_u1-a_u0)*(a_v1-a_v0)).

Define the public gate expression

    Z(U,V)=Z0+W*(U-L_u0)*(V-L_v0).

Then all three zero-valued input rows produce exactly Z0, while the one-valued row produces exactly Z0+W*(L_u1-L_u0)*(L_v1-L_v0). These two canonical output polynomials have the desired respective scalar evaluations at t. This removes the local nonzero zero-row difference and makes the root leak in section 2 inapplicable to that gate. But it publishes the two canonical representations outright or allows the adversary to derive them by independently evaluating the local rows. If the full repair makes every semantic bit of each wire have a canonical polynomial label with exact local transitions, a classical attacker propagates sets of possible polynomial labels in topological order, using every local combination independently, deduplicating exact polynomials. There are at most two per wire. This loses all global consistency. Whenever the circuit has a real satisfying assignment the relaxed propagation necessarily includes an accepting output polynomial; some FALSE circuits also have one, e.g. z AND NOT z (use z=1 on its first port and z=0 for its NOT subexpression). The attacker subtracts public T, whose degree was chosen above all honest output degrees; for a real TRUE instance the derived accepting canonical polynomial equals an honest accepting polynomial, hence the difference is nonzero and has root t. If the repair permits larger intermediate degrees, the degree bound for T must be updated to cover the repaired honest computation. The hard-TRUE attack still needs no actual witness, and the FALSE example is only a symbolic circuit, not an admitted bridge certificate.

The argument for exact-confluent gate labels only concerns a repair that actually has this property. It does not prove that all possible nonlinear polynomial circuits are locally confluent. It returns directly to the prior R289 occurrence/label splice, so do not implement that repair, choose more field elements, or change the coefficient basis.

A witness-dependent rejecting decoy label, e.g. a_out0+H_tag(ctx,w), could avoid equal rejecting scalar outputs but not the first local gate attack. It also exposes a known difference between rejecting assignments, so subtracting that difference again gives a public zero at t whenever the resulting polynomial is nonzero. A genuinely different decoy would need an unknown nonlinear function of the complete assignment AND no exposed local collapsing equivalences. Embedding a secret-key hash inside public gate lifts is not a remedy for the existing first-gate leakage. Publishing only hashes of coefficients prevents ordinary polynomial evaluation; assuming an opaque evaluator is the missing operation again. The next actual mathematical requirement on this route is a polynomial serializer with no publicly derivable nonzero semantic-zero polynomial at the hidden point, yet one obtainable by EVERY original valid certificate, without exact-local-confluence label splicing. No independent security assumption promising this output is justified. No claim of impossibility for all nonlocal encodings.

## 4. Security and endpoint handoff

No full-public simulator exists for the demonstrated exposed-gate candidate, since exact recovery already occurs classically on the public description. No arbitrary-QPT reduction, source verifier implementation, actual native signature, malicious setup, all-contribution opening protocol, or concrete SHA theorem. Ideal hash check uniqueness is only a correctness diagnostic, not a programmed-oracle reduction. Preserve malicious source coins, auxiliary and native VK/message correlations, sibling capsules, selective openings, same-message accepted native forgery, no adversary path/query log or representation assumption.

Preserve all three independently sufficient ORIGINAL grounds: relevant same-anchor strictly greater exact BTC cumulative work, finite authenticated missing/invalid burn authorization, qualified Syscoin history inconsistency/tag fault at actual LC depth. No greater SYS work, extra notary, common witness, retained source secret, online issuer, independent puzzle, lattice/DL foundation, new opcode or on-chain source verifier. R316 coverage-only; R225 explicit slot-global veto versus genuinely activation-bound native message. Preserve complete carrier/tag typing, claim/ancestry/replay/window/graph binding, erased one-honest N-of-N distinct from initiation/challengers, all frozen contributions opening on one original certificate, malicious setup/abort and correctness/DA before funding, network and censorship assumptions. No ordinary PR comment or qualifying notification; no production change or deployment claim.
