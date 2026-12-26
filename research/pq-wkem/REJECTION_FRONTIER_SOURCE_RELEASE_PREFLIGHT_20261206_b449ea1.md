# Rejection-frontier public source release — preflight, 2026-12-06

NONQUALIFYING. Static construction/repair iteration, not a practical WKEM or a new source-consensus finding.

## Selection and continuity

Actual PR #1 start b449ea11aa71508449675f21ec01fcd6cfea4615, syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata and recent substantive discussion including R176/R177/R225; exact head commit metadata and its one added file PUBLIC_FSS_SOURCE_DOMAIN_PREFLIGHT_20261206_2506ce4.md (blob b248a92815f4d699c21b1d82dca7cf6d80dbd449). Also read the exact-head SOURCE_ROOT_BOUND_LABEL_TRANSFER_20261128.md, PAIRED_STATE_TRANSPORT_PREFLIGHT_20261205_2b68531.md, TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261205_94080a7.md, SOURCE_SAMPLER_TRANSPORT_PREFLIGHT_20261129.md, DUAL_MODE_SOURCE_HASH_GATE_PREFLIGHT_20261203.md and SOURCE_PUNCTURE_ALIAS_PREFLIGHT_20261130.md for the closest repair boundaries. No whole PR diff or historical sweep used as a dependency. Rechecked head and destination returned NOT_FOUND (404). No web, external literature, new Core claim or other repository access.

Missing operation: serialized classical-PPT Build(x,S) before future evidence, and public Open(C,w)=S for every qualifying ORIGINAL w, with arbitrary unauthorized full-public QPT recovery/forgery security. S is the exact safe frozen native cancel capability; x includes the complete original verifier and context. Preserve the three independent OR grounds, actual source admission, claim scope and timing, the R316 qualification and the R225 endpoint choice. Canonically encode bounded certificates as n-bit strings including checked padding and lengths; invalid encodings are rejected. Let R(w) denote the entire predicate, not a work scalar, tag inequality or syntactic parser.

Mathematical change from the preceding public paired FSS route: generate a *complement* cover from certified rejection regions, not an accepting point or interval requiring a future certificate as generator input. This is a possible witness-oblivious route because a source verifier can reject some partial inputs without knowing any valid input. It avoids the direct accepting-address generator premise. The intended evaluation is one full-prefix route, not independently available gate labels; local R289 splicing is not the proposed mechanism. Test whether the complement cover can be fused into the secret correlation without exposing the unfused constant function. No change to R327 coefficient degree/basis, no new source-pad fixture, no hidden evaluator.

## 1. Concrete complement compiler with explicit complete cover

Let [p] denote all n-bit strings beginning with p, including p itself when |p|=n. Suppose a public verifier-specific generator computes a finite list B of rejected prefixes with both properties:

    soundness: for all p in B, all w in [p], R(w)=0;
    coverage: for all w with R(w)=0, some p in B is a prefix of w.

This is an exact *rejection* cover, not the accepted-address list of the preceding FSS attempt. Syntactically invalid padding and malformed lengths may give useful sound prefixes, but do not assume they cover every invalid source. The generator must work before any future qualifying history exists. The following is an actual finite algorithm for the explicit cover interface, not a proposed assumption that this generator exists.

Remove redundant prefixes from B (if an ancestor is already in B, remove descendants). Construct the binary trie of B and its ancestors. Descend from the root, ignoring an entire subtree if its root is a member of B; if a child is absent from the trie, record its prefix in A and do not descend. If B is empty take A={empty}; if B contains the empty prefix then A is empty. By induction over the trie, A is a disjoint cover of exactly the complement of the union of [p] for p in B. Each trie node has at most two children and there are at most 1+n|B| nodes, so A and the entire algorithm are polynomial in n and |B|. Every [a] for a in A consists exclusively of accepted raw certificates by exact coverage. This includes the all-zero extension a||0^(n-|a|).

A straightforward hash-only serialized release for this interface: sample independent uniform lambda-bit K, encrypt S under domain-separated H-based pad expansion with context binding. For each a in A choose an independent lambda-bit seed s_a and publish (a,s_a,D_a) with D_a=K XOR H(ctx,"frontier",a,s_a). Open(w) chooses its unique prefix a in A, if any, and computes K'=D_a XOR H(ctx,"frontier",a,s_a) then decrypts the payload. If there is no a, return bottom. Use canonical length encodings and an independent DEM domain; this diagnostic is about exact key release, not a claim of complete native security.

The proposed improvement is that the generator needs no *accepting* address as an input: it only needs B. All source strings under a are genuine accepted certificates, not merely known admissible work/tag scalars. But it does not solve hard-TRUE release. An arbitrary observer can take the first a in the public capsule, extend it with zeros, and obtain an actual qualifying certificate. More importantly, if a witness-oblivious classical-PPT generator of a polynomial explicit B exists, then a classical-PPT solver for hard-TRUE x can run the generator and the trie algorithm, choose any a and construct the actual witness, even BEFORE any secret-bearing rows are generated. This does not require adversarial state or a query log. If the rejection generator is randomized, the solver succeeds on each nonempty exact-cover output, with the generator's probability of correct coverage. If it needs a protected native signature as an extra input, this solver argument only applies with that input; the public-capsule witness extraction still holds for the stated explicit A output. Do not assume native signature entropy or treat the protected signature as an original certificate.

For FALSE x, A is empty and the displayed frontier rows carry no information about K. That observation is not a native forgery or full-public setup proof. An inexact cover is not acceptable: a single non-rejected invalid raw certificate obtains K, and a rejected valid raw certificate loses every-witness completeness. Adding an ordinary R(w) guard before the row lookup cannot repair the former.

Consequently an explicit polynomial exact rejection cover can give a compact algorithm only when the original certificate-finding problem is already tractable under the generator's inputs. This is a concrete property of the complement compiler, not an impossibility of more general encodings.

## 2. Implicit cover repair: fuse zeroing into evaluation rather than public postprocessing

The promising variant was to avoid enumerating B at setup. Let Bad(p) be a public circuit that recognizes a sound rejection region and let Bad(w)=NOT R(w) at full length. Even a circuit that supplies no early rejection and only rejects full leaves meets the semantic cover conditions. The circuit can be small while the explicit cover is large. A full-prefix traversal now has an actual symbolic pruning rule without enumerating all addresses.

Try a constant function sharing for K with two public evaluators F0,F1, followed by a rejection correction. The exact target is

    F0'(w) XOR F1'(w) = K     if no prefix is bad,
                          0     otherwise.

If a base pair satisfies F0(w) XOR F1(w)=K on every w, and its serialized evaluators and an independent correction C_bad(w) are public, then an attacker simply invokes the uncorrected pair at any n-bit string. This attack applies even if Bad is the entire exact original verifier and all correction code is honest. Therefore the base pair cannot be accessible as an independent subroutine. Reject the postprocessing version without fixtures.

Try fusing the corrections into one compact prefix tree, with a pair of states (A_p,B_p) and absorbing equality on pruned subtrees. For distinct domain-separated hash expansion branches G_b, define a fused row

    A_pb = G_b(A_p) XOR u(p,b)
    B_pb = G_b(B_p) XOR v(p,b).

On a rejected child pb the two rail states must coincide, which requires the exact relation

    u(p,b) XOR v(p,b) = G_b(A_p) XOR G_b(B_p).

On an accepted full leaf w the rails must instead differ by K, requiring

    u(p,b) XOR v(p,b) = K XOR G_b(A_p) XOR G_b(B_p).

This is why absorbing rejection alone is not a source gate: it requires a *secret-correlated* correction as a function of the complete current state. If both current states are public (as for a normal evaluator), an evaluator can compute the equality correction for any child; no cryptographic binding to Bad is established by that computation. More directly, if the accepting correction is exposed through a helper receiving two arbitrary rail states, evaluating it and XORing the two known expansions gives K even for a fabricated state. The helper cannot expose an arbitrary-state accepting interface, and a public if-check of Bad cannot enforce that interface in inspectable code. If it takes only p,b and uses hidden setup keys, it has to derive the correct rail-specific difference without having a private key or requiring an independently available uncorrected constant pair. The explicit cover solves this by listing all accepting subtrees, but the symbolic version has not supplied such a compact correlation.

What if one lets both public evaluators use the same absorbing state after rejection and assumes the comparison of their flags tells whether a live prefix has a valid completion? If live flags are exact (live iff some accepted completion exists), then greedily evaluating both child flags and selecting a live child constructs an actual certificate in n steps. This is the same explicit read-once reachability issue described in the paired state transport note, now arising for semantic rejection pruning. If flags indicate only absence of a detected local rejection, they can include dead ends; greedy search is no longer guaranteed, but the secret-bearing final correction still has to enforce complete original authentication. Do not replace semantic admission with absence of local parse errors or extend the argument to arbitrary opaque public evaluators.

The remaining possible route would need a fused *symbolic rejection compiler*, not a separate public constant pair plus a public pruning function, and not a key for each of exponentially many leaves. Specifically:

    (k0',k1') <- CompileReject(x,K;rho)     // no B list or future w
    E(k0',w) XOR E(k1',w) = K*R(w)

with the two keys and every intermediate value available to arbitrary adversarial computation. CompileReject must exploit the actual original source structure to produce the paired terminal correlation and its joint simulator without computing a hidden private rail or releasing an unfused base pair. Naming this compiler is precisely the unresolved operation; no independent assumption that promises its output is justified. No evidence that the original authenticated SHA/PoW/ancestry/execution predicates have the required symbolic compilation property was obtained.

## 3. Full-public boundary and disposition

A later compiler must jointly simulate both serialized evaluator keys, their correction fields, the wrapped native capability, context and native VK/message correlations, related capsules and allowed source/auxiliary coins. FALSE and hard-TRUE are separate claims. A solver extracting a raw certificate from an explicit frontier is not a reduction for arbitrary recovery/accepted native forgery for the implicit compiler. The proposed base sharing needs an independent justified QPT foundation; public hash expansion does not prove QROM programming or a joint simulator. No private source secret, unrelated hash puzzle or online party is introduced. Preserve original maturity and complete source typing, R316 correction, R225 native endpoint scope, malicious setup/erasure/capsule correctness, all fixed contributions, timely evidence and inclusion assumptions.

Reject explicit complement enumeration as a practical hard-TRUE route and reject unfused symbolic correction before implementation. This was a static algebraic construction/repair check, not a test pass, new generic impossibility, source defect, native signature construction or full-public theorem. No executable checker, agents, new Core source checks or ordinary PR comment. No notification-qualifying advance.
