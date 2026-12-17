# Native chain-floor steering: endpoint co-generation preflight — 2026-12-07 UTC

NONQUALIFYING. No original release construction, no native deployment claim, no full-public QPT theorem, no ordinary PR comment or user notification.

## Selection and provenance

Read actual PR #1 metadata: syscoin/PVUGC, open/draft/unmerged, head 3fe4b943a21dc4d05b041099c868dd59ac797985, branch research/pq-wkem-validation-20260918. Read recent substantive discussion through R225, exact head note ATOMIC_STREAM_FINGERPRINT_TRANSLATION_20261207_c66073d.md (blob f37576599ad598a6e4da779f103fde6e40086a83), and its exact-version preceding FSS and OR transcript notes. Narrow commit-message searches for native root, source-derived native, transplant, Fiat, fingerprint and MPC-in-head returned no matches; that is not a novelty guarantee. Destination returned 404 on rechecked head. No browsing, new Core inspection, tests, agents or native signing.

Missing original operation: Build_inc must serialize a capsule before future original evidence, so ANY qualifying original certificate releases the same already committed safe cancellation signature and arbitrary public inspection cannot recover it or create an unauthorized accepted native signature. Keep the entire original relation R_x and the actual source admission, relevance, depth, context and endpoint bindings. Do not simplify it to a hash threshold or tag inequality.

Mathematical change selected before implementation: co-generate the native verification key and the capsule, so the source certificate would steer access to *native hash-chain signing components themselves*, instead of encrypting the payload behind a separately garbled verifier with independently spliceable wire labels. This removes R289's mixed-wire mechanism from the candidate; there is no intermediate garbled wire and no private-coefficient evaluator. It is not automatically secure: try to use one native chain value per coordinate as a forward-only capability, and solve the all-witness correctness versus public inspection problem directly. The calculation below rejects this specific endpoint repair before implementation. It is not an assertion about the standard SLH-DSA scheme, nor an attack on its ordinary security.

## 1. Explicit candidate, deliberately favorable native submodel

For the preflight, grant an idealized hash-chain native signing interface with B possible WOTS-like leaf keys, a public fixed native verification context v and exact safe native message m. Each leaf has l independently seeded length-(b-1) chains. Chain functions are public and domain-separated by context, leaf, coordinate and step. Let

    C[j,i,0] = sk[j,i]
    C[j,i,a+1] = F(v,j,i,a,C[j,i,a])
    VK[j,i] = C[j,i,b-1].

For a native randomizer r, the native digest mechanism chooses a leaf J(r) and message/checksum digit vector A(r) in {0,...,b-1}^l. The native signature consists of r, the l values C[J(r),i,A_i(r)], and any public authentication path for that key to the fixed verification root. Verification hashes each supplied chain value forward the remaining steps and checks the fixed endpoints/root. This is an abstract favorable submodel of chain-based signing, not the actual full SLH-DSA algorithm: FORS, hypertree layers, address conventions, digest parsing, and the full native message format are not modeled. A real native scheme could add barriers not covered here.

Attempt co-generation in Build:

    choose native keys and verification root
    choose a floor f[j,i] in {0,...,b-1} for each enabled leaf j
    publish P[j,i] = C[j,i,f[j,i]], f[j,i] and its authentication path.

A proposed Open first derives r = H_r(context,canonical_original_w), then computes J(r), A(r), and hashes each published floor value forward A_i(r)-f[J(r),i] steps. If the leaf is enabled and all these differences are nonnegative, the public native verifier accepts. No master key, hidden evaluator or post-setup signer is invoked by Open. Work and serialized capsule size are polynomial when B and l are polynomial and chain lengths are bounded. If the floors are selected by any classical PPT setup rule, this is a concrete serialized candidate; the missing setup rule is to choose floors enabling every qualifying future certificate but no unauthorized recovery/forgery. For the attack, even grant a hypothetical omniscient floor choice, which is stronger than a practical Build.

The only cryptographic access condition in this capsule is the forward-chain inequality. Computing R_x(w) before Open does not enforce it on a hostile caller: a caller may choose r directly. The attempt was to make the native randomizer depend on the *whole canonical original certificate* so a qualifying certificate steers to an accessible native chain position, rather than letting the caller choose garbled labels independently.

## 2. Exact signature constraint, before considering a repair

If the target is the exact frozen signature with public fixed randomizer r0, fixed leaf and fixed digit vector, every successful Open using these floors performs exactly the same public chain computations. Anyone can perform those computations directly, without any original certificate. Even one qualifying certificate implies every required floor is below its target digit. This is a full-public straight-line recovery attack against the specified architecture, not a native hash inversion.

Keeping r0 secret in the committed signature would prevent that particular direct recovery of its randomizer, but an actual source-dependent mechanism for recovering the SAME hidden r0 from arbitrary different original certificates would still have to be constructed. The chain floors do not provide it. Requiring every qualifying certificate to contain an invented common hidden randomizer is not the original relation.

Try a weaker repair only to test the architecture: allow different r derived from different original certificates, but require the resulting native signature to authorize the exact same safe message under the same key. This already relaxes exact-signature recovery and cannot qualify as the requested construction. It is nevertheless useful to check because the user's security requirement additionally includes arbitrary unauthorized accepted native forgery on that message. If even this more permissive variant fails, there is no reason to implement it.

## 3. New full-public test of the randomizer-steering repair

Here is a concrete distributional attack on the public floors, including the checksum digits without assuming those digits are uniform or mutually independent.

Fix v,m and the original x independently of the fresh native digest/randomizer oracle domains in this preflight. Suppose x has K distinct qualifying original certificates w_1,...,w_K, fixed independently of these fresh domains. They are for the unchanged R_x; the adversary is NOT given any of them. This is a conditional test of the all-witness requirement on such a hard-TRUE source distribution, not a claim that every actual source instance has K independent certificates. Use independent random oracles H_r and H_msg for the native randomizer and digest mechanism, or equivalently the distribution of independent randomizers and fresh digest outputs followed by fixed deterministic leaf/digit parsing. Native context must not be selected by unrestricted grinding on these outputs. Treat randomizer collision probability separately (at most binom(K+1,2)*2^(-lambda) for uniformly sampled lambda-bit randomizers). Conditional on distinct randomizers, the fresh digest outputs are independent; the resulting pairs (J_t,A_t) are identically distributed, with arbitrary dependence among digits and J_t. No assumption about uniform checksum digits is needed.

Let all K certificate-derived signatures be obtainable using the serialized forward-chain floors; this event is E. Necessarily, for every represented leaf j,

    f[j,i] <= min { A_t[i] : t<=K and J_t=j }   for every coordinate i.

For a leaf not represented among these K, there is no such constraint. This inequality follows from the defined Open, not from a promise on adversarial representation.

Attack: choose a fresh random r_* directly, compute J_*,A_* from the actual public native digest, then try the published floors for J_*. When the leaf is enabled and all digits dominate its floors, generate the native signature by the same public forward hashes and path; otherwise fail. Never supply a certificate to the public code, no query log, no extraction of adversarial state, no source or native hash break. Its probability of success can be bounded without knowing the floors, even if they are chosen after seeing all K samples.

For B=1, exchangeability implies

    Pr[A_*[i] < min_{t<=K} A_t[i]] <= 1/(K+1).

Indeed the last sample would be the unique strictly smallest value among K+1 samples of that coordinate. There can be at most one unique strictly smallest sample, and each of the K+1 positions is equally likely to be it. Ties can only decrease the probability. A union bound over l coordinates gives failure at most l/(K+1) from falling below a sampled minimum. Since each floor is no greater than that minimum on E,

    Pr[E AND native attack fails] <= l/(K+1) + Pr[randomizer collision].

No conditional independence of the floors from the K samples is invoked. If useful completeness makes Pr[E^c] negligible, total attack success is at least 1-l/(K+1)-Pr[E^c]-Pr[collision]. The certificate samples are used only to analyze correctness, not in the attack algorithm.

## 4. Repair by selecting a leaf with the native randomizer

A natural repair is to give different native leaf keys to different source-derived randomizers, so a common floor across all witnesses is not required. The following extends the test to B enabled-or-disabled possible leaves, with publicly available authentication paths for enabled leaves, and otherwise arbitrary leaf/digit distribution.

For fixed leaf j and coordinate i, among K+1 exchangeable pairs there is at most one sample that is the unique strict minimum in coordinate i within leaf j. A singleton bucket has a unique minimum in each coordinate. Thus

    Pr[J_*=j AND (no earlier sample has leaf j
                   OR A_*[i] < every earlier A_t[i] with J_t=j)]
        <= 1/(K+1).

Take the union over B*l pairs. On E, a sampled bucket is necessarily enabled. Outside that union the fresh sample has a represented bucket and no coordinate smaller than the corresponding minimum, so its public floors suffice. Consequently

    Pr[E AND native attack fails] <= B*l/(K+1) + Pr[randomizer collision].

For example, with K >= 100*B*l, and negligible useful-completeness and collision failures, a single randomizer chosen without original evidence yields an accepted native signature with probability at least 0.99 minus those failures. K need only be polynomial for polynomial B,l, if the original hard-TRUE distribution has that many distinct admissible witnesses independent of the fresh native oracle domains. This is not a claim of a reduction on all source distributions. No assumption of uniformity across leaves, message digits, checksum digits or their correlation is used beyond the i.i.d./exchangeability of the sample pairs. The attack is classical PPT and so is within the required QPT adversary class. Repeating it is unnecessary for this lower bound.

Increasing B to exponential with explicit tables abandons polynomial Build. A compact evaluator for arbitrary native leaf-specific floors would need a new source-dependent access mechanism; exposing a derivation seed for all secret signing chains merely gives an ordinary signer. The bucket argument does NOT rule out an arbitrary compact correlated key encoding with hidden floors, nor standard SLH-DSA. In particular it does not analyze a full hypertree whose additional components are not public floor chains. Do not implement a toy WOTS benchmark, sweep floor parameters, or present this restricted attack as a native signature break.

## 5. Simulator and next mathematical requirement

There is no candidate simulator of the full published floors for hard-TRUE security in the stated distribution: the attack itself follows actual capsule bytes and reaches a publicly checkable native signature. The bound is an attack on a proposed construction, not a theorem that all possible capsules are distinguishable. The original false-instance and arbitrary hard-TRUE extraction games still need a real joint reduction, including native checking-key correlation, malicious source coins, auxiliary input, related capsules and selective opening. The random oracle assumptions in the attack are explicitly idealized and do not follow from concrete SHA collision/preimage resistance.

A future source-native key coupling would have to make accessible native components depend on a cryptographically verified original certificate, not merely a caller-selectable native randomizer, while returning the same committed signature or appropriately addressing exact recovery and all accepted native forgeries. A public forward-only chain floor is monotone in the native digest digits; it cannot implement that condition in the above many-witness experiment. Fixed randomizer steering also cannot release a hidden common randomizer without a separate source-dependent mechanism. This identifies an explicit failed endpoint route, not an independent assumption of common-value release. No further chain-floor or native digest sampling variants without a different access mechanism.

Keep the actual three independent original OR grounds and all source semantics unchanged. R316 remains coverage-only. The N-of-N one-honest setup, useful completeness before irreversible funding, erasure, all required contributions, and the R225 slot-global or genuinely activation-bound native message obligations remain. No on-chain source verifier, no extra source signer, no new consensus or deployment claim. No native signature or checker was executed; the construction/repair was rejected algebraically before implementation. No ordinary PR progress comment.
