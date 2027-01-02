# Dual-mode pad switch via a hash-PRG commitment pair — construction preflight

2026-12-26 UTC. Nonqualifying, analytical. Actual PVUGC PR #1 start head 229c55e2921a4f404c959352101b431ad0038825, open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read exact-head CANONICAL_PROOF_TOKEN_PREFLIGHT_20261226_92fa3c0.md, blob 21df1a245ac83efbdc32315f14c0d05606afb17a; read substantive discussion tail R153/R176/R177/R225 and head metadata. No new Core source claims. No web, external literature, agents, empirical checks, or native signing execution. Re-read head unchanged; this new path returned 404 NOT_FOUND before write.

## Selection and missing operation

Try repairing the *whole-capsule mode switch* in the immediately preceding canonical-token preflight, not another proof-root normalization. Its obstacle was generating the correct ciphertext in the extraction mode without a witness or simultaneously available simulation/extraction trapdoors. Use a two-seed commitment-pair distribution so a pseudorandom-generator challenge supplies both the public commitment component and the hidden pad component in a single draw. This specifically changes the hybrid: the simulator generates D in the alternative mode directly, without computing a normalized proof or invoking an extraction trapdoor. There are no per-wire labels, local proof-bit openings, additive trace evaluators or private coefficient oracles; the R289/R327 attacks do not directly resolve this proposed switch. No per-bit garbled proof is assumed.

The required operation is still public decoding from *every qualifying ORIGINAL witness* to the hidden same pad or same native capability, while allowing a witness-free alternative-mode sampler of the entire public view. Test the proposed independence condition on that source decoder before writing or testing code. This is a repair preflight on the foundation, not a PRG optimization.

## 1. Exact pad-mode algorithm and public distribution

Let lambda be the seed length, L the bit length of the fixed native cancellation signature S; canonical length encoding is public. Let G: {0,1}^lambda -> {0,1}^{3lambda+L} be a quantum-secure PRG with components A and B of lengths 3lambda and L. A hash-only candidate in the QROM is a domain-separated random-function expansion on a secret seed (an actual QPT PRG argument or independent PRG assumption would be required; neither concrete SHA pseudorandomness nor programmable SHA is claimed here). All algorithms for honest parties are classical. Fix a fully bound public claim x, native verification key vk and message m, auxiliary z; the source statement must not be replaced by any PRG relation. Choose independent uniform seeds a,b. The real-mode core is:

    c = A(a)
    rho = A(a) XOR A(b)
    D = S XOR B(b)

Serialize lengths, context, x, vk, m, c, rho, D. The pair (c,rho) is a Naor-style two-opening commitment: c=A(a)=rho XOR A(b). Build knows both seeds and erases them after producing its public capsule. The attempted source hint is any classical PPT T=F(x,vk,m,z,a,A(b);r), with independently sampled coins r. This permits arbitrary source dependence via x and z, and access to the full public commitment components and one secret seed a. It excludes dependence on b or B(b) beyond A(b), and excludes S. This exclusion is the specific proposed mode-switch repair, not a restriction on the adversary. Source-side operations can also use the public D.

The complete alternative-mode sampler (for one capsule) is:

    a <- uniform seed
    (u,v) <- uniform strings of lengths 3lambda,L
    c = A(a)
    rho = c XOR u
    T = F(x,vk,m,z,a,u;r)
    D <- uniform L-bit string

Thus no source witness, normalized proof, secret evaluator, or S is needed for the alternative-mode capsule (provided x,vk,m,z themselves can be generated without S). The intended alternative-mode extractor has not been constructed; in particular, a binding commitment alone is not an ORIGINAL proof extractor.

For the real-mode Open goal, take any purported classical PPT O(C,w), with C the exact serialized public tuple including T, that recovers S for every ORIGINAL R(x,w)=1. It may use arbitrary nonlinear hash computations on the complete actual source evidence and all capsule bytes. We need not impose a particular opening representation. The proposed repair is rejected before implementing O, for the following concrete reason.

## 2. Joint mode-switch proof and incompatibility with useful completeness

Assume G quantum-PRG security including independent polynomial-size nonuniform advice, and fix a valid source instance and qualifying witness w generated independently of a,b and G's hidden seed; for the following correctness countercheck choose source data independent of native signing randomness. Auxiliary z may include that source evidence, source coins and public native context, but not b or S. Suppose native KeyGen and Sign generate (sk,vk) and S on m; m can depend on vk and source data but not on sk otherwise. This is a valid independent-key subcase of the required every-witness correctness if the design supports independently generated native keys.

Given a PRG challenge Y=(u,v), a classical reduction samples a, the native keys and S, and the source-hint randomness. It constructs c=A(a), rho=c XOR u, T=F(x,vk,m,z,a,u;r), D=S XOR v. It passes the complete serialization and w to O, and tests native Verify(vk,m,O(C,w))=1. With real Y the distribution is exact real mode. With uniform Y, v is independent of u and of all other sampled data, so D is uniform even jointly with vk, m, x, z, c, rho and T. This argument uses the full joint output of G, not marginal pseudorandomness of A or of B. It includes the D correlation and uses no query log or extraction from O. It applies to arbitrary QPT distinguishers as well if the hypothesis on G and the sampling of auxiliary data holds.

Let p_real be accepted-native-output probability of O on w, p_alt its probability in the uniform mode. The reduction gives |p_real-p_alt| <= Adv_QPRG(G). In the alternative experiment a native EUF reduction receives vk, chooses the independently constructible source statement, chooses m as above, samples a,u,r and uniform D without requesting a signature on m, and runs O(C,w). Any accepted output on m is an ordinary fresh-message forgery in this experiment (no signing query on m, not a same-message strong-unforgeability claim). Thus p_alt <= Adv_EUF(native) in this independently generated key subcase. It follows that p_real <= Adv_QPRG + Adv_EUF, contradicting overwhelming every-witness native correctness. Exact S recovery implies native acceptance, so it too is impossible for this capsule family under the stated assumptions. The proof does not assume a secret representation or internal state from an attacker. Honest w is supplied only for the correctness countercheck, not as advice in an unauthorized hard-TRUE game.

This is stronger than failure to derive b itself: O cannot even produce a different accepted native signature in this subcase. It is not a general impossibility of extractable WE or a claim about actual Bitcoin/Syscoin source admissibility. The conclusion concerns this explicit hint-independence rule and these native/source independence hypotheses. If x or auxiliary data are generated using b, S or the native signing secret, the simulator argument must be reconsidered; those are precisely correlations the target scheme must handle rather than assume away.

The binding property of the alternative mode is not needed for this contradiction. Independently, for uniform rho with c=A(a), the probability that rho XOR c has any A-preimage is at most 2^(-2lambda), by image size. This merely shows why a two-opening proof cannot be the same real-mode token in both modes. It does not imply that any ORIGINAL source statement is false.

## 3. Attempted repair and exact next equation

Can T use b while retaining the alternative-mode distribution? Two proposed choices can be eliminated before implementing:

* Replace the missing b dependence by a public derivation from a and u (or from the public context and an ORIGINAL proof's publicly reconstructible bits). Such a hint is in the F class and the above *known-witness correctness* countercheck applies, even if evaluation is nonlinear.
* Publish a seed-dependent commitment to b, with an independent randomizer, and let the source proof select its opening. Hiding of that commitment alone does not give a witness-free simulation of its joint distribution with u=A(b), D=S XOR B(b), or permit any witness to derive an opening. If its alternative-mode sampler is efficiently indistinguishable with the same supplied w, the very same native-output test contradicts completeness. An ordinary commitment-opening proof only authenticates an opening the prover already has; ORIGINAL evidence is not an opening to the independently chosen commitment.

The concrete pad switch therefore solves its sampling equation only by suppressing exactly the source-to-hidden-pad correlation needed for useful completeness. A meaningful repair must choose seed-dependent public Hints(x,b;coins) (or a fundamentally different pad carrier) and implement an actual classical public Open with every ORIGINAL witness, while its security switch is source-dependent: the distinguishing advantage of an unauthorized algorithm on the *joint* capsule distribution must yield an ORIGINAL certificate or an independent QPT break. It cannot assert an unconditional QPRG indistinguishability across modes that also admits hardwired valid witnesses. In symbols, the desired reduction must handle

    (x,vk,m,z,A(b),Hints(x,b), S XOR B(b), sibling views)
      versus
    (x,vk,m,z,u, SimHints(x,u,...), U_L, simulated sibling views)

without assuming that any distinguisher's auxiliary data are independent of Hints, and without invoking the same desired ORIGINAL-release primitive to build Hints. If a witness is available to a distinguisher, the real-vs-uniform difference is necessary; the proof must account for this via actual extraction or a justified independent break, not a blanket pseudorandomness claim. A source-independent uniform mode switch of the above kind cannot be the whole argument. No Hints or source decoder meeting this equation was obtained. No tests are claimed because the candidate fails analytically before implementation.

Multi-capsule caution: the explicit sampler could be repeated with fresh seeds for independent capsules; a PRG hybrid would require being able to simulate all sibling data and selective openings without the challenged seed. A legitimate opening of a sibling with the very same native capability already releases that capability regardless of pad choice. R225 requires slot-global semantics or genuinely activation-bound native message. No composition theorem for the ORIGINAL bridge follows from the single-capsule contradiction.

## 4. Handoff

Do not repeat the F-class switch with more PRG output, different commitment lengths, salts, additional independent seeds, or extra source checks after O. No qualifying advance. Preserve all three ORIGINAL grounds independently sufficient, source authentication and relevance in the release path, actual ancestor comparisons and LC depth, R316 as coverage only. No extra Syscoin work or challenge quorum. No online issuer, fake source opening or invented witness label. Preserve claim/outpoint, source baseline, burn, amount, recipient, context, anchors/window, replay/reset/deadline and exact native message/VK/capsule binding. Useful malicious setup, pre-funding capsule correctness/DA, all contributions, native message scope, arbitrary QPT recovery/forgery reduction (including same-message issues), source-coin retention and sibling openings remain unclosed. No deployment claim, production edits, ordinary PR comment, automation change or user notification.
