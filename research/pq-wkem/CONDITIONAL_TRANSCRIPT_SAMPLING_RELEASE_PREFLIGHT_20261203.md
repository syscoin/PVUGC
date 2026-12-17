# Conditional transcript sampling for common release — construction preflight (2026-12-03 UTC)

NONQUALIFYING. No practical ORIGINAL-source release or full-public QPT reduction; no ordinary PR comment.

Provenance: actual PR #1 start head f0619271ccc3da229d2fcb5334e13916e190d9f3, syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, head commit metadata, COMMUTING_ACTION_RELEASE_PREFLIGHT_20261203.md (blob a2c6750ac499d3ee1bfb736d154211b1f825c03a) and SPECIAL_SOUNDNESS_RELEASE_PREFLIGHT_20261203.md at that head. Scoped commit searches for fiber, conditional sampling, instance-dependent commitment and trapdoor inversion returned no matches; this is not an assertion of novelty across the entire archive. Destination absent at rechecked head (contents 404). No web, unrelated repositories, Core consensus claim, or executed checker. The identities below are static.

## 1. Selection before implementation

Exact missing operation: a classical-PPT witness-free Build for one frozen native cancellation capability, and a classical-PPT Open with any qualifying original witness, including witnesses not yet generated at Build. Retain the complete original relation R_x(w), all three independent sufficient OR grounds, authenticated relevance, source/context binding and LC maturity. Do not turn the original witness into a known point at setup.

Try a different mathematical change: a source witness is a conditional sampler of the hidden setup coins on a PUBLIC FIXED transcript fiber, rather than a collection of local gate labels, a private coefficient evaluator, a second special-soundness response, or a transporter of blinded anchors. The capsule uses one whole-transcript commitment and a pad invariant on the appropriate fiber. No independently selectable intermediate occurrences or per-gate corrections exist in this architecture. The closest splice attack therefore does not directly apply. The question is whether an ordinary hash-only simulated proof transcript can supply the required conditional sampler without already assuming witness-dependent inversion. This is a candidate preflight, not a claim that standard ZK implies such a sampler.

Grant a hash-only public-coin proof system for the complete R, with a classical public simulator Sim(x,e;r) at a chosen public challenge e and real prover Prove(x,w,e;u). Grant, generously, that the simulator runs even on false instances; no claim that an arbitrary ZK system has this property or that its simulated transcript on false instances is accepted. In this diagnostic we additionally grant equality of honest and simulated transcript distributions for true x, stronger than computational ZK, to isolate the conditional sampling gap. No proof of knowledge or QPT extraction is assumed from this equality.

Let Sim output canonical transcript t and a setup-local coin-dependent pad k = G(ctx,r,t), with G public PPT and length |S|. Setup and proof random coins are sampled honestly, independent of future witnesses. Context ctx includes capsule ID, exact native VK/message, claim/outpoint/withdrawal/burn/amount/recipient/reserve/replay/authorization, source anchors, window, LC maturity, deadline/reset and protocol/chain domains. Exact candidate:

    Build(x,S):
        e <- Challenge; r <- setup random coins
        t := Sim(x,e;r)
        k := G(ctx,r,t)
        publish C=(x,ctx,e,t,D=S XOR k)

    Open(C,w):
        u := Cond(x,e,t,w)
        (t',v) := Complete(x,w,e;u)
        require t'=t
        return D XOR G_real(ctx,u,v,t')

Complete is the public real prover with its full local view v. The proposed change is to implement Cond by proof simulation and re-randomization, and align G_real with G without a secret evaluator or future point list. Correctness requires the equality of the pads, not merely equality of the transcript or acceptance. The full view includes checking keys, t, D, correlated source commitments and auxiliary information, sibling capsules and selective openings. The proof system's public verifier is not a secret boundary.

## 2. Concrete ordinary-proof instantiation attempt: fresh transcript completion

Attempt Cond by running Prove with fresh coins under the fixed e, using the actual original witness to ensure acceptance. Even perfect equality of simulated and real transcript marginals does not imply the sampled transcript equals the fixed t in C. Conditional on e and x, write P(t) for the common distribution. The probability of exact agreement for independent simulator/prover coins is sum_t P(t)^2. For a particular fixed t it is P(t). If a random commitment component has maximum point probability at most 2^-lambda, the exact-match probability is at most 2^-lambda, even if all other components can be chosen adaptively after that commitment. Repeating q independent attempts gives at most q*2^-lambda. The bound is about this fresh-sampling algorithm, not about arbitrary witness-assisted inversion. No claim about real protocol parameters or universal QPT lower bounds.

For a concrete hash-commitment realization of the first-message component, let it include H(domain||x||e||a||rho) with a proof-local view a and independent uniform lambda-bit salt rho. A real prover may know every original witness bit and still not know the simulator's rho. For a random oracle, independent fresh commitments have only negligible exact-match probability (up to input repetition), and a different opening of an already fixed commitment is not supplied by ordinary proof completeness. The simulator may have committed to an unrelated dummy unopened view. A legitimate original witness need not be consistent with that view. Even if we somehow recover an alternative opening producing the identical t, equality of a hash commitment does not force equality of arbitrary coin-dependent G and G_real. If the actual original witness is to yield the same setup pad, both conditions must be established. No inference from simulated proof indistinguishability to conditional coin recovery is valid.

## 3. Repair attempt: relax equality to a challenge/public projection and couple pads there

Avoid exact fixed-commitment matching by allowing honest prover transcripts t' with the same public projection pi(t), e.g. only e, or e plus a public verifier output. Require the common pad to be constant across that permitted transcript fiber. This could make honest completion efficient, and removes the need to open simulator commitments to incompatible actual source views. Test whether it leaves hiding.

Write Y=pi(t), and let K be the setup pad. Suppose the setup distribution of (r,t) conditioned on Y=y is efficiently publicly samplable without a witness; this holds for Y=e when Sim is a public chosen-challenge simulator and r has its original independent distribution. Suppose honest Open uses only Y and the original witness to compute the pad (apart from XORing D at the end), or equivalently the proposed pad is fiber-invariant. Take a fixed true x and fixed original witness w, which is not given to the attacker.

Exact case: if every allowed r with projection y produces the same pad k_y, a public attacker samples fresh simulator coins conditioned on y and computes G on those coins. The output equals k_y. It decrypts the actual capsule without the original witness. No extraction of any witness, forged source atom, representation, query log, or native forgery is required.

Approximate case: suppose K' is the independently sampled conditional setup pad, given Y, and L is the honest witness-dependent pad with independent opener coins given Y. If Pr[K=L]>=1-epsilon for the honest computation, the conditional law of K' equals that of K, hence Pr[K'=L]>=1-epsilon in the same coupling. By a union bound Pr[K'=K]>=1-2epsilon. This works also for randomized L and average correctness over the setup coins; it is a straight-line classical attacker. If Open needs the full fixed t to derive the pad (rather than only Y), this attack is not established by that equation. That is exactly the conditional dependence the repair tried to eliminate. If G is computed by Build from secret additional randomness unavailable to the public conditional simulator, the public sampling premise is absent; ordinary transcript simulation then does not suffice to instantiate this repair.

Consequently the relaxed chosen-challenge version fails on hard-TRUE even with ideal transcript simulation, no malicious source retention, no sibling capsules and a fully honest setup. A single-capsule raw recovery suffices; adding the native VK or related public inputs does not repair it. This is distinct from R327's additive evaluation and R289's mixed local labels. It is not an impossibility theorem about all instance-dependent commitments or transcript encodings.

## 4. What would actually complete this route

Keep exact t (or a projection whose conditional setup-pad distribution is not publicly samplable) and supply actual algorithms, not an oracle named Cond:

* Witness-free public sampler of (t,k) for each claim x, including false ones.
* For every qualifying original w, a public PPT algorithm which, on the fixed t sampled before w exists, finds a real-view completion yielding exactly k. Different witnesses can produce distinct views; equality is required only for the pad. There is no assumed common witness/preimage.
* Independent hash-based justification that arbitrary unauthorized QPT recovery/accepted native forgery on the full public joint distribution yields actual qualifying original evidence or an independently defined hash/native break. The distribution must include actual fixed t, not a new simulated transcript drawn from its marginal. Computational indistinguishability of proof transcripts, or QROM simulation with an inaccessible programmed oracle, does not supply this property. In particular one may not program a fresh random oracle inside each opener and call that a concrete serialized Open.

A more targeted constructive direction would be an original-source-specific instance-dependent map for which the public transcript distribution has a hard hidden conditional coordinate, while every original witness enables conditional evaluation of that coordinate without changing the setup transcript. This would be a new primitive if merely postulated; to qualify it must be built from allowed hash operations and independently justified. Standard proof simulation does not construct it. Do not revisit this candidate simply by adding commitment rounds, larger challenges, or another sampler distribution. No implementation or benchmark undertaken because neither of the two proposed mechanisms meets the essential operation. Reject the exact-match fresh sampler and the publicly conditionally resamplable relaxation; do not generalize their failures to all cryptographic constructions.

## Scope and handoff

The original three OR grounds are untouched. No hash puzzle or fake work, fixed source secret, online issuer, new opcode, group/lattice fallback or easier challenge relation used. R316 remains stale-reference/coverage only, not a real LC defect. R225 requires explicit slot-global veto or genuinely activation-bound native authorization. One initiating notary remains distinct from N-of-N honest-erasure setup; capsule validity/DA before funding, timely evidence inclusion, source authentication and same-message native security still need a joint end-to-end argument. No new #609 source facts or deployment claims. No qualifying advance; no ordinary PR comment or user notification. Publication is preservation only.
