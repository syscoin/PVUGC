# Capsule-adaptive reversible routes and prefix-fiber release: pre-implementation iteration

2026-12-20. Research only; no qualifying release advance. Actual starting PR #1 head 24274471e0455768bf0913b948a7cf5f0cda5024, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments R153/R176/R177/R225, head commit filename and exact head note QUERY_INTERSECTION_RELEASE_PREFLIGHT_20261220_a76a64e.md (blob 4fd268c18108e0cd74114ac1a57c012612fe562f) and DUAL_WITNESS_INVARIANT_RELEASE_PREFLIGHT_20261220_0f8c992.md. An attempted additional prior-note read at the current head returned NOT_FOUND/404; did not infer its contents. This new note path returned NOT_FOUND/404 at the starting SHA. No web/external literature, new Core claims, invoked agents or executed computational checker. The following is an analytic preflight and explicit serialization attempt, not a test pass. No ordinary PR comment.

## Selection: dynamic routing, not a larger point menu

Missing original-source operation: a classical PPT offline Build must choose an independent cancellation key, and any complete authentic original challenge must derive it using the actual serialized capsule, without a public bypass or original witness-dependent setup. Retain the full bounded original relation R_x (all three OR grounds, source authenticity, claim/work/LC/deadline/replay and native bindings). Let enc(w) be an injective fixed-width encoding of a complete qualifying original certificate, including an explicit length and branch type if needed. This is just transport; no stronger original witness requirement.

The previous head rules out a publicly resampleable point generator paired with an independent point list, even when the capsule selects from polynomially many lists. Try a different mechanism: the capsule itself specifies a sequence of reversible state transitions. An original certificate enters this route as a complete encoding, not independently obtainable local wire labels. The successive states may depend on the entire actual table T and the entire certificate. Build chooses the secret endpoint and may compute backwards from it when generating T. In particular there is no independent Q to which the earlier collision-of-independent-samples proof applies. Before implementing a route compiler, test the literal serialization and a prefix-fiber repair together with the required security argument.

## Candidate A: masked backwards shortcuts, full-state targets

Fix a security parameter lambda, certificate width n, padding width s, and state width N=n+s. Use unambiguous domain separation for all hashes. Build selects a uniform cancellation pad K and publishes E = sigma_cancel XOR Expand(K,context). It chooses m secret route points p_j in {0,1}^N, possibly by inverse traversal from a private endpoint. For each, publish

    (H_tag(context,p_j), K XOR H_mask(context,p_j)).

The same K is in every terminal entry. T includes these entries and the actual public transition descriptions. A route compiler might use different public hash-Feistel permutations or inverse permutations, with coefficients/seeds selected after the private endpoint. We allow arbitrary correlation between T and the hidden p_j; no claim of independent random permutations is needed for this analysis. This is more adaptive than selecting a single list in advance. All algorithms, public auxiliary data and native verification remain visible.

Open on w samples an independent uniform r in {0,1}^s and starts at z_0=enc(w)||r. It follows up to L steps of the capsule-specified route, testing each state's tag against the table. The route may select a different entire transition sequence for each (T,w). Between table hits, each of its stage maps on the state is a permutation (with public inverse). The control sequence can depend on all of T and w, but is fixed given them and is not separately chosen as a function of r. More generally the same analysis holds if the actual r-dependent control is implemented by a globally reversible state transition retaining its necessary controls within the N-bit state. A tag match at the actual point yields K and the exact frozen signature. For this proposed route, only exact point hits are the intended correctness mechanism, not a deliberately constructed tag/mask collision. An initial honest verifier is no security mechanism.

For fixed completed T, hidden points and qualifying w, write F_i for the composed permutation up to stage i (F_0 is identity). For each j and i there is exactly one possible starting state F_i^{-1}(p_j). Among the 2^s distinct enc(w)||r values, at most one can equal that state. Therefore

    Pr_r[exists i<=L,j<=m: F_i(enc(w)||r)=p_j | T,(p_j),w]
       <= min(1, m*(L+1)/2^s).

This is a direct finite counting identity, even for capsule-selected transition sequences with exponentially many possible descriptions, even if T was made by backwards traversals, and even if Build knew w. It is not the previous point-list independence theorem. With polynomial m,L and s=lambda, the randomized full-state construction is not complete. If there are intermediate hidden shortcut entries, reaching any first entry has the same bound with the number of all such entries. If their address is instead published in plaintext, an arbitrary evaluator can enter the route there; the security proof would then have to show that entry cannot bypass source authenticity, not merely that honest Open starts at enc(w).

Removing independent padding and using one common permutation schedule independent of w also leaves a cardinality bound: at most m*(L+1) distinct enc(w) can hit for a fixed T. This does not rule out deterministic per-witness control schedules. Those allow many trajectories to end at the same point, but the compiler must cryptographically enforce that an arbitrary adversary cannot choose incompatible controls or enter midway. An actual r-dependent noninjective transition is likewise outside the counting result. Do not claim a bound for all adaptive routes.

Reject implementation of full-state shortcuts under these premises. Merely adding more hidden states, salts or independent padding is not a repair.

## Candidate B: replace the full-state point by a hidden prefix fiber

Change the target set from one full state to a large fiber, so different original witnesses need not share a complete state or original preimage. This directly addresses the above finite counting obstruction and is a new candidate, not a larger table. Let F_T be a public, globally invertible transformation on N-bit states (for example a serialized reversible verifier/routing network). Build chooses a hidden uniform p in {0,1}^lambda and publishes

    tag = H_tag(context,p)
    M   = K XOR H_mask(context,p)
    E   = sigma_cancel XOR Expand(K,context).

Open computes y=F_T(enc(w)||r) and extracts its first lambda bits p'. It tries M XOR H_mask(context,p') and the corresponding native signature. If p'=p then all source holders get exactly the same signature. Suffixes can differ freely. This uses actual table-dependent routing, not a witness-independent menu. Build does not know future witnesses. The intended exact correctness equation for every w is

    Pr_r[prefix_lambda(F_T(enc(w)||r))=p] >= 1-epsilon.

A full public simulator must include F_T, tag, M, E, native VK/message, claim/source commitments, auxiliary and sibling capsules. Public inversion is part of this candidate, and must be given to the adversary. We do not assume that a random Feistel network realizes the correctness equation.

There is a necessary density constraint for a proposed *exactly authentic fiber* compiler. Write S={(enc(w)||r):R_x(w)=1}, excluding noncanonical encodings. Write Y_p={p||u:u in {0,1}^{N-lambda}}. Given the actual private p, Build can run its own public inverse on a uniform suffix u. It obtains a qualifying original certificate with probability exactly

    beta(T,p) = |F_T(S) intersect Y_p| / 2^(N-lambda).

Consequently if Build is PPT, knows no original certificate, and x is from a genuinely hard-TRUE source-search ensemble for the allowed aux, E[beta(T,p)] must be negligible. The reduction simply runs the real Build with its real native/context coins, keeps p, samples u, inverts F_T, parses and verifies the original certificate. It does not need an attacker, a recovery output, a quantum rewind or an assumed representation. This only uses the hard-TRUE assumption for a stated ensemble, not for arbitrary instances with easy public witnesses. It is not a reduction from arbitrary key recovery.

In particular, the natural proposal that every point of Y_p is the image of an authentic encoding (exact rejection of every invalid padded input) makes beta=1 and gives witnessless Build an original-source search algorithm. Approximate authenticity in the sense of nonnegligible *uniform-fiber* validity similarly violates this hard-TRUE premise. This does not follow merely from approximate honest-code rejection on a uniform input over all N bits; the latter can be much smaller.

On the other hand correctness for all w gives

    beta(T,p) >= (1-epsilon)*|W_x|*2^s / 2^(n+s-lambda)
                = (1-epsilon)*|W_x| / 2^(n-lambda),

where W_x is the set of canonical qualifying source encodings, assuming the correctness property holds for this T; if it holds only in expectation over T, apply the same sum and take expectation. For perfect correctness the necessary capacity condition is |W_x| <= 2^(n-lambda). Padding does not change the ratio. This shows the distinction between a sparse fiber (not ruled out) and a fiber whose inverse acts as an efficient source sampler (ruled out). No cardinality estimate for real BTC/SYS witnesses is asserted, and no unconditional impossibility follows.

## Concrete compiler repair attempt: public reversible partition versus hidden translation

The missing constructor for B is a hash-only way to partition the actual verifier's accepted encodings into the secret fiber while leaving most of that fiber occupied by filler on hard-TRUE instances. A direct public reversible implementation of R_x can compute its acceptance bit and retain w and reversible work bits; this is not a secret output. A public rank-and-unrank construction could in principle partition a finite set S and complement and use a private p to assign its images to Y_p when the capacity condition holds. An explicit table of all input images is exponential, and a public circuit that literally embeds p in the branch used to translate the accepting region reveals p. Ordinary reversible evaluation of the public verifier does not produce a hidden translation. Public hash permutation round keys do not themselves supply a witness-dependent hidden translation.

Consider the explicit masked translation attempt with the accepting output prefix a_T(w,r), a public correction d, and p'=a_T(w,r) XOR d. Build could choose d=p XOR a_* for an a_* common to valid inputs. For all valid inputs to land in the target fiber, it must construct the full public a_T evaluator with a_T(w,r)=a_* on every qualifying encoding and typical r. Taking a_* to be the public acceptance bit or a public fixed prefix gives p to everyone directly. Taking a_* to be a hidden value requires exactly the missing source-dependent release correlation, now before the translation; the mask does not implement it. Using an independent hash of each full witness as a_T gives different outputs, not a common value. Requiring those hashes to collide or to open a fixed independent digest would change the original relation. These subvariants are rejected analytically rather than run through more label, hash-placement or parameter fixtures.

The sparse-fiber case is not excluded by the inverse sampling argument. A valid repair would need a public polynomial-size route description generated without a qualifying original witness, an independently hidden p and efficient evaluation mapping EVERY original valid encoding into its fiber, while the full actual view (including the public inverse and sparse filler) admits a QPT security reduction. That is the precise remaining equation for this direction. Dropping public invertibility or allowing genuinely noninjective state transitions removes the above bounds, but requires a different concrete serialized compiler and a new proof against global switching; it is not a supplied primitive. Do not promote either an ideal sparse-fiber sampler or an unspecified private routing evaluator as a solution.

## Disposition

The proposed dynamic routing does remove the previous independent point-menu premise, and prefix matching removes the full-state capacity restriction for many possible sparse witness sets. Neither change constructs the actual hidden source-dependent routing compiler. No native capsule, full-public FALSE/hard-TRUE recovery reduction, QPT composition or malicious-setup result was established. No change to the original three OR grounds, R316 LC correction, R225 activation scope, or conditional native endpoint. Preserve the finite reachability and inverse-sampling checks as selection regressions only. No qualifying advance; no ordinary PR comment.
