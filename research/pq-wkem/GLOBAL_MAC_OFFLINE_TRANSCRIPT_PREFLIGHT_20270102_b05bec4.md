# Global digest-isolated authenticated transcript / share refresh — 2027-01-02 UTC

Symbolic construction iteration, not a WKEM result. Start head b05bec44d8b301ff9817ac0f3d4d3a1488d3b50c, syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, latest substantive discussion through R225, current commit file metadata and exact head PAIRED_SEED_TERMINAL_CORRECTION_PREFLIGHT_20270102_9a82756.md (blob 6f28500efd07df86c5bb59a873ee16984e15efb4). Supplied R289/R303/R327 and corrected R316 are preserved regressions. No historical sweep or claim of novelty relative to every archived file. No external web, no new Core facts.

## Selection before implementation

The missing operation is a capsule-public, original-evidence-driven authenticated *whole-transcript* opening of a fixed pad. Rather than common terminal seed convergence (last head), try making **different transcript namespaces carry genuinely different correlated shares of the same secret**. The mathematical change relative to R289 is independent zero-secret resharing in each namespace, not a digest tag affixed to fixed occurrence masks. This should prevent accumulation of individually insufficient openings across incompatible namespaces even when all the tokens received in each namespace can be mixed. Unlike R327, the private polynomial here is an ordinary secret-sharing randomizer, not an evaluator of verifier constraints or acceptance. The focus is whether an actual offline public transcript compiler can realize the namespace isolation, not increasing polynomial degree, table size or hash output length.

Retain the complete bounded original verifier V_x and all claim/source/context bindings. Define d=H_ns(Encode(ctx,cid,w)), including the *whole canonical original input*, not just its latest tag, certificate digest chosen by an attacker, or proof transcript detached from w. Namespace equality alone says nothing about authenticity. Let K be a random pad seed and C_sig the masked exact safe cancellation signature. All source grounds must eventually give K, not distinct signatures or independent puzzles.

## 1. Target distribution and exact joint simulator for the ideal interface

Take a field F of order q, n distinct nonzero public evaluation points a_i, threshold t with 2<=t<=n<q. For each d, sample independently

    p_d(X) = K + sum_{j=1}^{t-1} u_{d,j} X^j,

where u_{d,j} are independent uniform elements of F. In an ideal interface, a complete source trace grants a collection of authenticated tokens (d,i,p_d(a_i)). In every namespace that contains no qualifying ORIGINAL evidence, suppose the adversary can obtain strictly fewer than t distinct shares, even by arbitrary combinations of partial source operations. Every qualifying original witness must grant t shares in its own namespace. These are hypothetical source-interface requirements, NOT consequences of H_ns, threshold sharing or the verifier.

For fixed K, any r<t distinct shares of a particular namespace are uniform in F^r. The r-by-(t-1) coefficient matrix has a nonsingular r-column submatrix: factor out the nonzero a_i in each row of its first r columns and use the Vandermonde determinant. Consequently the entire joint view of any finite number of such under-threshold namespaces is independent of K, even if the same K is used everywhere. Classical adaptive requests also admit a lazy simulator which samples a fresh uniform share for every new index until t-1 shares in that namespace, and returns the stored value for repeats. The conditional distribution of the next response follows from the same rank calculation. This holds jointly with auxiliary data independent of the random coefficients, conditioned on K, but does NOT erase leakage of K already in auxiliary data. No claim that this classical lazy interface implements a coherent QROM oracle or simulates the actual capsule/native signature correlations.

Thus a real namespace refresh would remove the fixed-share union attack *at the distributional level*: any collection of independently refreshed under-threshold subsets remains insufficient. The source interface itself has to establish the per-namespace bound, including fabricated complete traces and digest collisions. A public honest-code check is not an enforcement mechanism.

## 2. Attempt actual serialized refresh using offline transcript preprocessing

Try an offline MPC-style authenticated sharing of K, with one base polynomial p(X)=K+sum_j u_j X^j sampled at Build. For namespace d choose a zero-constant refresh

    r_d(X)=sum_{j=1}^{t-1} H_j(s_j,ctx,cid,d) X^j
    p_d(X)=p(X)+r_d(X).

H_j is hash-to-field from a domain-separated hash/PRF, and s_j independent fresh seeds. A legitimate opening of t shares in the same namespace cancels the refresh under Lagrange interpolation. In the independent ideal-random-function coefficient model this gives exactly the target distribution for distinct d, conditional on p. But a public evaluator must calculate the appropriate refreshed share from actual source evidence and serialized data, and the simulation must encompass that serialized data.

Screen the concrete possibilities before any implementation:

(a) Publish s_j as offline preprocessing. Then an attacker receiving any token y_{d,i} computes y_{d,i}-r_d(a_i)=p(a_i). If it can acquire t distinct indices across invalid namespaces, it recovers K by interpolation, even though it cannot obtain t in any single namespace. This is exactly the R289-style accumulation; reject without fixture. Source-digest collision resistance does not affect the calculation. The same applies to publishing the evaluated offsets or any efficiently invertible token normalization.

(b) Keep s_j private and use a transcript MAC to certify the refreshed share. A MAC on d,i,y does not calculate y. Providing the MAC seed for public evaluation would permit generating tags for arbitrary tuples. Providing only a public checking key could detect forged tokens but does not prevent raw interpolation of already exposed base shares. A hash commitment to s_j is likewise not a public method of evaluating H_j at arbitrary future d.

(c) Instead expose only a nonlinear local transformation of the original share, intended to hide its base value even if the transformation is public. This is a genuinely different candidate for preventing normalization, rather than simply salting the offsets. Restrict this screen to local transforms T_{d,i}:F->F, with ordinary field-linear threshold reconstruction. Fix the public refresh/transformation description and a subset S of t indices. Assume algebraic correctness for every possible base polynomial (not just a hidden sampled polynomial), and allow arbitrary public nonzero reconstruction weights b_i. For S, let l_i be the original Lagrange weights at zero. Then

    sum_{i in S} b_i T_{d,i}(y_i) = sum_{i in S} l_i y_i

must hold for every vector y in F^t, since any such vector is the evaluation of a unique degree-<t base polynomial. Holding all other y_j fixed and varying only y_i implies

    T_{d,i}(z)-T_{d,i}(0) = (l_i/b_i) z.

So this particular local nonlinear-refresh approach necessarily reduces to an invertible affine map. Its inverse is public from the weights and T_{d,i}(0). This argument does not constrain secret-dependent public descriptions whose correctness only holds on one hidden polynomial, nonlinear joint reconstruction, or arbitrary source-specific computational WE. It is a candidate screen, not a new impossibility claim. A larger field, additional indices or different interpolation basis cannot repair this local-transform variant.

(d) Try secret-dependent *joint* refresh, as in offline authenticated multiparty computation. Pairwise cancellation of masks can generate the required zero-secret correlations, but the independent party privacy theorem has a specific view boundary. If every mask seed is serialized in plaintext, (a) applies. If the seeds are only available inside an opaque virtual-party execution, we need actual hash-only evaluation that produces the refreshed output without exposing the state or base share. Publishing a general verification transcript of that execution certifies output correctness, not confidentiality of its inputs. Publicly replaying a virtual party on plaintext state does not hide its state from arbitrary callers. For example, even a single Beaver multiplication with public opened differences e=z-a, f=v-b exposes secret input z if the serialized state includes a. This is not a flaw in ordinary MPC, which keeps party state private. Encrypting the party states and calling their execution public does not supply a hash-only mechanism to evaluate them.

One could attempt to distribute the hidden refresh coins across source fragments rather than virtual party secrets. But any deterministic refresh seed derived just from the complete supplied w is also computable by the caller for that w; without another hidden correlated input it does not protect token normalization. A proposal using two fragments must show the refreshed output from the appropriate fragment while denying normalization even to arbitrary callers who obtain overlapping fragments in different namespaces. A joint hidden refresh state is not an implementation. Reject this version before invoking any checker or generating larger preprocessing.

## 3. Handoff

The ideal independent namespace distribution is a useful simulation target, not an original source primitive. An actual next construction could use joint nonlinear refresh with a different reconstruction rule, but it must instantiate all of: (i) token generation from actual original evidence and the public capsule, (ii) no normalization into accumulating fixed tokens and no cross-namespace reconstruction, (iii) full per-namespace consistency despite arbitrary direct use of serialized state, (iv) every-witness correctness with common K and a full-public QPT joint simulator/reduction. The simulator in section 1 only simulates the restricted classical share responses; it does not simulate the seed-bearing preprocessing, source coins, native checking-key/context correlations, related capsules or selective openings that expose a threshold. Do not lift it to QPT or call it a completed release.

Do not continue with public offsets, local affine relabeling, more interpolation or threshold fixtures. A possible genuinely different direction would have to give concrete nonlocal share generation without supplying the hidden refresh state, not merely put that state in a private evaluator or use a proof of correct output. Existing paired-seed terminal convergence and fixed source proof challenge limitations remain. No change to original source relation, all three OR grounds, R316 coverage correction, R225 slot/activation scope, native forgery, malicious setup, graph/DA, network requirements or deployment status.

No local computation/checker invoked: the displayed symbolic algebra is the pre-implementation screen. No positive QPT theorem, no duration claim, no ordinary PR comment or schedule change. Exact new path checked absent (404); head reread before single-file preservation. No production changes.
