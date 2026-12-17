# Original-source hidden-shift sample capsule preflight - 2026-11-30

Nonqualifying static construction/repair iteration; not a WKEM or a new consensus claim.

## Selection and provenance

Actual PR #1 metadata: open/draft/unmerged; head repository syscoin/PVUGC; branch research/pq-wkem-validation-20260918; start c747a95b1f93a5d4ca26b11d9fa678fa4116db01. Read recent substantive discussion (R153/R176/R177/R225), exact head SOURCE_CLIQUE_ANCHOR_PREFLIGHT_20261130.md (blob 28d5594408c3e81e76ef03920e09f0e59940d6bd), SOURCE_COMMITTED_VECTOR_OT_PREFLIGHT_20261130.md and SOURCE_PROOF_ENSEMBLE_CLASSIFIER_PREFLIGHT_20261129.md. Rechecked unchanged head; this new path returned NOT_FOUND/404. No web, external literature, other-repo access, new Core source facts, cryptographic code execution or subagents.

Missing operation: classical-PPT offline Build(x,sigma_cancel) and serialized public Open(C,w)=sigma_cancel for every qualifying ORIGINAL certificate, with full-public arbitrary-QPT recovery/forgery security. Let V_x be the entire bounded deterministic verifier for the three independent original challenge grounds, including authenticated source and relevance. Witness bits can be padded with canonical length and domain information; this is not a weakened relation.

Mathematical change: place a setup-secret XOR translation INSIDE the nonlinear original verifier and publish only sampled outputs, not private-coefficient evaluations, independent input labels, or a garbled correction function. Explore whether an actual original witness can locate the secret translation as a decoding trapdoor. Build knows the translation and can generate the samples without a future witness; no unknown secret evaluator is requested. The closest prior attacks on affine private coefficients and spliced labels do not directly analyze this shifted nonlinear sample distribution. Test the exact candidate and possible repair at the sampling/decoding level before implementation.

## 1. Whole-predicate candidate and coupling

Let w have N bits and let t be a fresh uniform N-bit translation independent of the source. Build chooses q=poly(lambda,N) independent uniform A_j in {0,1}^N and publishes

    D = ((A_j, V_x(A_j XOR t)))_{j=1}^q
    E = sigma_cancel XOR H_mask(ctx,t,|sigma_cancel|).

Use disjoint domains for masking and source verification. The intended honest decoder would use any qualifying w to identify t from D, then unmask E. Native VK/message and all context are public. We do not assume a hidden-shift problem is a cryptographic assumption.

For fixed x let delta_x=|{u:V_x(u)=1}|/2^N. For every fixed t each A_j XOR t is uniform. The probability any sampled bit is one is at most q delta_x. Couple this actual D to D0 with the same A_j and all-zero bits. The statistical distance between the full (t,D) and (t,D0) distributions is at most q delta_x; adding any fixed original w and auxiliary data independent of fresh t and the A_j does not change the coupling. E may be included by generating it identically from t and the same native capability in both experiments.

Thus for sparse instances the sample ensemble loses essentially all its shift information, including for a decoder already holding a genuine witness. In D0, before any use of E, the shift is uniform conditional on the sample transcript and w. This is a correctness/decoding diagnostic, not a source-density theorem for all BTC/SYS witnesses and not an impossibility result for WE. There may be denser relations and adaptively selected sample distributions not covered by this calculation. It does not claim that an arbitrary native signature can never be recovered by another algorithm from its public checking context. It rejects the intended random-sample shift decoder in the sparse regime rather than relying on an unrelated hash inversion puzzle.

An attempted dense sampler would publish the OR of V_x over an exponentially large subcube containing potential certificates. Exact OR evaluation would require an actual polynomial-time algorithm for the restricted source problem; substituting an ideal existential evaluator changes Build. Polynomial random sampling of the same points does not solve this. No larger sparse fixture was run.

## 2. Local nonlinear sample repair: public translation stabilizers

To avoid the sparse acceptance bit, compile the entire verifier into explicit bounded-arity Boolean gate constraints F_i on trace coordinates I_i (including source input, computed values, final acceptance and required checks). The complete trace of a qualifying original w satisfies every F_i. Let T be the N' trace coordinates and r=max |I_i|, a constant after Boolean gate decomposition.

Choose fresh uniform t in {0,1}^N'. Optionally choose independent output flips b_i. For each constraint publish labeled local samples of

    G_i(a) = F_i(a XOR t[I_i]) XOR b_i.

This is executable by Build without knowing any qualifying original certificate. One hoped a genuine full trace would align the shifted samples to their common original witness, unlike the old independent label construction. Publish all local truth tables as the maximal-completeness version (constant 2^r entries per row), and mask sigma_cancel under H_mask(ctx,t). Include b_i in the KDF if desired. The following exact attack uses no original certificate, no local residual oracle beyond the serialized samples, and no cryptographic assumption.

For each row, define the translation/complement stabilizer

    S_i = {(d,e) in GF(2)^(|I_i|+1):
               F_i(a XOR d) XOR e = F_i(a) for ALL a}.

It is a linear subspace. Identity belongs; composing two translations and output flips adds their binary vectors, preserves the function, and inverses are the same vectors. All these vectors are enumerable in constant time per row (relative to N').

By comparing the known F_i and the published G_i, enumerate the pairs (u,c) satisfying

    F_i(a XOR u) XOR c = G_i(a) for ALL a.

At least one pair p_i exists by Build. The complete solution set is exactly p_i+S_i: subtraction of two solutions gives an element of S_i by substituting a XOR u, and every element of the coset is a solution by composition. No knowledge of satisfying inputs is needed. The optional no-flip case simply fixes c=e=0.

Convert each affine coset to linear parity equations by taking a basis of its orthogonal complement. Substitute the shared global trace coordinates t[I_i] and the corresponding flip b_i. Solve the combined system over GF(2) in polynomial time. The solution is the exact global affine coset of ALL setup shifts/flips consistent with the serialized tables, not merely a relaxation. If the KDF uses only the shift, project this affine coset onto the t coordinates by linear algebra.

If the projection is a singleton, a classical public algorithm recovers the exact mask key and therefore the frozen cancellation bytes on any x, including FALSE. If there is residual ambiguity but Build canonically normalizes the key to a representative of the public projection, the same attack obtains it. If the setup chooses a genuinely random representative, the local tables do not identify the representative: conditional on those tables, a uniformly chosen (t,b) is uniform on the compatible global coset. Its projection is also uniform because each element has the same number of preimages. A fixed genuine w (and its deterministic full trace) does not shrink that coset: it is a property of x and is not correlated with the independent setup translation. The same conclusion holds if the KDF includes the flips, using the full coset.

One can quantify the remaining exact-key decoding diagnostic in an ideal independent random-oracle mask domain. Suppose the KDF input is uniform in a coset of size M, conditional on public tables, context and original w, before masking. Even grant the decoder sigma_cancel so that it knows y=H_mask(ctx,t) from E. The oracle experiment can be sampled by choosing uniform t from the coset, uniform y, and setting the otherwise independent oracle at t to y. Until a classical query at t, the queried outputs have the distribution of the unprogrammed oracle. Coupling to an unprogrammed transcript with independent t gives probability at most (q_mask+1)/M of hitting or exactly guessing t in q_mask classical queries. Collisions at other inputs do not identify the setup t. This is explicitly a diagnostic for exact shift recovery by the proposed classical opener; it is not a claim about every possible native-recovery algorithm, an arbitrary QPT reduction, or the concrete SHA domains. If M is polynomial, enumerate the compatible keys and use the public native check; an accepted alternate native signature is also an endpoint failure. No source witness is needed for that enumeration. If M is large, adding a witness to the exact-key recovery algorithm supplies no missing information about the fresh setup choice. Merely imposing a final native signature check does not construct an efficient original-witness decoder.

Publishing randomly sampled local tables rather than complete tables does not hide the translation once each domain point has been sampled. With m constraints and q_i independent uniform local points per row of arity r_i, the probability of any missing point is at most sum_i 2^r_i (1-2^-r_i)^q_i by the union bound. This is only the condition under which the exact attack applies, not a parameter optimization.

## 3. Repair attempt: keep only one global residual sample

Deliberately omit most local table entries, so the preceding affine-coset argument need not apply. Use a shared public A in {0,1}^N' and publish one residual for each deterministic circuit gate, evaluated on z=A XOR t. For a gate g with output z_out=f_g(z_in), set

    R_g = z_out XOR f_g(z_in).

Each choice of the primary input coordinates of z determines exactly one whole shifted trace compatible with all these gate residuals: process gates in topological order using z_out=f_g(z_in) XOR R_g. Consequently, with n primary input bits and no additional boundary samples, there are exactly 2^n compatible shifts. Anyone can generate such a shift from arbitrary primary inputs. A qualifying source w gives one such input choice, but does not identify the independently sampled setup choice. Making R_g=0 by sampling the builder's own forward trace does not change this issue: the builder's arbitrary primary input is still not the future original certificate. A native unmasking under the builder's arbitrary t is not guaranteed to work for the trace chosen by w.

Extra boundary samples can reduce the compatible set and the exact 2^n count need not hold. If a repaired sampler enforces that its chosen shifted trace is itself a full qualifying original certificate, Build must actually generate that certificate before it exists, violating the target setup. This observation does not rule out arbitrary sparse sample layouts with global nonlinear correlations. For such a layout one needs a real original-witness decoding algorithm; merely translating the unknown variable by a known full witness is a publicly computable change of coordinates, not a decoder. No such algorithm or full-public simulator was constructed for partial samples. The argument deliberately does not infer that partial-row constraints are always affine.

## 4. Handoff and scope

The new attempt uses a nonlinear source-predicate shift and public samples; the dense local repair has an exact public coset reconstruction attack that remains valid with output flips. The sparse whole-predicate version lacks the data needed to normalize the chosen mask in the sparse regime; the single-global-residual repair leaves independently chosen primary inputs unresolved. No new cryptographic fixture was executed because these specific candidate choices fail at the algebraic preflight. No standalone rank theorem or degree/basis sweep, no generic impossibility claim.

Do not continue by increasing local samples or hiding only row output polarity. A viable successor in this direction would need an explicit jointly sampled partial/nonlocal correlation and a polynomial decoder which, using ANY full original certificate, identifies the SAME high-entropy setup mask (or its fixed payload equivalent), without public recovery by enumeration or stabilizers. Construct the decoder and simulator together; do not assume hidden-shift hardness, a private oracle, or a source-independent hard puzzle. Related capsules, retained source coins, native VK/message and arbitrary QPT auxiliary inputs must be inside the final security argument. Source authentication, complete independent OR grounds, R316 coverage-only correction, R225 slot-global/activation scope, malicious setup and deadline/network obligations are unchanged. No qualifying result or ordinary PR comment.
