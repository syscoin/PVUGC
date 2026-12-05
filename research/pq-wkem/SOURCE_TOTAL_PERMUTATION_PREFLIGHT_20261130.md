# Total-state reversible source release — 2026-11-30

Nonqualifying analytic construction/repair preflight. Not a practical WKEM, a source-rule change, or a deployment recommendation.

## Continuity and selection

Actual start 5defe08080584af0263bfa4ef0fce192aa45b28b, syscoin/PVUGC PR #1, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata and recent substantive discussion (including R225), exact start commit metadata, SOURCE_SEPARATOR_JOIN_PREFLIGHT_20261130.md (blob c204099fdf40035c399feb83c91020bc9b551762), SOURCE_CIRCUIT_PAIR_POLARITY_PREFLIGHT_20261130.md, and SOURCE_FIXED_TRANSCRIPT_RELEASE_PREFLIGHT_20261130.md, all at the start ref. Destination was absent (404 NOT_FOUND). No external literature, Core source claim, other repository access, agents, native test, or executable experiment. A first exact file-read invocation used the wrong argument name and failed schema validation; the correct repository_full_name read succeeded. No tests are claimed.

Missing operation: classical-PPT Build_inc(x_W,sigma_cancel) before future evidence, and public Open_inc(C,w)=sigma_cancel for EVERY complete original qualifying witness (any of the three independent OR grounds). Full-public FALSE/hard-TRUE recovery and native forgery security remain required. Let V_x(w) be the complete original bounded Boolean verifier, not a replacement relation. Use a diagnostic independent lambda-bit K, not an entropy assumption about a native signature. R225 endpoint scope and R316 correction remain unchanged.

Mathematical change intended to avoid R289 occurrence-label mixing and the immediately preceding exact-separator exponential table: represent the entire correlated input/state as a single reversible permutation of bitstrings, and randomize the COMPLETE transition functions, not local transferable labels or merely individual wire polarities. Crucially require the *total* exposed permutation, including arbitrary dirty workspace states, to be identity on FALSE. Only composed transitions, never separate frame keys, would be serialized. This is a different design question from changing a coefficient basis or an independent-label hash pad. The exact ideal distribution and the attempted serialization are examined together below. The known reversible-frame attack on concatenated public descriptions is a regression, not an implementation direction; reject it before coding.

## 1. Total-state correctness is necessary

A tempting reversible verifier implements C, which preserves the raw input w and computes a flag t=V_x(w) into initially zero workspace. Let z be a lambda-bit output register untouched by C. Let J_K XOR K into z when t=1. A conventional compute/copy/uncompute construction is

    U_K = C^{-1} o J_K o C.

On honest clean input this can release K on every accepted w. But that is not the required public functionality: even if x is FALSE, J_K is nonidentity on arbitrary states when K!=0. Since C is a permutation, its conjugate U_K is nonidentity too. Indeed, select ANY internal state y with t=1 and z=0; the public C^{-1} gives a starting state C^{-1}(y). Evaluating the composed public transitions on that state and reading the change in z reveals K. C can be the ordinary publicly compiled reversible verifier, and its inverse is obtained by reversing its reversible gates. This does not require a witness, oracle query log, or native forgery. A wrapper that checks the initial workspace before calling public transitions cannot prevent the adversary invoking those transitions directly.

The precise attempted repair is to require the total map

    F_K(w,a,z) = (w,a,z XOR (K * [a=0 AND V_x(w)=1])),

where a comprises ALL separately exposed workspace bits, and the product denotes conditional XOR of the entire K. F_K is its own inverse on the entire domain. It is exactly identity for FALSE, not merely identity on a distinguished clean slice. On TRUE it releases K from every accepted w by input (w,0,0). There is no canonical-witness assumption. This function has a polynomial-size ordinary classical Boolean circuit (and inverse circuit, since self-inverse); this does NOT assert an ancillary-workspace-free efficient reversible gate decomposition.

A simple conjugation of an unconditional flag-controlled J_K cannot implement this repair for all x. For K!=0, J_K moves every state with t=1, so its conjugate has the same positive number of moved states. On FALSE F_K moves none. On TRUE the number of moved states depends on the actual count of accepting raw inputs and the clean-workspace restriction. Conjugation preserves moved-state count. Consequently a classical public clean-input compute/copy/uncompute circuit must not be treated as an implementation of F_K on arbitrary inputs. A purported hidden intermediate API must address every exposed state, not just honest Open.

## 2. Exact joint ideal-frame distribution

Let the complete state have m bits, N=2^m, with m including the witness and z registers. Suppose G_1,...,G_L are permutations on the complete state whose ordered composition is F_K. This premise can be met trivially as an ordinary function description with G_1=identity and G_2=F_K; no efficient hidden decomposition is assumed. Use L>=2. Set P_0=P_L=identity and choose P_1,...,P_{L-1} independently uniformly from the full symmetric group on N states. Publish ONLY

    T_i = P_i o G_i o P_{i-1}^{-1}

as actual complete transition tables; do not publish P_i or the input-specific trace. This defines a finite executable Build/Open in the exponential-table model. Build samples K, constructs T_i and masks sigma_cancel by domain-separated hash expansion of K and the fully bound claim/context. Open composes the T_i on (w,0,0), reads K from z and unmasks. A valid witness for any original OR branch yields the same K.

For fixed G_i, the mapping from (P_1,...,P_{L-1}) to (T_1,...,T_{L-1}) is bijective: solve P_i=T_i o P_{i-1} o G_i^{-1} recursively. Hence the first L-1 composed transitions are independent uniform permutations and the last is exactly

    T_L = F_K o (T_{L-1} o ... o T_1)^{-1}.

This is a joint distribution identity, not independent marginal hiding. On FALSE F_K is identity, so the entire transition-table distribution is independent of K, even for a receiver with arbitrary table access. In contrast, the uncorrected dirty-state map U_K is nonidentity and the ideal-frame distribution would still expose its composite; randomizing frames alone cannot fix Section 1. On hard-TRUE, the composite permits evaluation on every raw input, and the honest release is conditioned on V_x; an actual arbitrary QPT extraction argument, including hash/native/auxiliary correlations, would still be needed. In particular this distribution identity does not make literal F_K circuit descriptions private.

The joint identity holds with a fixed statement and independent fresh uniform frames; it is not a multi-capsule or malicious-setup proof. A mask of a native signature is not a KEM experiment by itself. The ideal description is not offered as a hidden/ideal SourceOpen or as a construction in the demanded model.

## 3. Attempted compact serialization

The exact full-domain frames would avoid explicit enumeration of consistent separator assignments *if* the resulting T_i could be serialized by small public evaluation circuits without exposing the factors. Unfortunately the preceding joint distribution demands uniform T_1,...,T_{L-1}. Even a single T_1 is uniform over N! permutations.

A bounded-fanin Boolean circuit of s gates on m inputs with m outputs has a description using O((s+m) log(s+m)) bits (gate type, predecessor indices, and output indices). A fixed public hash oracle, with polynomially bounded total input/output wiring charged to description size, does not change this counting argument: condition on that fixed oracle. The fraction of uniform permutations expressible by such circuits is at most

    2^{O((s+m) log(s+m))} / N!.

For N=2^m, log2(N!) >= (N/2) log2(N/2), by retaining the largest N/2 factors. Thus polynomial-in-m circuit descriptions cannot represent the exact ideal distribution except with vanishing fraction. In our intended asymptotics m includes lambda, so polynomial-in-lambda descriptions cannot make this uniform construction PPT. Even storing one whole random transition costs Theta(N*m) bits. This is an exact-model counting obstruction, not a lower bound on every computationally pseudorandom or source-specific circuit representation.

Consider the repair replacing P_i with hash-based keyed Feistel permutations of polynomial description size, evaluating both directions classically. Even granting suitable post-quantum PRP oracle security, there are two different experiments:

* Publish T_i as the explicit composition of its two Feistel frame programs and G_i. Then all embedded frame keys and the middle gate/program descriptions are public. For the direct F_K gate the literal K is a circuit constant, so the capsule reveals it without an original witness. This is the known public reversible-frame regression; do not implement that variant. PRP oracle security does not cover disclosure of keys or arbitrary full descriptions.
* Publish a differently synthesized circuit for the same composed function, containing no parseable frame programs. That would require a concrete source-aware compiler and a proof of its full-public description distribution. Ordinary hash-based Feistel evaluation, local Boolean synthesis, or changing gate polarities does not supply this proof. The ideal permutation-table bijection is not a proof about the public circuit representations of keyed frames. One cannot count the frame seeds as hidden while publishing an evaluator that simply contains them.

The exact missing equation for this direction is a *concrete* classical-PPT SerializeComposition(x,frame_keys,G_i)->T_i^pub that yields correct total transition functions but does not disclose the factors or K, together with a joint simulation of the actual serialized programs (not a PRP oracle simulator) and hard-TRUE recovery reduction. This is not a request to assume such a compiler. No independent hash-based implementation found; merely supplying a secret Feistel evaluator is not a repair. The count obstruction does not exclude structured nonuniform transition families; a real such family would need a different joint proof. No code fixtures, wider permutation tests, or further known-frame variants warranted.

## 4. Handoff

The exact all-state F_K formulation removes the dirty-workspace counterexample *as a semantic specification*, but does not implement its hidden polynomial public representation. The independent full-domain randomization supplies an exact joint distribution only at exponential cost. Stop this branch at preflight; neither is the missing original-source release advance. The next candidate must give actual serialized classical-PPT Build/Open with the complete original V_x and a joint full-public reduction, not oracle-only access to F_K, ordinary verifier correctness, hidden frames, another local frame/basis sweep, or a larger exponential table.

No change to the actual three source grounds, source authentication/relevance/maturity, R316 correction, R225 endpoint, one-honest N-of-N setup boundary, native capability binding, malicious setup, sibling capsules, or full-public QPT obligations. No Core read or deployment claim. No user notification or ordinary PR progress comment.
