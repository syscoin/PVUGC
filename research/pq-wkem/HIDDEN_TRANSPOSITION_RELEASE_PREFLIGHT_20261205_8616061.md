# Hash-obfuscated transposition network — source entry preflight

2026-12-05. NONQUALIFYING. No original-source release construction or QPT security theorem.

## Provenance and preselection

Read actual syscoin/PVUGC PR #1 metadata: open/draft/unmerged; same-repository branch research/pq-wkem-validation-20260918; start 86160619e72c53ef438084940e2fb3481e9e4edd. Read recent substantive comments through R225, actual head commit filename and exact-head WITNESS_LIFT_SELECTOR_PREFLIGHT_20261205_bd6ab22.md (blob 13ab5199f496c74edf188559e756e74276bc4ade). Also read exact predecessor notes TWIN_TREE_FSS_SUPPORT_PREFLIGHT_20261205_e118b8b.md at bd6ab22859616f53383eb37809fbadc15e9580a2 and SPECIAL_SOUNDNESS_TRANSCRIPT_RELEASE_PREFLIGHT_20261205_4cbb29c.md at e118b8bf4baaa01a20f4703ea1a1ec9b3f40e218. Scoped commit searches for "fiber invariant", "claw completion", "hardcore fiber", "collision class", "hidden transposition", "point obfuscation", "first hidden point", "obfuscated permutation" returned no matches; not an exhaustive archive search or a novelty claim. New note path returned 404 at start; PR head rechecked before the write. No external literature/web, other-repo access, new Core facts or consensus testing.

Missing operation: serialized classical-PPT Build(x_W,S) before future qualifying ORIGINAL witnesses, public Open(C,w)=S for every such witness, SAME precommitted safe native capability. Here S can be the exact bytes or a fixed-size key for authenticated encryption of those bytes. R_x is the complete original bounded verifier with all three independently sufficient OR grounds and actual source admission, relevance, depths and scope. Preserve R316 correction and R225 endpoint choice. No new source credential, online evaluator, hidden server, independent puzzle or target-prefix challenge.

Selected mathematical change: use **point-obfuscated permutations**, each with a publicly executable hidden transposition and domain-separated hash-locked directions, rather than independently selectable wire labels, low-degree private coefficients, paired prefix tree support or two statement selectors. Try to transport a single secret through a polynomial-size composition of permutations, with a whole ORIGINAL witness selecting its trajectory. This removes the independent-occurrence label API exploited in R289 and avoids R327 interpolation; the crucial preflight is whether an arbitrary original witness can enter the hidden portion of the network before knowing any of its endpoints. Merely specifying such an entry map is not an advance.

## Candidate A: actual serialized hash-only hidden swap

Let a,b be distinct lambda-bit strings. With fresh public context c and domain-separated hash functions D and P of lambda-bit output, build a two-direction swap record:

    d_a = D(c,a)
    d_b = D(c,b)
    q_a = b XOR P(c,a)
    q_b = a XOR P(c,b).

All four values are public. SwapEval(z) computes D(c,z). If equal to d_a, obtain y=q_a XOR P(c,z) and require D(c,y)=d_b; if equal to d_b, symmetrically recover y=q_b XOR P(c,z) and require D(c,y)=d_a. Otherwise return z. Specify unambiguous encoding and reject ambiguous d_a=d_b at Build. On the two intended endpoints, this gives a genuine transposition; away from them it acts as identity unless hash digest aliases occur. No exact permutation claim over the entire finite domain when D is not injective. The reciprocal direction can also be checked against z. Correctness at the known endpoints is an elementary XOR identity, not a security theorem.

This is a real PPT point-function mechanism: a holder of either endpoint can recover the other; Build knows both. The actual original challenge witnesses are not these endpoints. Do not assume hardness of the whole network from this restricted case, and do not confuse a holder of a uniformly sampled hash preimage with a holder of an arbitrary original certificate.

Use a list T_1,...,T_L of these records, and a polynomial sequence of public, efficiently invertible maps U_i(w,z) on lambda-bit strings, where w is the complete canonical original witness and U_i may evaluate the original verification circuit as part of the map. Open starts at known z_0 and iterates

    v_i = U_i(w,z_(i-1))
    z_i = SwapEval_i(v_i).

An intended construction would make z_L equal to a fixed DEM key k for every accepting w; the plaintext is authenticated under k. The secret enters only through swap endpoints in this candidate. All code, maps, records and public starting states are visible. For a first attempt choose the U_i and z_0 before independent uniform endpoint pairs, sample all pairs and designate the final destination b_L=k (uniform independently chosen). Encrypt S under k. This is serialized PPT, not a secret evaluator.

### Exact completeness check

For a fixed original accepting w, independent of the sampled endpoints, compute its no-swap trajectory by applying only U_i. Until the first actual intended endpoint hit, the real trajectory is the same as that no-swap trajectory (ignore digest aliases, or condition on no aliases along the evaluated points). The no-swap trajectory is independent of the endpoint pairs under the specified generation order. For each of L records, its two distinct uniform endpoints contain the corresponding predetermined v_i with probability 2/2^lambda. Union bound: probability of ever hitting any intended endpoint is at most 2L/2^lambda. Without a hit, the final state is independent of uniform k, so probability it equals k is 2^-lambda. Thus this construction fails completeness even for a single fixed valid original witness, except with probability at most (2L+1)/2^lambda plus the probability of a digest alias on the no-swap path. These are elementary sampling bounds for the stated distribution; no adaptive/random-oracle/QPT bound for arbitrary generated public maps is inferred. A concrete SHA collision bound is not proved. Taking L exponential or choosing endpoints as a function of a known qualifying witness violates the desired setup. This is not a parameter search.

## Repair B: shared endpoint chain and witness conjugation

Remove the independent endpoint premise. Build samples hidden nodes e_1,...,e_L and k=e_(L+1), and creates correlated transpositions T_i on (e_i,e_(i+1)). Pick a public starting state z. This makes the whole path after the first entry deterministic: from e_1 apply all records in order to recover k. No independent garbled wire labels are required, and it no longer has the previous independent-hit bound at every hop. It also handles a common final key rather than a witness-specific hash. That is the explicit mathematical change to the first proposal.

The remaining entry e_1 must be available to EVERY actual qualifying w. Try to use a public witness-indexed conjugation of the network. For a public hash-derived permutation P_w, define

    OpenPath(w,z) = T_L(...T_1(P_w(z))...).

If P_w(z)=e_1, this recovers k; one could additionally invert P_w after a conjugation if the final representation requires it. Using a public Feistel construction for P_w gives a legitimate permutation on fixed-length bitstrings, not a secret evaluation primitive. Its public keys can depend on x and on w. For fixed w and a uniformly sampled e_1 independent of P_w, the entry equation is true with probability 2^-lambda. For completeness Build needs correlation

    P_w(z) = e_1   for EVERY w with R_x(w)=1,

or a different entry into a correlated network that yields the same k. Public permutations on their own give no such correlation.

Try choosing e_1 as a deterministic public function of x, including any public source commitment or public baseline digest. This establishes a common entry value without knowing a witness, but a malicious party evaluates T_1(e_1), then T_2,... directly, bypassing the source verification completely. Security fails on FALSE as well as hard-TRUE. Publishing a canonical entry and hiding the rest of the chain is therefore not a repair. Introducing one public entry for each of the three source grounds also has the same direct bypass, because any one entry suffices. Adding a check of R_x before the call to T_1 does not constrain an attacker who has the four values in each swap record.

Try instead a public P_w that routes to e_1 only when R_x(w)=1, without writing e_1 as a literal. If P_w contains a public constant e_1, the bypass persists. If the only public information about e_1 is its hash commitment and encrypted neighbors, computing e_1 from arbitrary original w is precisely a source-dependent opening problem. A public P_w that actually computes the entry without exposing it through a dummy input or explicit constants would be a potentially useful mathematical change, but no such P_w is given by public Feistel rounds, a hash commitment to e_1, or a witness-controlled branch on a public verifier. Build has no qualifying source witness from which to select the entry. No hidden/ideal implementation is counted.

One might try a second hidden-entry network in front of the first. In the explicit swap-record family, a path entering the second network must still have its FIRST hidden-point hit somewhere in the concatenation. Chaining can transport a known secret endpoint but does not construct a source-derived entry. If that first endpoint is a public constant, its outgoing edge is accessible to anyone. If its value is unknown, a public pre-hit computation correlated with the commitment and original witness is still needed. This first-hit statement is a direct property of the explicit evaluator, not a general impossibility result for all point obfuscation or source-specific WE.

## Simulator and next missing equation

For repair B the actual public view contains commitments and encrypted reciprocal endpoints of a correlated chain; they cannot be replaced by independently sampled unrelated records while preserving public evaluation at a real entry. Given any exposed endpoint, the evaluator can test neighbor commitments and follow the rest of the chain. For public e_1 a straight-line distinguisher recovers k and decrypts S, without an original certificate; this requires no query log, rewinding or hash/native break. For an unknown e_1, the independent sampling construction fails correctness, and no correlation generator for a witness-dependent public entry map was built. Therefore no joint simulator exists for the *claimed security of the exposed-entry variant*, and no simulator/security claim is made for the unconstructed correlated-entry variant. In particular, a hypothetical QROM point-function proof would not prove full original-source security.

A next candidate must give a concrete generator of hidden entries and a public routing evaluator with the required joint distribution, not merely add hidden points or permute the network. It must ensure every qualifying original witness traverses to the same precommitted native capability, and arbitrary QPT full-public recovery/accepted native forgery yields an actual original certificate or independently justified break. Related capsules, retained source coins, native VK/message correlation, malicious setup, graph binding and safe endpoint policy remain necessary. This note provides no such generator, no implementation of the complete original verifier, no signature, and no proof of full public security. Do not turn the point mechanism into an independent hash puzzle, target-prefix pad or substitute evidence.

Analytical preflight only; no checker, synthetic fixtures, consensus tests or agents executed. No ordinary PR progress comment. Preserve R316 corrected coverage scope, R225 and existing regressions.
