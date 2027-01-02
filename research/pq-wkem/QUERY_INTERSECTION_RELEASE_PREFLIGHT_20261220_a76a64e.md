# Whole-source query-intersection release: offline point-menu preflight

2026-12-20. Research-only construction/repair iteration; not a qualifying release advance. Actual PR #1 starting SHA a76a64e139e191ec06bcb1c04d6f27a61332f3eb, syscoin/PVUGC, branch research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments including R153/R176/R177/R225, head commit filename and exact head note NONLINEAR_SHARE_FRAME_PREFLIGHT_20261220_47b516f.md (blob 5f59201c48057cf55e73584064bcefb4e694fdef), ROOT_BOUND_SHARE_CYCLE_PREFLIGHT_20261220_e8b14d3.md, DUAL_WITNESS_INVARIANT_RELEASE_PREFLIGHT_20261220_0f8c992.md, FRESH_GARBLER_OUTPUT_TRANSFER_PREFLIGHT_20261220_cfbec2e.md, PREFIX_FRONTIER_RELEASE_PREFLIGHT_20261220_f629001.md, PUBLIC_ACCEPT_ENCODING_SIMULATION_PREFLIGHT_20261220_e0308fa.md and COMMITTED_TRANSCRIPT_SWITCH_PREFLIGHT_20261220_27528b4.md at the actual starting SHA. New note path returned NOT_FOUND/404, then PR metadata still showed the starting head. The first discussion read used the advertised repository_full_name argument and failed schema validation; the corrected repo_full_name read succeeded. No external research, web, agents, new Core claims or executed checker. This is an analytic pre-implementation selection check, not a test pass. No ordinary PR comment.

## Selection before implementation

Exact missing operation: enable a holder of ANY complete original certificate to derive a secret hash input known to offline Build, without giving an attacker who lacks a qualifying certificate any such input. Use the unchanged full bounded relation R_x, all three independently sufficient OR branches, complete source authenticity and relevance, work, burn/tag-fault typing, LC depth, deadline, and claim/native bindings.

Change relative to the preceding nonlinear local-share frames: abandon decomposition into shares, public decoders of individual frames, additive constraints and local PRF corrections. Try a single intersection of private Build hash-query points and a full-witness-dependent point list. Each successful point opens the entire same cancellation pad; there are no intermediate wire labels or locally satisfying shares to splice. The points need not themselves be certificates, certificate prefixes or even reveal witness bits. Build need not find or enumerate accepted original witnesses. The proposal is to discover a compact pair of point generators exploiting this freedom. Check feasibility of the offline point-menu architecture before implementing a compiler.

## Exact serialization being tested

Generate public parameters U (including x, context, exact native VK/message, capsule identifier and allowed claim/source commitments) before private point-generation randomness. Assume these public parameters do not depend on that private randomness. Choose K uniformly at random and compute

    C0 = sigma_cancel XOR Expand(K, ctx).

For the initial candidate, a point generator A(U;r) makes a list P of at most m polynomial-length canonical strings, with fresh r. It needs no source certificate or native secret key. We allow it to evaluate the actual hash function and use public source commitments. The intended dual point generator B(U,w;s) uses one complete original certificate w and fresh independent randomness s to output a list Q of at most q points. Both m and q are polynomial; the points need not be accepted witnesses, or recognizable as such without w. In the first candidate B uses U, not the subsequently generated point table.

The literal published table T has one entry for every p in P:

    (H_tag(ctx,p), K XOR H_mask(ctx,p)).

Use injective domain-separated encodings and lambda-bit mask outputs. Open forms Q from the full w, matches tags against T and tries the corresponding unmasking, then uses the actual native message and VK to identify success (or a separate committed key check if specified). For an exact point match p, unmasking returns K and then the byte-exact frozen sigma_cancel. An honest source check can precede this algorithm, but cannot be part of the adversarial security argument. Tag collisions can be handled by trying all matching entries; they do not defeat the following attack. The point-generation correctness target is Pr[P intersects Q] >= 1-epsilon for EVERY qualifying original w; correctness based instead on collision with a different point and corresponding different masks would be a different design. No efficient actual source-specific A,B realizing this property are assumed or claimed.

This gives concrete capsule syntax and conditional algorithms without an opaque decoder, local labels, or an independent puzzle. The exact missing original-source equation is the private point intersection, which must also remain unavailable to a party without any original certificate. Test those two requirements jointly.

## Preflight: independent rerunning of the point generator

This is distinct from the rejected compact prefix frontier, since A is not required to classify or find witnesses. Nevertheless, there is an explicit classical public attack for this candidate whenever completeness holds.

Fix public U and the actual hash function H. For analysis fix a qualifying w and the opener coins s (so Q is fixed). The source certificate may depend on U and H, but not the private point-generation randomness for this check. Equivalently on an ensemble of eligible hard-TRUE source statements choose a qualifying w independently of r conditional on U,H. The attacker never receives w or s and never constructs Q.

Draw P,P' independently with A(U;r),A(U;r'). Define a deterministic selector L(P,Q) to be the first element of P intersect Q in a canonical order, or bottom if empty. Let p=Pr[L(P,Q) != bottom | U,H,Q]. For each z in Q write a_z=Pr[L(P,Q)=z | U,H,Q]. Then sum_z a_z=p. Since the two lists are independently sampled given U,H,Q, the event that both selectors output the same non-bottom point has probability sum_z a_z^2 >= p^2/q, by Cauchy-Schwarz. This event implies P intersect P' is nonempty, whether or not either list is enumerating original witnesses. If Q is empty p=0 and the bound is interpreted as zero. Averaging over the fixed source, hash function, U and opener randomness, Jensen gives

    Pr[P intersects P'] >= E[p^2]/q >= (1-epsilon)^2/q.

The algorithm for the actual attacker is simply:
1. Read actual U,T,C0 and the native VK/message.
2. Independently rerun the honest A(U;r') using its own coins. Keep the generated plaintext point list P'. This is public code, not an ability to rerun Build with its actual private native signing key.
3. For each p' in P', compute its tag and mask, try matching table entries, and unmask the payload. Run the native verifier and output an accepted cancellation if found.

On the intersection event at least one trial recovers the exact K and exact frozen signature. If the first accepted trial is an alternative valid signature, it is still an accepted native cancellation, also expressly within the security goal. With an exact key/byte commitment as part of the design, the exact output can be selected instead. Native correctness is understood; add its failure probability if needed. No uniqueness/EUF claim for same-message alterations is required. The attack succeeds with inverse-polynomial probability on the hard-TRUE ensemble where completeness was required. It makes polynomial classical hash calls, hence is in QPT. No quantum extraction, query logs, supplied representations, planted preimage, or primitive break. This is not a FALSE-instance attack derived from TRUE-only correctness. Hard-TRUE failure suffices to reject this proposed architecture.

The proof is for the stated conditional independence and publicly resampleable generator A. It holds for a fixed concrete hash function as well as conditional on a sampled random oracle (only classical queries are needed by the attack); it is NOT a theorem about arbitrary oracle-based WKEM or concrete SHA security. Point generation can even use the independent uniformly sampled K as extra randomness if rerunning samples that randomness with its honest distribution and all U dependencies are unchanged. No claim for points whose conditional distribution depends on an actual hidden setup secret that cannot be sampled given U. An arbitrary source-dependent statement whose validity itself depends on the private point table is also outside this analysis.

## Repair attempt: capsule-selected point generation

Remove the requirement that B ignore T, but first try a compact capsule-selected menu: let j=Select(U,T) choose one of L polynomially many modes (for example, a chosen hash-table entry index or public challenge from a short challenge space). Open computes Q_j=B_j(U,w;s_j). Mode-specific lists may be entirely different, nonlinear and depend on the whole source. The choice of j can depend arbitrarily on the real P. This is a genuine adaptive change to the initial candidate, rather than the identical independence premise applied to the chosen list.

Couple independent opener coins for all modes before the choice. Define the analysis-only set Q_star as the union of all L lists. Conditional on U,H,w and these coins, Q_star is independent of P, of size at most Lq. Whenever the honest chosen mode intersects P, Q_star intersects P. Thus completeness transfers to the union and the preceding selector calculation applies with Lq. The very same public attack, which never constructs Q_star, never guesses j, and has no w, has success at least (1-epsilon)^2/(Lq). A polynomial number of salt variants, table-row choices or publicly enumerated challenges does not repair the intersection architecture, even if the actual choice depends on the hidden point table. A public salt chosen independently before A can simply be included in U; a salt chosen after A from an exponentially large domain cannot be treated that way.

Reject the polynomial-menu repair before implementation. The bound does not apply to an exponentially large implicitly represented family of genuinely table-adaptive point maps or a non-resampleable correlated setup. For those directions, the required constructive step is:

    Q = B(U,T,w;s), with P intersect Q nonempty for every qualifying w,

while no independently resampled P' or other unauthorized computation can find a real point, and with all of T and source/native auxiliary correlations included in a QPT simulator. Here the actual serialized table must drive a source-dependent point derivation rather than merely select from a polynomial menu. Merely deriving candidate points by an independent hash of T and w does not establish that they equal Build points; requiring w to solve a new independent preimage puzzle changes the relation. No such correlated B or independent noncircular joint security argument is supplied by this attempt. Do not implement larger menus, sweep hash lengths or present an ideal intersection interface as a solution.

## Disposition

A single global point intersection would remove the local-share splicing surface if it could be realized, but this natural offline serialization and its polynomial adaptive-menu repair fail even on hard-TRUE instances. The remaining target is an actual correlated, capsule-adaptive point-generation mechanism or a fundamentally different release architecture. No point-list source compiler, original native cancellation capsule or QPT recovery reduction was produced. No generic impossibility conclusion. All original OR grounds, R316 corrected LC coverage, R225 slot/activation scope, malicious setup, useful correctness, multi-capsule and full-public obligations remain unchanged. No qualifying advance; no ordinary PR comment.
