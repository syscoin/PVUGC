# Witness-guided nonlinear inversion: locally certified lists versus global ambiguity

2026-12-30. Actual starting head 860e90dd5e36d7806bc1aa348726ad7bb4ac53d5, syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments (R153/R176/R177/R225), single head commit filename, exact RANGE_SELECTOR_SOURCE_LIFT_PREFLIGHT_20261230_d21dae2.md (blob bfe6556e70678c1e14efd86597a5710ca0923d5e), FSS_LATE_CANCELLATION_PREFLIGHT_20261229_73dbb54.md (deae84435448ff89494fa6aca45a1f6a6bd19ee0), OR_PROOF_NATIVE_WITNESS_SWITCH_PREFLIGHT_20261229_3d0cd1d.md and SESSION_REKEY_COUPLED_GATE_PREFLIGHT_20261229_8c3c19f.md. Destination absent (404) at starting ref and head reconfirmed immediately before write. No external web or new Core source facts. No claim of archive-wide novelty.

## Selection

The missing operation is a public inversion of a sender-generated, hash-only nonlinear constraint system using any qualifying original certificate as a decoding backdoor, recovering a *single* planted native-pad seed without revealing it to the public. Keep R(x,w) as the unchanged three-ground original admission predicate and ctx as the full claim/native context. The proposed mathematical change is that there are no reusable Boolean wire labels or hidden polynomial coefficients. Instead there is one fixed, randomly planted assignment of secret strings, with locally ambiguous nonlinear equations; a full original witness specifies a schedule and disambiguating choices for solving that assignment. Unlike the previous prefix FSS walk, the solver need not enumerate witness prefixes or have a prefix satisfiability test. It can solve variables in a witness-dependent order. This is a construction preflight, not a claim that the source provides the decoding backdoor.

## Concrete sender algorithm and inversion test

Choose n independent lambda-bit strings v_j, including a target v_t; disclose an initial subset I. A finite public rule hypergraph has rules e=(P_e,j,L_e) with ordered parent indices P_e and a polynomial-size candidate list of length L_e. For each rule choose one or several correct candidate indices and fill the other slots with decoy strings, independently of the source witness unless a genuine source-dependent sampler is constructed. Write z_e,k=v_j for correct slots and random lambda-bit values for decoys. Publish

    C_e,k = z_e,k XOR H("inverse-row",ctx,e,k,encode(v[P_e]))
    d_j = H("inverse-check",ctx,j,v_j)
    D = sigma_cancel XOR H_expand("native",ctx,v_t).

Use injective framing, separated hash domains, and explicit indices. The native endpoint binds ctx to the exact fixed message/VK. Build knows every v_j and can generate this public object without a source witness, once the hypergraph and correct slot sets are specified. Intended Open uses w to choose a sequence of rules and candidate indices, starting only with the disclosed values, checks a candidate against d_j, and adds it to its decoded set. At the end it unmasks D. The source must supply the successful choices from actual R evidence, not extra sender secrets.

Before trying any fixtures, test whether the decoder could be secure even if this choice oracle is granted to the honest witness holder. It cannot in this particular model. Use the following public algorithm instead of the intended Open:

    S := disclosed (index,value) pairs
    repeat until no additions:
        for e with all parents present and j not yet present:
            for k in 0,...,L_e-1:
                z := C_e,k XOR H("inverse-row",ctx,e,k,encode(S[P_e]))
                if H("inverse-check",ctx,j,z) == d_j:
                    S[j] := z; break
    if t in S: return D XOR H_expand("native",ctx,S[t])

Conditional on no second opening of any d_j during the executed algorithm, every newly inserted value is the corresponding planted v_j. By induction on any successful witness-guided schedule, its first variable is recoverable from I and is added by saturation; once every parent of its next rule is added, the correct candidate is in the public list and the check accepts. Thus the closure contains every variable obtainable by every successful schedule, including t. There are at most n successful additions and at most n+1 full passes through the rules. At most (n+1) sum_e L_e candidate evaluations and checks suffice, in addition to polynomial parsing, lookup, and native unmasking. Cycles in the graph do not matter provided the successful decoder has a finite schedule from I. The lists and the nonlinear equations can be arbitrary public polynomial-time candidate generators with polynomial output length; no linearity, random-oracle programming or special adversary representation is used.

The qualifier about no second openings is not a new assumption specific to this attack: if a different value passes d_j, then it is a distinct input with the same check hash as the planted input. For the honest sampled assignment and this concrete algorithm that is the ordinary binding event. The conclusion is a classical public recovery procedure on the same distribution wherever correctness is achieved by a schedule of this type. It does not need to find or volunteer an original witness. It does not prove that the underlying original relation is false, easy or defective. In hard-TRUE instances with independently hard certificate search the public recovery cannot be justified merely by the existence of an original witness. An honest-code source check on rule invocation is immaterial: the arithmetic, list generation and checks are all public. This is why a globally consistent fixed assignment, while eliminating the old independent-wire-label splice, is not enough if ambiguity can be resolved locally. Reject local hash checks as a mechanism for this candidate, without running larger instances.

## Repair: no local checking keys, only native endpoint verification

Try to prevent saturation by removing all d_j. Consider first a full-chain form in which I={0}, every step has two candidate rows, and only the final native endpoint has a public check. Build chooses v_0,...,v_m independently and nonempty sets A_i subset {0,1}. Set

    z_i,b = v_i if b in A_i, otherwise uniform independent decoy
    C_i,b = z_i,b XOR H("inverse-row",ctx,i,b,v_(i-1))
    D = sigma_cancel XOR H_expand("native",ctx,v_m).

Publish v_0, C and D, not the A_i. Intended Open computes b_i from the entire qualifying w and the public capsule; use the matching row on the current state. An accepting trace should reach v_m. This is a concrete classical sampler, not a private evaluator. Unlike the previous checked-list system it need not permit public greedy inversion: at a singleton A_i the two decrypted candidates at the correct preceding state are different except accidental decoy equality, and there is no d_i indicating which is right. Exponential branch exploration is not an admissible attack proof for a polynomial decoder. No claim that absence of d_i establishes security.

Exact state-by-state correctness (the design invariant in this candidate) requires b_i(w,C) in A_i for every qualifying original w. If both choices appear among valid witnesses at a step, both rows must carry v_i; anyone at the correct preceding state can then choose either. If A_i is singleton, *all* valid witnesses must select its hidden bit at that step. Making every A_i the full set trivially gives recovery to everyone. Choosing the A_i by a public deterministic computation from x and known parameters also gives public recovery by selecting the smallest member at each step. Choosing independent uniformly random singleton bits and using a selector that depends only on x and w, not on the correlated public capsule, gives at most 2^(-s) probability of exact state-by-state correctness for a fixed valid witness across s such singleton steps. This last calculation is over fresh independent setup bits and is not a theorem about adaptive capsule-dependent selectors. Accidental decoy equality can be excluded by resampling decoys unequal to v_i; none of the correctness implications need a random-oracle collision bound with this explicit sampling choice.

The proposed repair must instead jointly generate hidden correct indices and capsule-dependent selector data such that every original w (even with different source states) determines enough correct choices. The original-source operation is therefore an explicit sampler of those secret singleton choices correlated with a public decoder of the entire original certificate, without independently transmitting the chosen values or relying on local hash checks. The latest range-selector proposal had the same missing correlated decision lift for a different sampler: the independent range samples alone did not provide it. Here the row ciphertexts themselves are sender-correlated, but no algebraic identity links their hidden singleton choices to authenticated BTC/SYS evidence. Generating selectors by treating an original witness as a known setup seed is not available; letting different witnesses yield different planted states abandons the fixed-state invariant and would need a new joint state/terminal transport mechanism, with R289-style mixing explicitly addressed. No such sampler was obtained.

## Simulator and handoff

The local-certification variant is rejected by the actual public inversion algorithm, so there is no reason to build fixtures or claim its simulator. The final-check-only variant has a concrete sender-side sampler and a conditional honest-path invariant, but no source-dependent disambiguator. A candidate next step must make the following simultaneous, not sequentially assumed:

    (C,D) <- Build(x,ctx,sigma_cancel)
    Select(C,x,ctx,w,i) -> b_i in A_i  for every i and R(x,w)=1
    Decode(C,D,Select(...)) -> sigma_cancel

It must establish FALSE full-public hiding and hard-TRUE arbitrary unauthorized recovery/accepted native forgery reduction, with native VK/M, source coins, related capsules, selective openings and arbitrary coherent QPT queries in the same view. No access to the A_i or v_i from an ideal evaluator; the last native check is not an independent release assumption. The fixed-state design may not impose a canonical original witness or preexisting common secret: all valid original witnesses must work. Do not continue by adding more locally checkable candidates, larger nonlinear graphs, or more terminal checksum bits. A new mechanism for global ambiguity and source-dependent choice is needed.

Nonqualifying symbolic construction/repair iteration. No numerical checker or agent invoked; the local-certification model has a direct exact polynomial algorithm, and the no-local-check repair lacks the required source sampler before testing. No new source admission, native signature, QPT theorem, or original-source Build/Open. No change to R289/R303/R327 regressions, R316 maturity correction, R225 endpoint scope, the three independent grounds, malicious setup or network obligations. No ordinary PR comment.
