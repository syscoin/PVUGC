# Paired-seed branching release, whole-certificate DPF adaptation — 2026-12-11

NONQUALIFYING construction/repair preflight. No practical ORIGINAL release or joint QPT theorem. Actual syscoin/PVUGC PR #1 open, draft, unmerged; branch research/pq-wkem-validation-20260918, start 9a94649d0d2848c685d2580524dc09786b345569. Read metadata, recent substantive discussion through R225, exact head SOURCE_SPLIT_CUT_MASKS_20261211_23eb47d.md (blob 8ce4755ab34d0ffc0f9071b8f4df8320a22bc6e4), exact predecessor SOURCE_FIXED_INPUT_GENERATOR_20261211_4877e2c.md, SOURCE_CYCLE_TRANSPORT_20261211_36af7f9.md and SOURCE_TRANSCRIPT_SWITCH_20261211_5d3bf3e.md at their respective commits. No whole PR diff, external research, other repository, new Core claim, actual source execution, native signature generation, agents or executable checker. Static construction and simulator preflight.

## Selection

The missing operation is a compact classical Build before future qualifying ORIGINAL certificates exist, producing two correlated public evaluations whose joint terminal state yields one fixed secret K, and hence the same frozen native cancellation capability, for every accepted full certificate. Try a paired-seed distributed-point-function-style tree rather than another private-coefficient evaluator, projected key or individual input-wire garbling. The mathematical change is to use *joint differences of pseudorandom seed expansions*, with a shared correction applied on exactly one side of the pair, following the complete ordered input bitstring. An entire prefix state, not independent semantic wire labels, determines the two seeds. The design does not supply independent coordinate keys that can simply be spliced as in R289. Test the correction consistency and joint public view before implementing; never use the security of a single FSS key as the security of two public keys.

## 1. Candidate algebra

Let V_x(w) be the unchanged bounded deterministic original verifier, including the three independently sufficient grounds, relevant claim/source/anchor/maturity/work/deadline/reset checks, and complete certificate parsing. Pad witnesses to a public polynomial n bits with a canonical length encoding. Sample uniform K in {0,1}^lambda and set E = sigma_cancel XOR H_pad(ctx,K), with output length equal to the frozen capability length. Use an independently typed hash expansion G(i,b,s) in {0,1}^lambda, and two independently sampled root seeds u_0,v_0. This is an ideal-random-function preflight when probabilistic claims are made, not an assumption that SHA is programmable or has proven related-input security.

For a prefix p of length i, both public evaluators carry one seed each, u_p,v_p. Set raw children a_{p,b}=G(i,b,u_p), d_{p,b}=G(i,b,v_p). While the pair is active, use one correction c at the next branch:

    u_{pb} = a_{p,b}
    v_{pb} = d_{p,b} XOR c_{p,b}

This is the fixed-control simplification of a paired-seed correction tree: the two controls differ, so exactly one seed receives the correction. For an inactive pair with equal seeds, applying identical corrections to both sides preserves equality. Including control bits and permuting the side that receives the correction does not change the XOR of an active pair:

    D_{pb} = u_{pb} XOR v_{pb} = a_{p,b} XOR d_{p,b} XOR c_{p,b}.

The intended terminal difference is K for V_x(w)=1 and zero for V_x(w)=0. Choosing K uniformly nonzero is harmless; it makes the two cases disjoint. Honest Open consumes w bit by bit, evaluates both public keys on the same exact prefix, and uses D_w in the pad hash; there is no separate raw K recovery routine intended. If the terminal invariant held it would give the same K for every qualifying w, without requiring the individual terminal seeds or witness to agree. Public NativeVerify can detect malformed outputs but is not the intended release gate.

The ordinary point-function correction generation can enforce any prescribed child difference at a single known active node by choosing c_{p,b}=a_{p,b} XOR d_{p,b} XOR D_{pb}. At inactive nodes where both seeds coincide, identical expansion keeps them equal. For a single target leaf, a builder knowing that leaf can program the path and collapse the opposite branches. That is not our case: no target original certificate is available at Build and every accepted certificate must work. We do not claim any single-point FSS security here; both seed evaluations and all public corrections are exposed.

## 2. Try shared level/state corrections without revealing K

First candidate serialization uses one public pair of corrections per level, with the terminal correction selected by the verifier's public accept bit. More generally allow a shared correction per publicly computed verifier-state class and branch, as long as the classes and corrections have polynomial representation. For two active prefixes p,q receiving the same correction c and requiring the same next difference D, correctness forces the exact identity

    G(i,b,u_p) XOR G(i,b,v_p) = G(i,b,u_q) XOR G(i,b,v_q).

The correction cancels in the comparison. With four distinct fixed seed inputs, independent of the fresh expansion outputs in this domain, the two raw XORs are independent uniform lambda-bit values; equality has probability 2^-lambda. With exactly one seed shared and the other two distinct, the same bound holds. If the unordered seed pairs coincide the condition holds automatically, but that is a genuine state coalescence, not an independent PRG expansion argument. These statements are conditional on distinct, previously unqueried inputs; they are not a global bound on a setup that jointly chooses correlated seeds after arbitrary oracle queries.

For the actual paired-seed design, a shared terminal correction for all accepting witnesses needs precisely this raw-difference equality for the accepted full-prefix states reaching it. We cannot replace it with independent output distributions. A point-function-style single active path proof does not supply the invariant when arbitrarily many accepting paths remain active. Simply classifying prefixes by whether an accepting extension exists is also not an implementable preprocessing strategy: the full original relation is the criterion, and if a public exact extendibility indicator were present in a polynomial capsule, a greedy n-step traversal would find a qualifying witness whenever one exists. This is a consequence of that indicator, not a general lower bound on public evaluation.

Try assigning a common unordered seed pair to all prefixes in a class, so raw differences agree. If distinct prefixes have the same future accepting suffixes, such state merging may be semantically valid. But sharing based solely on a projected state is not justified: all future source consistency obligations have to be retained, including binding to already read source evidence. If the same live pair is exposed after a reachable prefix and the public correction selector accepts a supplied class identifier not authenticated by that prefix, the caller can transfer the pair to another class and synthesize a transition sequence unrelated to a single qualifying ORIGINAL trace. This is precisely the earlier projection/splice issue, so the unauthenticated class-selector variant is rejected before implementation. The proposal does not assume a compact exact equivalence partition of the actual verifier's residual source obligations or a secret state-transition evaluator.

## 3. Repair via terminal control only

Perhaps no shared seed-difference correlation is needed if the control bits themselves record V_x(w). Grant, for this attempt only, that the public evaluation correctly computes parity t0 XOR t1 = V_x(w) using the full certificate. Let the final XOR be

    Y_w = H_out(ctx,u_w) XOR H_out(ctx,v_w) XOR ((t0 XOR t1) * Delta),

where multiplication by the bit means select Delta or zero. The correction Delta is a public fixed string. If u_w=v_w at rejecting leaves, Y_w=0 there. At every accepting leaf, however, correctness still requires

    H_out(ctx,u_w) XOR H_out(ctx,v_w) = K XOR Delta.

Thus moving the source test into the control bit does not eliminate the hidden common-gap equation. Setting equal seeds also on accepting leaves gives Y_w=Delta and hence K=Delta, a direct public FALSE bypass in any instance using this choice (an attacker can use the raw public correction rather than evaluating the control bit). Setting Delta=0 instead requires the terminal seeds to carry a nonpublic but fixed hash gap at every accepted leaf. No such seed-generation algorithm or joint simulator is supplied by ordinary independent hash expansion.

One further exact repair is to give a path-dependent correction Delta(w)=K XOR H_out(ctx,u_w) XOR H_out(ctx,v_w) for each accepting leaf, and independent random data in rejecting positions. A full explicit table can be generated by enumerating and testing all bitstrings, but is exponential, and publishing an unconditioned fixed correction for a hidden K would lose the original source gate. Giving a public succinct program for Delta(w) with secret K or invoking an ideal constrained PRF is not the requested serialized algorithm. The projected-prefix-key route is rejected by the exact-head split-cut note: being able to obtain a projected key is not possession of the actual complete trace. No larger tree/table fixture built.

## 4. Joint-view and next equation

For the actual compact candidate there is not yet a joint distribution with both correctness and a FALSE simulator. In particular, ordinary single-key DPF indistinguishability cannot be used after exposing both keys and correction words. Their correlation is the entire output mechanism. An independently sampled correction destroys the terminal same-K invariant; a publicly exposed K (including the equal-seed terminal-control repair) is distinguishable by exact recovery of the payload. Even if a nontrivial shared-seed construction could enforce the invariant, it would need arbitrary hard-TRUE recovery and accepted-native-forgery reductions using the adversary's actual public quantum interface, not a volunteered path/state representation. A valid trace yielding the expected terminal difference is not such a reduction.

A genuine next candidate would have to give actual hash-only joint seed generation and correction evaluation on full original prefixes, with neither public unauthenticated class selection nor path enumeration. The required equation is a fixed nonpublic terminal hash gap K XOR Delta at *all* accepted leaves, coupled to no such recoverable gap at unauthorized states, with the full published pair of keys, native checking data and other capsule artifacts jointly simulatable in the FALSE case. An assumption that a paired-seed generator already achieves this on an arbitrary original verifier is merely another name for the missing release. The present construction preflight does not supply it. Do not run further independent-PRG fixture sweeps or try another output hash length for this variant.

No changes to source relation or deployment assumptions. R316 is coverage-only, R225 native endpoint scope remains. Malicious setup/DA, all required pre-signature contributions, auxiliary input and retained source coins, sibling capsules, selective openings and same-message forgery remain unproved. No ordinary PR comment or notification.

Preservation: unique path checked absent (404), actual PR head re-read unchanged immediately before nonoverwriting contents-create. The available contents action does not accept an expected-head argument; no overwrite/forced update. Verify returned commit and exact content readback separately, and parent only if the connector exposes it.
