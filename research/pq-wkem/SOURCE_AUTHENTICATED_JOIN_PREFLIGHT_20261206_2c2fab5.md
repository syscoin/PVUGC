# Authenticated semantic-join transducer — source-release construction preflight, 2026-12-06

NONQUALIFYING. Static repair attempt, not a new secure WKEM, a generic impossibility result or a source verifier implementation.

## Provenance and selection

Read actual syscoin/PVUGC PR #1: open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 2c2fab59b3c5e43d5724162067b3b5dbc110c107. Read the exact head note SOURCE_FSS_COUPLED_TREE_PREFLIGHT_20261206_347c0f6.md, blob caea4302b8da94b6a249ba076707652875ade883, and SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md at the same ref, plus relevant substantive R225/R177/R176/R153 discussion. Scoped commit searches for "randomized reduction", "intersection" and "content-addressed" gave no hits; not evidence of novelty. No external literature, web, full PR diff or new Core-source assertions. Rechecked actual head and new path absent (404).

Missing operation: witness-free serialized classical-PPT Build_inc(x,S), followed by public Open_inc(C,w)=S for EVERY original qualifying certificate, with the same frozen native capability S and security of the entire public capsule and native context. Three independent original challenge grounds remain intact.

Selection before implementation: rather than prevent every splice with independent labels, permit semantic splicing at genuinely identical authenticated verifier states. A concatenation of two accepted transition sequences at the identical COMPLETE contextual state is itself an accepted transition sequence; no requirement that all its pieces were originally acquired together. This changes the mathematical invariant relative to R289's incompatible-occurrence splice. Try a content-addressed, hash-only capability transducer on this graph, indexed by actual authenticated source objects and their verifier contexts, not by free local truth-table choices. The intended protection is possession of cryptographic transition state, not merely verification of a certificate in honest code. The candidate is tested symbolically below BEFORE spending resources on any fixture or larger parameter. It is not an assumption that the transducer already exists.

## 1. Semantic join condition

Let Q be a bounded complete deterministic verification state: it includes the fixed capsule/claim context, phase/branch, all state needed for the next source checks (including authenticated ancestors, comparison accumulators and maturity/relevance obligations where needed), and no implicit adversary-supplied "already verified" flags. Let V_x(q,e,q') be one valid transition on a canonical original evidence segment e, with full context checking. An accepting execution from fixed q0 to an accepting state encodes a qualifying original certificate. This is a schematic decomposition of the stipulated ORIGINAL relation, not a new description of deployed Core.

For any two valid paths A=(q0,...,q) and B=(q,...,qf) the join A||B is valid by the definition of V, since the state at the boundary is identical. If compressing q to an identifier I(q)=H("state",ctx,canonical(q)), different states with the same I require a collision; the transition inputs must still authenticate the full q. Merely using a source block hash as the join key does not prove this: distinct verification contexts can have the same source object but different obligations. Conversely, do not require the last tags to be different when authenticated incompatible histories are already established by the required policy. This is consistent with the R316 correction.

This invariant would make some splices harmless IF the obtainable cryptographic transition tokens actually came only from valid source transitions. It supplies no such tokens by itself. It also does not prove arbitrary recovery implies the attacker explicitly traversed a path. A proof limited to adversaries who supply a sequence of tokens is not the requested security argument.

## 2. A concrete token equation and witness-free generation failure

Try independently salted PRF labels L(q)=F_k("label",ctx,I(q)) with setup key k, length lambda. Build samples k, knows initial label L(q0), and publishes only initial state/label and a compact capsule. For each valid transition define its correction by

    T(q,e,q') = L(q') XOR H("transition",ctx,I(q),I(q'),enc(e),L(q)).

Public evaluation, if it had this correction, obtains L(q') from L(q) and the original evidence segment. A correction can be computed by Build for a known edge. Crucially the edge key includes the COMPLETE state and exact canonical e: it is not an independent truth-table label for a bit or occurrence. If the sole permitted way to obtain a new label were to traverse a genuine original edge, and a terminal unwrap were available only from an accepting label, then the semantic-join condition would remove the need to forbid splices between identical states. That conditional is not a proof of capability security.

The actual missing operation for future source objects is the public generation of T, without knowing k or materializing the future graph. It must work for every valid edge reachable by a future original witness. The source does not contain this fresh capsule-dependent PRF evaluation; its original authentication checks do not commit to fresh label values. An explicit table over full verifier states has exponential worst-case size. Publishing k makes all L(q) directly available, including terminal labels for arbitrary encodings. Publishing independent local T tables for the smaller syntactic gates rather than full states abandons the join invariant and returns to the R289 splice; reject that variant without tests. A public routine that returns an already publicly computable parent label only after an ordinary V check is not protection against arbitrary capsule readers.

Here is a precise simulator diagnostic, not an unconditional PRF impossibility. In the ideal classical random-function experiment, give an evaluator q,e,q', L(q), prior labels, and public C generated independently of the fresh random L(q') conditional on that view. Assume I(q') is a fresh distinct label address. Then L(q') is uniform independent of the view; every output T-hat computed from it (including any independent oracle calls) satisfies the displayed correction equation with probability exactly 2^(-lambda). For N predetermined fresh output addresses with no intervening revelations, the probability of satisfying all independent equations is 2^(-N*lambda). The one-edge statement is enough: ordinary independent-label simulation cannot establish correctness under these premises. A real capsule could carry correlations with L(q') and thus violate the independence premise; that is exactly the required new construction and simulator. No inference from this classical diagnostic to adaptive coherent QROM security or concrete SHA.

## 3. Repair attempt: define labels by the authentic source path itself

Avoid the unknown PRF correction by defining label state recursively, using a public initial seed u:

    L_0 = H("initial",ctx,u,q0)
    L_(i+1) = H("step",ctx,L_i,I(q_i),enc(e_i),I(q_(i+1))).

This is a fully specified hash-only path evaluator, with no secret token table. It makes every transition correction unnecessary, even on previously unknown source segments. Using complete path as part of q makes the recurrence unambiguous. It binds each intermediate label to the entire prefix rather than a freely selectable local label. But neither equality of independently reached terminal labels nor access to a common terminal capability follows. In fact the initial seed and recurrence also allow arbitrary nonvalid paths to be evaluated.

Try terminal wrapping: for accepted terminal path p, define Z(p)=H("terminal",ctx,L_p). The exact required mask is W_p=S XOR Z(p). If the capsule could supply W_p only for actual accepted p, public recovery of S would be immediate. A single fixed ciphertext W would require the same Z on every accepting path. For two distinct fresh terminal hash inputs in the independent classical random-oracle experiment, the probability of that equality is 2^(-lambda); using one common terminal address independent of the path instead lets the reader query it without source evidence. This is not an argument that all correlated constructions have independent terminal inputs. It rules out treating this specific path hashing as though it produced a common key.

Alternatively a public array of per-terminal W_p works if it enumerates the accepted paths before Build. That abandons the original witness-free PPT objective. A compressed function computing W_p on accepting paths is exactly the missing release correlation; knowing how to check V or how to compute L_p does not supply it. A fixed-root special case with all authenticated data and the entire accepting path known to Build can wrap a known path, but does not handle unknown future BTC/SYS histories, every witness, or source-coin-retention auxiliary input. It is not a substitute relation or solution for any of the three grounds.

Thus the repair moves the obstruction from unknown per-edge correction to unknown common terminal wrapping. Do not implement this uncorrected path evaluator as a WKEM or add tests to show it hashes a path.

## 4. Joint security and precise continuation

A real construction in this direction would need a compact hash-derived state update with BOTH properties:

    for every ORIGINAL accepted p: Unwrap(C, State(C,p)) = S
    for arbitrary joint readers of C: no S/accepted native forgery absent
        a qualifying ORIGINAL certificate or an independent justified QPT break.

The second statement is not implied by the join lemma. A possible repair must generate a genuine source-correlated terminal state invariant (or source-correlated edge corrections plus a terminal invariant) without witness enumeration, a retained source secret, a hidden evaluator or revealing a label for the terminal state merely by naming that state. It must jointly simulate all public state/edge/terminal material, checking keys, native VK/message, claim context, maliciously retained source coins and related capsule views. Independent random labels cannot be invoked while ignoring the fresh output correlations necessary for correctness. A proof restricting the adversary to authentic paths or to supplied query logs would be inadequate even if the path evaluator were correct.

No independent hash primitive giving that correlation was instantiated. This iteration therefore rejects the proposed transducer at its construction/simulator preflight; no implementation, executable tests, agents, new Core audit, parameter sweeps or efficiency work were invoked. No ordinary PR comment or qualifying notification. Do not repeat as a new per-state PRF basis, larger correction table, hash-chain variant, or verifier-only join theorem. Revisit only with an actual compact original-source-dependent correlation and simulator.

All original constraints unchanged: exact same safe native capability, all three independently sufficient OR grounds, strict contextual source authentication/relevance and actual LC coverage (R316 coverage-only), R225 explicit slot-global or genuinely activation-bound native message, every witness opens all contributions, one honest erased N-of-N distinct from the challenger, graph/capsule/DA correctness before funding, arbitrary full-public QPT FALSE/hard-TRUE recovery and native forgery including same-message alternatives, and offline hash-only foundation. No production/deployment assertions.
