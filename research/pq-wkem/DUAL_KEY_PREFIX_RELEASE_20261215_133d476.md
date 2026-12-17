# Dual-key whole-witness prefix release — 2026-12-15

NONQUALIFYING algebraic construction/repair attempt; no deployment or source-checking claim. Start PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 133d47698c966656d0cb4940c7103cbbd7be0a48. Read latest exact OR_TRANSCRIPT_CHALLENGE_TRANSFER_20261215_1ec81dd.md, blob ad708950437b2fbe343afe750f4d6cb648b4d918, current head commit metadata, recent substantive discussion through R225. Rechecked head unchanged, this exact new path returned contents 404. No external literature or web, no Core claims added.

## Selection

Missing operation: a polynomial-size joint sampler of two public evaluation keys whose XOR readout, on the entire canonical ORIGINAL certificate w, is the precommitted S exactly when R_x(w)=1, and whose joint serialized distribution hides S without qualifying evidence. This is a function-secret-sharing-inspired prefix construction, NOT a claim that ordinary one-key privacy implies security when both keys are public. The mathematical change relative to R289/R303 independent input/gate labels and the previous fixed-commitment proof attempt is to index all correlations by a *single complete input path*. No recombination of independent gate labels is needed by the honest algorithm. The proposed anti-splice mechanism is synchronized equality of both evaluator states on a rejecting prefix, after which equal public computations stay equal. Need to establish full-public security, not merely correctness of the XOR readout.

Retain unchanged R_x for the three original OR branches, canonical length-delimited encoding, claim/maturity/source authenticity and relevance. Pad to fixed polynomial length n with canonical padding checks inside R_x; multiple encodings must not become extra accepting inputs. This is a compiler-level candidate, not a new implementation of the source checker.

## Candidate and exact correction equations

Let S be a bitstring (the complete fixed native capability, not a fresh OTS label). Both public keys contain seeds s_0,s_1 and control bits t_0,t_1; initially t_0 XOR t_1=1. Let public hash-derived expansion G_d(s)=(g_d(s),b_d(s)) for branch d in {0,1}. At depth j, use public correction C_{j,d}=(c_{j,d},u_{j,d}). Evaluate each key along the SAME raw input bits:
 
    s'_i = g_d(s_i) XOR (t_i * c_{j,d})
    t'_i = b_d(s_i) XOR (t_i * u_{j,d})

Multiplication here means selection by one bit. Equal state pairs are absorbing, as both executions apply identical public functions. At the end the public readout is

    Y(w)=F(s_0(w)) XOR F(s_1(w)) XOR ((t_0(w) XOR t_1(w))*B),

where B is a setup-produced terminal correction and F is a domain-separated hash expansion (the zero output is the intended reject readout, not an accepted native signature). Correctness requires Y(w)=S for EVERY accepting original w. Requiring state equality on dead prefixes is a design choice of this candidate, not a requirement of all release schemes.

Define a live prefix p iff it has some accepting completion. Maintain control parity 1 on live prefixes; a dead extension pd must synchronize seeds and controls. Since t_0 XOR t_1=1 at its parent, its necessary corrections are

    c_{j,d}=g_d(s_0(p)) XOR g_d(s_1(p))
    u_{j,d}=b_d(s_0(p)) XOR b_d(s_1(p)).

For a live extension the necessary control correction is instead

    u_{j,d}=1 XOR b_d(s_0(p)) XOR b_d(s_1(p)).

A single shared correction at (j,d) must satisfy every one of these equations. At two different live parents p,q with dead d-extensions, equality of the two seed differences is mandatory. At a live and dead d-extension of different parents, the control differences must be opposite. These are exact feasibility constraints, independent of any proof of hash hardness. For four distinct fresh expansion inputs in an ideal classical random-function model, equality of two lambda-bit seed differences has probability 2^-lambda if the inputs are fixed independently of the corresponding outputs. Not a bound for adaptively selected seeds, shared inputs, concrete SHA, or QROM.

Terminal correctness on any accepting p,q also imposes

    F(s_0(p)) XOR F(s_1(p))
      = F(s_0(q)) XOR F(s_1(q)) = S XOR B.

A separately tailored public correction per complete accepting path is therefore not enough for PPT Build; it needs the original future paths before setup, and revealing such paths already releases original evidence. No implementation of exhaustive prefix tables, toy point functions, or ordinary one-key FSS is warranted. Those easier constructions do not satisfy the original task.

## Repair: synchronize differences instead of enumerating prefixes

Try to make the dead-edge equations compatible without the live-prefix table: represent live seed pairs as a public paired-seed encoding E(v,0),E(v,1), with v a path-dependent value, and design G so the difference on a rejecting edge depends only on a depth/edge class, not on v. At terminal depth require

    F(E(v,0)) XOR F(E(v,1)) = D

for every v of the accepting class, with B=S XOR D. This would make a single terminal correction sufficient even across disjoint original witnesses. It replaces a path table with global difference transport rather than another degree/basis variation of a secret coefficient evaluator.

But the readily implementable repair (public E and public total paired-difference law on arbitrary v) gives a direct full-key attack. Choose any v in the publicly specified accepting *class* (e.g. the checker output bit 1, plus an arbitrary base seed v), evaluate both encodings and F locally, recover D, and output S=B XOR D. No prefix, original certificate, source oracle, representation from an adversary, or splice is required. The law on synthetic inputs suffices; the real evaluator's honest code might refuse to produce E(v,1) on an invalid witness, but E is public and the attacker invokes it directly. This applies even with ideal random hash F if the asserted constant-difference property holds and the paired encodings are publicly constructible. The attack is deterministic, hence also QPT, not a collision or preimage attack. It does not assert that every hidden pairing scheme has that public construction.

Attempt to restrict the law to reachable live seeds only, and use a secret encoding E that only the setup can sample and that the two public evaluators transport jointly. Then the synthetic-pair attack no longer follows automatically. However, the actual missing operation is now a public transport algorithm preserving the hidden pairing *exactly on all original live prefixes*, synchronizing on dead edges, together with a joint simulator for the public roots, corrections, native VK/context, and terminal readout. The live predicate is an existential extension of the full authenticated checker, not an ordinary one-bit check known at setup. Granting it or a private per-prefix correction oracle to Build/Open violates the required PPT serialized interface. Merely generating independent roots with a PRG does not satisfy the displayed dead-edge and terminal equations; generating correlated roots via a trapdoor pairing without specifying public transport is not a construction. Allowing accepting-class D to vary with v replaces B by a publicly evaluable mask B(v) whose value must equal S XOR the paired readout on all qualifying witnesses. That is the original common-release equation again; a function description with hidden S is not a hash-only algorithm for it.

A related repair via shared correction indexed by a compact public verifier state has the same explicit constraints for each reused state/edge. If the state includes full witness prefixes it restores the unbounded table, not PPT Build. If state indexing instead uses only a supplied digest/work score or an output acceptance bit, a caller can invoke the correction readout on such a value without authenticating the source. This is why compact interval functions over a claimed hash-output order do not repair the raw-witness evaluator. The attack on digest-only gating is already recorded: do not implement another digest-pad fixture. No general lower bound on all succinct prefix encodings follows.

## Full-public and handoff

The two-key XOR output on an honest input is not a security reduction. In particular, single-share FSS simulation cannot be used twice independently: the joint keys include correlated control/seed correction material and their combination determines the terminal correction. A simulator receiving only x, native VK/message and source commitments must sample that joint distribution even with correlated auxiliaries and sibling capsules. The synthetic-pair attack on the public total-law repair succeeds regardless of that simulation, so reject before implementation. For a hidden-pair transport proposal the next required equation is a concrete hash-only joint sampler of public transitions with no live-prefix oracle, such that terminal pairing remains consistent for every original w, and a reduction from an arbitrary output of S or accepted same-message alternative native signature to original evidence or an independent hash/native break. No such sampler or reduction obtained. Do not spend additional iterations on larger prefix tables, control-bit widths, random seed sweeps, or ordinary single-key privacy.

No code or checker invoked; the bounded derivation above rejected the candidate before implementation under the selection rule. No QROM lift, no claim about actual SHA, no source qualification changes, no malicious setup/endpoint solution. R316 stale-reference correction and R225 slot-scope distinction unchanged. No ordinary PR comment. This note is a handoff, not a missing-advance result.
