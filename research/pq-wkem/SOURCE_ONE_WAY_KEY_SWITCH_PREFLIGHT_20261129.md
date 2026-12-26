# One-way key-switch transport along actual source edges — 2026-11-29 UTC

Nonqualifying static construction/repair attempt; no practical original WKEM.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start SHA 9dd0d33391ac05516a4971e1e5ab2743c55928c5. Read actual PR metadata, recent substantive comments through R225, head commit metadata and exact-version SOURCE_AUTHENTICATED_MPC_PREPROCESSING_PREFLIGHT_20261129.md (a40e1802b09ee5c9bea792d2f87c22bd448bce26), SOURCE_SESSION_REFRESH_PREFLIGHT_20261129.md, SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md, SOURCE_AUTHENTICATED_CUT_TRANSPORT_PREFLIGHT_20261129.md and R327 blob ab7602bfc54403bf68294034557206f62d69a5dc. Rechecked the unchanged head and this new path absent (404). No external web/literature, other repository, new Core claims, agents, code execution or native signatures. Static equations only.

Missing operation: generate one native cancellation capability at Build, and allow every qualified future ORIGINAL certificate to recover it without the sender. Unlike a fixed authenticated cut (which can expose the same cut on unrelated honest openings), attempt to *transport* an encrypted fixed capability through a variable-length chain of actual authenticated source transitions. Unlike R289's stable per-bit labels, use one-way prefix-dependent state and rewrap the same payload rather than normalize locally derived labels to stable seeds. Unlike R327, do not publish an additive private-coefficient evaluator of an arbitrary source trace. The preflight tests whether an ordinary symmetric hash ratchet admits offline public key switching, with a separate terminal extraction from actual evidence. If not, reject rather than implement more fixtures.

Keep V(x,w) the full bounded original verifier, including all three OR grounds and exact claim/source binding, relevance, authenticated ancestry, maturity, anchors/window and deadline/reset. A transition e is the canonical encoded next part of an actual verification trace, including source data and the relevant verifier state; this notation is not a claim that the three source grounds reduce to a single simple header chain. A prefix commitment h_i is computed from all preceding e values, not an independently selectable local gate index. No new consensus rule, new registry, source oracle or retained source secret is assumed.

## 1. Desired rewrap invariant and non-invertible state

Use lambda-bit independent random K and p_0. Let B be the exact frozen sigma_cancel XOR a domain-separated hash stream under K. Let E_0=K XOR p_0. Build publishes B, E_0, public parameters and a commitment to p_0 if needed; it erases its secret state. For each allowed transition e_i in context ctx, with public prefix h_i, try

    p_(i+1) = H("ratchet",ctx,i,h_i,e_i,p_i)
    E_(i+1) = K XOR p_(i+1).

The intended serialized Open uses a public key-switch algorithm Switch(E_i,public_aux_i,e_i) to compute E_(i+1), WITHOUT seeing p_i, p_(i+1), or K. At an accepting terminal state it must obtain p_m from the actual original witness and decrypt E_m. All paths should preserve the same K, but they need not have identical states or terminal masks. This differs from asking independently derived witness pads to coincide. The remaining design needs (A) a noninteractive encrypted ratchet transition, (B) terminal mask delivery specific to full actual source evidence, and a simulator jointly maintaining both correlations. Public recomputation of source trace validity is not B.

First try a two-rail hash switch. Compute F_i=H("ratchet",ctx,i,h_i,e_i,E_i) publicly; define the exact correction needed:

    Delta_i = K XOR H("ratchet",ctx,i,h_i,e_i,p_i) XOR F_i
    E_(i+1) = F_i XOR Delta_i.

For a fixed fresh transition domain, condition on K,p_i,E_i and earlier source data. When K is nonzero, p_i != E_i, so the two ratchet inputs differ. If neither was previously queried in the ideal independent random-oracle diagnostic, their values are independent uniform lambda-bit strings. Publishing F_i and a public hash commitment to p_i does not generate the missing Delta_i. Computing it honestly requires access to the ratchet output at p_i, or a correlated oracle/program. A single fixed correction calibrated for one e_i does not satisfy the equation for distinct future e_i whose two oracle inputs are fresh and disjoint. The required correction for the second such transition is uniform given the first in this restricted diagnostic. This is precisely the already-recorded independent-stream mismatch, so do not perform a larger fixture or claim a general oracle separation. This calculation is conditional on the stated fresh-query experiment; actual source choices may be correlated or adaptive.

A correct standard symmetric rekey token would be

    tau_i = p_i XOR p_(i+1)
    E_(i+1) = E_i XOR tau_i.

Build could generate this token if it knew the future edge and the current secret mask. Here neither a future edge nor its prefix-dependent state is generally known at setup. Publishing a private-key evaluator for tau_i is not a hash-only serialized construction. No ordinary Merkle proof supplies this difference of privately keyed hash outputs.

## 2. Public rekey special case and the exact terminal obligation

Consider a genuinely publicly evaluatable version that does not require hidden keyed hashing. Let the actual evidence supply e_i, compute a public transition word t_i=H("edge",ctx,i,h_i,e_i), and update

    E_(i+1)=E_i XOR t_i
    p_(i+1)=p_i XOR t_i.

This IS a complete compact public key switch, with invariant E_i XOR p_i=K on every trace, including rejecting traces. Let T(w)=XOR_i t_i for a canonical full trace. Then

    E_m=E_0 XOR T(w)
    p_m=p_0 XOR T(w).

If a terminal mask delivery algorithm D(C,w) is available for every qualifying witness and returns p_m, define D_0(C,w)=D(C,w) XOR T(w). This returns p_0 for every qualifying witness. Conversely any algorithm delivering p_0 to every qualifying witness gives D. Thus for this specific public key-switch version, the entire missing source-release operation is already present in the terminal mask delivery; the switch contributes no enforcement. This is a direct algebraic equivalence, not a rank/representation restriction on the attacker.

If a proposed D returns a public digest of the terminal source history (e.g. h_m) instead, equality to p_0 XOR T(w) is an independent random hidden-mask requirement and not a property of authentic ancestry. If p_0 is chosen from a fixed existing root's actual opening, the authenticated-cut preflight already shows why unrelated openings can recover it. If p_0 is made public to initialize the public switch, E_0 XOR p_0 gives K immediately. Reject these variants without testing. Applying VerifyOriginal as a final software conditional does not hide any of these raw calculations.

The same equivalence holds if p_i is transported via any explicitly public invertible state map whose inverse is computable from the trace, even if the map is not XOR-linear: a correctly delivered terminal mask can be inverted to the setup mask. This statement does NOT rule out a cryptographically secure terminal-delivery algorithm; it shows why a public reversible transport alone is not that algorithm. Conversely the one-way ratchet in section 1 was intended to avoid this equivalence, but its encrypted public switch remains unconstructed. Exposing internal masks to obtain the switch lets a caller unwrap the corresponding E_i, even before it has a completed original challenge.

## 3. Attempt to use source evidence as the actual rekey token

For a real header/link or authenticated Merkle transition, suppose a public source relation gives y=H(z) and the evidence supplies z. Test using z (or a hash of its canonical typed bytes and ctx) as the rekey token. This enables a public transition E'=E XOR H("source-rekey",ctx,z). It is precisely the public invertible case above, even if z is genuinely unavailable until new mining occurs. Its correctness as a rewrap is independent of whether z proves any actual source assertion. The terminal pad must still contain the setup mask. For a nonlinear rekey p'=H("ratchet",ctx,z,p), knowledge of z is not knowledge of the hidden p; one cannot evaluate the two-rail correction merely from y,z. The publicly checkable equation H(z)=y does not give an equation relating the fresh secret-input hash to H("ratchet",ctx,z,E). No actual certificate is claimed to reveal such a keyed-hash correlation.

In particular, all-witness coverage cannot be justified by preselecting one future branch or one future block's z. The independently sufficient greater-BTC-work and Syscoin-inconsistency grounds can have different authentic future histories. The full finite burn refutation also has to be supported; a path opening alone is not historical absence. Do not substitute a separate puzzle, a hidden miner coin, or a designated future witness. There is no new source or deployment finding here.

## 4. Joint simulation and handoff

A simulator drawing independent hidden ratchet masks and public E_i must preserve E_i XOR p_i=K along a whole real opening. A simulator that independently draws a correction for a new e_i will not maintain the honest equation except by chance in the fresh-domain diagnostic. A simulator that grants a private evaluator computing tau_i omits precisely the public serialization being tested. In the public invertible special case, D_0 is the original common hidden setup-mask recovery operation and requires its own full-public proof, not a one-wayness theorem about the edge hashes. Neither case gives FALSE or hard-TRUE security, native forgery reduction, arbitrary QPT extraction, malicious setup correctness or correlated sibling-capsule security. No inference from concrete SHA to a programmed QROM is made.

The actionable target for a different key-transport continuation is a non-invertible public encrypted-state transform that transfers the same hidden K without exposing intermediate unwrapping masks, with terminal mask derivation from the unchanged full ORIGINAL certificate, and a joint simulator. Ordinary symmetric key switching is not that transform. Do not repeat public-XOR/reversible rekeys, calibrated independent hash corrections, fixed-cut root secrets, or hidden keyed-ratchet oracle experiments. No practical original Build/Open obtained. R225 slot-global vs activation-specific binding remains independent; R316 remains a coverage regression only. No qualifying missing advance or ordinary PR comment.
