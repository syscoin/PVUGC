# Fixed-first-message challenge transfer — preflight, not a WKEM

2026-12-27 UTC. Actual starting PR #1 head f7ae5e0e3877739fd626bfcb649dbe9bd84373cf, open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read PR metadata, substantive discussion (R153, R176/R177, R225 among latest returned), head commit filename and exact ROW_PAIR_GAUGE_TRANSPORT_PREFLIGHT_20261227_c093dd5.md at head (blob 22a5b80a36a34ec9936341cc97975ad4ee970995). Targeted commit search "special soundness" returned no matches; this is not proof of novelty. New path checked absent (404 NOT_FOUND). No external research, Core source changes/claims, agents or tests.

## Selection: replace local label transport by a global fixed first message

Missing operation: an original certificate w for the complete bounded source relation R_x must unlock the SAME precommitted native cancellation capability from public bytes generated before w exists. No certificate of an easier relation is substituted. Rather than modify the previous invertible row-gauge carrier again, consider a hash-commitment-based proof-of-knowledge challenge-transfer carrier. Mathematical change: use one fixed, binding first message and an extraction from two accepting responses to different challenges, instead of local row/edge labels or relative coordinate transports. A response changing a committed view cannot be spliced at another occurrence without opening that same commitment. The earlier gauge-ratio and additive-evaluation attacks are not the selection obstacle here.

The following is a pre-implementation algebraic check of a proposed carrier and a repair. It grants unusually favorable proof interfaces to isolate the missing operation. No abstract proof interface is claimed to be a hash-only WKEM.

## Native branch and original branch

Use a hypothetical public-coin three-message proof for a native preimage relation N_y(s) = [H(dom||s)=y], where s is sampled uniformly and Build knows s. Mask frozen sigma_cancel with a domain-separated hash expansion of s, binding the entire claim context. Grant native special soundness: two accepting transcripts (a_N,b,z_N), (a_N,b',z_N') with identical first message and distinct challenge recover a preimage s'. Exact recovery of the sampled s additionally needs the appropriate binding/second-preimage argument; native signature forgery/security is a separate requirement. This is a generous analytic interface, not an instantiated concrete hash proof.

Let the other branch be a proof for R_x(w), the full original certificate. Grant even a public witness-independent first message a_R and an algorithm that with any valid w answers any chosen challenge c at this fixed first message. Ordinary committed-view proofs need not have this stronger property. Also grant honest-verifier simulation of a single branch transcript for a chosen challenge. These favorable interfaces do not themselves carry the secret from one branch to the other.

Try Build: choose one challenge b0 for the native branch; produce a genuine accepting native transcript (a_N,b0,z0). Choose or simulate a first message for the original branch. Publish both first messages, b0,z0, y, masked sigma_cancel, and the context. Try Open: use w to manufacture a second accepting proof with global challenge e1 different from the published proof's e0. Extract s by special soundness. For standard XOR-composed OR proofs, verification is

    c XOR b = e,
    V_R(x,a_R,c,z_R)=1,
    V_N(y,a_N,b,z_N)=1.

All fields may be included in the public transcript. For multiple challenge bits the equations apply over the bit-vector challenge group.

Completeness of a second OR transcript is not the needed completeness. For every e1, w can answer c1=e1 XOR b0 and reuse z0,b0 unchanged. If a first accepting original transcript was simulated at c0, special soundness of the *original* branch may extract an original witness from its two responses; there are not two native responses. Global special soundness of the OR relation is consistent with this outcome: the extracted witness satisfies R_x OR N_y, not necessarily N_y. Even an extractor that is granted both full transcripts cannot infer native branch challenge diversity from global challenge diversity. This is a deterministic challenge-allocation issue, not a classical-to-quantum lifting argument.

## Repair: force native challenge diversity without local label transport

Require that original subchallenge c be fixed to c0, and global challenge e1 differ from e0. Then b1=e1 XOR c0 differs from b0. A successful opening would now contain a valid native response at b1 for the exact a_N and would yield a native preimage by the granted special-soundness algorithm.

Can Build make this response accessible from a different valid original proof by a hash-only response correction? An explicit try is to publish D=z1 XOR F(ctx,c0,z_R), where z1 is the native response computed by Build for b1. Build knows z1 but does not know future z_R. Substituting the simulated original response z_sim gives a computable D, but the following equality is needed for every qualifying original w and its response z_R(w):

    F(ctx,c0,z_R(w)) = F(ctx,c0,z_sim).

If F uses only public challenge/message components, the original branch is not cryptographically required. If it hashes response bytes, the simulator's response is not a canonical response shared by all genuine witnesses; collision resistance does not supply the equality. If Build instead publishes z_sim or the simulated hash pad, the native response is public. If F is given a secret key, no public evaluation with original evidence is implemented. The exact needed missing operation is a public response translation generated without knowing any future original witness, yielding z1 only for genuine original proof responses, with a joint simulator. Hashing a Fiat-Shamir challenge derived from w or its proof does not produce a native response to that challenge. Repetition of the OR transcript does not change these conditions: each native branch needs a distinct accepting response under the same first message for this extraction route.

## Repair attempt with a shared committed MPC execution

Instead of composing independent proofs, use one committed execution of the circuit R_x(w) OR N_y(s), with Build using (dummy w,s). Could a prover with a later valid (w,dummy s) change the original branch of the computation while preserving the fixed first message and use newly opened views to recover s?

Check the ordinary explicit hash-commitment implementation, without positing an equivocal commitment: classical Build chooses additive input shares, local random tapes, executes the MPC circuit, and commits to each complete serialized party view v_i as h_i=H(dom||ctx||i||r_i||v_i), with random opening r_i. A challenge requests a designated subset of views and associated randomness. The first message is the vector of h_i. This is only a structural description of the candidate, not a claimed concrete MPC proof or QPT protocol theorem.

The candidate needs an alternate challenge whose newly opened views contain information sufficient to recover s. If a later prover uses a genuinely new input sharing for w (or changes any of the committed native-input shares), at least one full serialized view differs. For the same commitment vector, every newly presented view/opening must match the original committed preimage except on a hash collision; this follows immediately by comparing two distinct complete encoded openings for the same digest. In particular, changing original input shares while leaving already opened views intact does not grant an opening for an unchanged hidden digest: either it changes the hidden view, which now fails its binding commitment, or it preserves the entire hidden view, in which case the original challenge must somehow reconstruct that exact committed preimage. The same applies when the changed data are intermediate messages rather than initial shares. This observation does not assume the public adversary voluntarily exposes its internal state; it only checks honest Open completeness under the proposed explicit opening representation.

Omit commitments to the unopened views to permit later adaptation? Then distinct response transcripts may instantiate different hidden shares. They are no longer two openings of the same complete execution; a special-soundness argument recovering the originally committed native input from their union has lost the binding premise. Commit only to the native projections of views? Then the native projections that must be extracted remain bound to the original sampled native shares; new source witness shares do not compute the missing native projection. If verification ignores that projection, recovery cannot use it; if verification checks it, its preimage is again required. Neither choice implements the missing translation.

This repair changes the global execution object rather than adding independently keyed local labels; it fails the completeness preflight for a concrete public Open. No larger fixtures, repetition counts, challenge-size sweep or proof implementation warranted. Do not assume that special soundness of a proof of an OR predicate extracts a specific branch witness. Do not interpret the fixed-view binding check as ruling out other non-black-box source-dependent hash constructions.

## Handoff and obligations

Reject this candidate before implementation. A future challenge-transfer proposal must exhibit the actual public computation of a distinct native response for the SAME committed first message from any original certificate, without requiring the original committed secret-view preimage as an extra input. Alternatively establish a different extraction invariant that does not require such a response and is justified independently. Merely using knowledge soundness, a Fiat-Shamir proof, an OR proof, an ideal equivocal commitment or a simulated source transcript is insufficient. No full-public simulator, arbitrary QPT extraction or secure native release produced.

Original relation, all three independent OR challenge grounds, R316 maturity/coverage qualification, R225 explicit slot-global vs activation-bound native message, one-honest setup/erasure, DA and malicious capsule completeness, full-public auxiliary and sibling composition, native recovery/forgery and network obligations remain unchanged. No new source-code/activation claims. No ordinary PR comment or user notification. No disablement.

Preservation: unique create-only path, no overwrite. Connector commit metadata lacks parent/tree fields and contents create_file has no expected-head CAS; recheck actual PR head before create, verify bytes/blob and PR head afterwards, do not infer unavailable parent metadata.
