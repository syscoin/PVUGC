# One-way namespace garbling with lazy gate translation (2026-12-03 UTC)

NONQUALIFYING construction preflight. No secure source encoder, native signature or QPT recovery theorem. No fixtures or parameter sweep.

Provenance: actual PR #1 start/rechecked head 1532f89e938dd73153d2f7345e405d25ac6cab77, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read PR metadata, last four substantive comments (including R225), exact head commit file list and SPECIAL_SOUNDNESS_TRANSCRIPT_CORRECTION_PREFLIGHT_20261202.md, blob a50a019e04c12c6482aa12c2a6c810fc8767e9be. Scoped commit searches for puncturable, rerandomization, namespace, transport returned no hits; this is not a historical novelty claim. Destination absent at rechecked head (404). No web, Core reads, full PR diff, or new source-consensus assertions.

## Selection and proposed mathematical change

Missing operation: a witness-free classical PPT Build_inc(x,S) with serialized public Open_inc(C,w) giving the same setup-selected safe native cancellation capability S for EVERY qualifying ORIGINAL witness. The closest attack is R289: labels obtained from incompatible input assignments can be spliced in one garbling. Instead of changing coefficients or using shared additive masks, consider a one-way namespace change tied to the complete canonical original witness. Each evaluation would have its own labels L^z_{i,b}=H_N(ctx,z,i,L_{i,b}), with z=H_Z(ctx,w). Hash collision resistance would bind honest namespace generation to the entire witness. The design is intended to remove even forward/backward label switching without an exponential garbling per witness. To make Build polynomial, attempt *lazy* translation of gate rows, using only the labels of the row the evaluator is actually traversing. Do not assume an inaccessible secret evaluator.

The following is a preflight of that specific proposed repair. Its derivation uses independent domain-separated ideal hashes for exposition; no claim of concrete SHA or a QROM security theorem.

## 1. Explicit base capsule and lazy translated row

Grant a bounded Boolean circuit V for the COMPLETE original challenge relation (three sufficient OR branches, with all original source/claim/window binding). This is a diagnostic grant, not a source implementation. Assign independent lambda-bit base labels L_{i,0}, L_{i,1} to each wire i. For gate g with input wires a,b and output c, choose the usual four row ciphertexts (row identification can be public in this diagnostic):

  T_g[u,v] = L_{c,g(u,v)} XOR H_G(ctx,g,L_{a,u},L_{b,v}).

The output-1 base label masks S:

  D = S XOR ExpandHash(ctx,L_out,1,|S|),

where L_out,1 denotes the one label for logical output 1, not a bit appended to the hash. Encodings are length-delimited and distinguish all domains. The usual secret input-label delivery is unavailable because witnesses are future and unknown at Build.

Try instead to derive a namespace at Open and rewrap a selected row at evaluation time. Given base input labels X,Y for that row, compute

  Z = T_g[u,v] XOR H_G(ctx,g,X,Y)
  X' = H_N(ctx,z,a,X)
  Y' = H_N(ctx,z,b,Y)
  Z' = H_N(ctx,z,c,Z)
  T'_g[z,u,v] = Z' XOR H'_G(ctx,z,g,X',Y').

These equations are actual classical PPT operations and do not predict raw future hashes at setup. They also give the exact namespace-correct row for an honest traversal. In particular, the base capsule size is independent of the number of possible namespace values. The question is whether delivery of X,Y and the final common output release can be made safe.

## 2. Forward-only transport does not provide consistency

This lazy rewrapper requires the original usable base input labels. Consider any ordinary independent input-label delivery strategy A_i(w_i) that supplies the corresponding base label without testing the complete original witness. The serialized public program allows both values on every free input wire: invoke A_i(0) and A_i(1). If delivery is defined on full candidate w but unconditionally provides the per-bit labels on each candidate (even rejected candidates), the same conclusion follows by choosing two candidates that differ at i. If an implementation uses fewer candidate inputs, only the actual obtainable label set is covered by this argument.

One-way transport does NOT require the attacker to invert H_N or find two complete witnesses with the same H_Z. Collect the base labels FIRST; then select a single arbitrary z and apply the public forward translation to all those labels. Every locally available pair now has a translated gate row in the same namespace. The reachable output label set in this namespace contains the forward image of the reachable output label set in the base garbling. This follows by induction on the circuit topological order, using the explicit lazy row equation above. Cross-wire input consistency has not been restored. In the diagnostic case of unrestricted bit-label delivery, the one-input contradictory relation x AND NOT x has no accepting assignment, but the NOT output obtained with x=0 and the direct x=1 label feed an accepting AND row. All these computations may use one chosen z. This example is a static diagnostic, not a real source or tested fixture.

More directly, the attacker has all the base row inputs needed in that induction, so it can omit translation entirely and recover the base output-1 label. D then opens. The attack requires no inversion, collision, invalid native signature, computational hash break, or extraction of internal attacker state. It is classical, hence not repaired by a quantum-hard hash assumption.

The explicit proposed change was noninvertible full-witness namespace labels plus lazy row rewrapping. It avoids the need to generate future translated ciphertexts in Build, but it leaves the closest recorded splice available through the base interface. Therefore reject it before implementation under the anti-spinning rule. This does NOT assert a general attack on an atomic original-source-dependent input encoder that actually prevents base-label accumulation.

## 3. Repair preflight: namespace-only evaluation, no base labels

Remove base labels entirely from the evaluator's view. A correct evaluator receives only X',Y' for each row. Then it cannot perform the first line of the lazy translation. The required replacement is a public gate-row transformation B such that, for each namespace z derived from a qualifying witness and each reached row,

  B(C,z,g,X',Y') =
      H_N(ctx,z,c,L_{c,g(u,v)})

where X',Y' are the corresponding namespace input labels and C was built before w. It must not expose an interface that lets arbitrary candidates manufacture compatible labels or use inconsistent rows in one namespace. The equation is NOT solved by reusing T_g and H'_G. It calls for a new serialized transformation; independent random-function outputs at hidden base-label inputs are not an implementation of B. One could formally define B using the hidden base labels and an ideal secret evaluator, but that is excluded and does not solve the missing operation.

A second issue survives even if B is granted: D uses L_out,1, whereas the honest evaluator obtains H_N(ctx,z,out,L_out,1). A reverse conversion would need to recover the *same* L_out,1 from every accepting namespace. Publishing the base label exposes S. Masking S separately under each translated output label would require a witness-independent public common-key combiner or an unbounded table. Thus B alone is not a construction even with perfect namespace separation.

The next candidate must solve both equations together. A possible design target is a gate family with **namespace-private input/transition labels and a namespace-independent final accepting label**, where transport is defined on accepting paths but no public map of unrestricted base labels exists. The boundary gate must itself be cryptographic, not an honest-code check of z=H_Z(ctx,w). The input operation must be implemented using original evidence, and a joint simulator must handle all maliciously chosen namespaces, correlated labels, repeated calls and sibling capsules. This design target is NOT a primitive assumption or a proposed solution. Do not spend another run evaluating more hashes or different transport bases if base labels remain publicly obtainable.

## 4. Scope and handoff

This preflight is a different candidate from the preceding same-commitment special-soundness raw-transcript correction. It uses no fresh unknown transcript-hash prediction for honest lazy row creation; it fails at label delivery and shared-output conversion instead. No new restricted impossibility theorem claimed. No tests executed; the algebra and attack are static. Do not count this note or any publication as progress toward the qualifying release gate.

The original three OR grounds, authentic claim-prefix/LC coverage, contextual AuxPoW and exact cumulative BTC work, complete finite burn refutation and applicability/relevance conditions remain unchanged. R316 is only stale-reference coverage; no LC defect inferred. No new claims on #609. R225 endpoint choice (slot-global veto or actually activation-bound native message), one-honest N-of-N setup/erasure, malicious setup correctness before irreversible funding, DA and timely admissible inclusion remain mandatory. Same-message native forgery, arbitrary QPT hard-TRUE/FALSE recovery, and full-public auxiliary/sibling-capsule simulation remain open. No online issuer, source credential substitution, group/lattice assumption, or source verifier placed on Bitcoin.
