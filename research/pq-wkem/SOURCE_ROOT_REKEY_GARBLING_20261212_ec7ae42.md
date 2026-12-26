# Whole-source commitment scoped rekeying of garbled transitions — 2026-12-12

Nonqualifying analytical repair attempt. Actual PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start ec7ae4226cea3d45685a37aff7063be0444d46ed. Read actual PR metadata, recent substantive discussion through R225, exact head SOURCE_LATE_TARGET_DIFFERENTIAL_TREE_20261212_e8a6796.md (blob cddc11b97c3aa69060dfd20bcd9535c10ae3f845), predecessor SOURCE_TARGET_COLLISION_KEY_TRANSFER_20261212_d1ffd2d.md and SOURCE_FUZZY_PROOF_AGREEMENT_20261212_8d2b544.md. No web, other repository, whole PR diff, agents, new Core source assertions or native tests.

## Selection and exact missing operation

Instead of late target programming of an entire two-seed differential tree, try **late instantiation of a root-scoped garbled transition capsule**. An evidence holder commits to its entire canonical ORIGINAL certificate w using a hash root r (e.g. a length-bound Merkle tree). Every internal transition label should now belong to that root, not merely to a gate or wire. This is a mathematical change to the R289 label-mixing setting: cross-root keys should be nontranslatable, while within a root repeated reads must refer to the same committed bytes. Build must produce a single polynomial-size template before r is known. Instantiate(C,r) must be public, including all helper bytes. It must not recover unscoped labels. It must not depend on a hidden evaluator or secret source issuer. The exact missing operation is public key switching of hash-encrypted transition labels to a previously unknown root, with cryptographically enforced source membership in the same key path. This is not the previous public prefix existence oracle, not another low-degree coefficient construction, and not a claim that choosing a Merkle root by itself proves admission.

Let R_x(w) denote the unchanged bounded verifier of all three ORIGINAL grounds with their full authentication, work, claim relevance, LC depth, anchors/window and burn/fault typing. Grant this verifier abstractly for the construction attempt; it is not an implemented Bitcoin/Core verifier. ctx includes the complete claim and capsule context, native VK/message, source IDs and exact release scope. Root r commits to a canonical bounded w including its length; anyone can form r even for an invalid w, so r is not a certificate. Domain-separate and injectively encode all hash inputs. Use lambda-bit labels and expand via typed hashes to needed string lengths.

## Explicit transition template

Consider even a deterministic finite verifier transition graph with state indices v and typed edges e:v->u; labels L_v are independently sampled. This grants a graph of manageable size for this attempt, NOT a claim that such an explicit graph exists for the source verifier. A transition row is

  T_e = L_u XOR H(ctx,e,L_v).

Knowing L_v opens the row to L_u. With all rows public, this only enforces reachability in the graph that was actually garbled, not consistency of the inputs read on distinct edges. In particular a verifier using a read of the same witness position twice must not accept by choosing different values on those reads. If graph state explicitly records every fact needed to enforce that constraint then this particular graph splice is absent, but the general explicit graph may be exponential. Root-specific instantiation is intended to avoid this storage by cryptographically binding every read to the same r.

Desired per-root labels and rows:

  K_v(r) = Relabel(L_v,r,v)
  T_e(r) = K_u(r) XOR H(ctx,r,e,K_v(r)).

At a read edge, the honest evaluator also obtains the Merkle opening p for the requested position/value in r. The desired repair must make an opening part of the key path, not merely a check after T_e(r) has been decrypted. At the accepting state a row must yield the fixed payload:

  Z(r) = sigma_cancel XOR Expand(H(ctx,r,accept,K_accept(r))).

Honest Open commits to its real w, obtains root-scoped initial labels, follows only admissible transitions and reads, and unmasks Z(r). Every root of a qualifying original witness must yield the exact same sigma_cancel. The full-public simulator would need to produce template, instantiation behavior, checking keys, all public root transitions and terminal rows jointly without sigma_cancel in the hiding experiment, with native context and related capsules. Publishing all independent roots is neither allowed nor PPT.

## Attempt 1: public mask rekeying, rejected before implementation

For a public mask m_v(r)=H(ctx,v,r), set K_v(r)=L_v XOR m_v(r). With ordinary H on K_v(r), a root-free ciphertext T_e cannot be changed by simply XORing a target mask: the new hash pad generally differs. To make the row transform algebraically exact, use the adjusted pad H(ctx,e,K_v(r) XOR m_v(r)), and publish

  T_e(r) = T_e XOR m_u(r).

Then for every root and every edge decryption returns exactly K_u(r). This is an actual efficient public transformation equation, but it is **not** root binding: K_v(r) immediately gives L_v, and from L_v a holder can calculate K_v(r') for any r'. The same holds for any publicly invertible root relabeling with public inverse. If the root-free graph has paths locally reachable only under different input assignments, arbitrary public translations permit pooling those paths. As a minimal symbolic regression, a graph with two successive checks on the same input bit, first requiring zero and then requiring one, has no satisfying assignment; an evaluator can use an honest root of a zero assignment on the first edge, translate the resulting middle label to a root of a one assignment, and use the honest opening for the second edge. Neither root is globally accepting. This regression is a generic repeated-read relation, not a demonstrated admissible FALSE original Bitcoin/Syscoin instance. If a real graph already enforces equality in its state, the example does not apply; that graph has paid the state cost. An honest-code check of r or even valid individual Merkle openings does not stop the translation. Publishing the root-scoped terminal row in this mask variant with a correspondingly adjusted pad similarly allows the accept label to be transported across roots. The closest already-recorded occurrence/label-switching attack applies unchanged. Do not spend runs simulating larger instances of this variant.

## Attempt 2: one-way relabeling to repair the actual translation

Use a genuinely noninvertible relabeling

  K_v(r) = H_label(ctx,v,L_v,r).

In an independent typed random-function model, seeing K_v(r) does not supply the value at a distinct r' without knowledge of L_v or another way to evaluate that label. This is only a proposed anti-translation property of the marginal, not a full-public security theorem: actual T_e(r), repeated queries, sibling roots and original evidence may correlate the values. The concrete root-dependent ciphertext needed is now

  T_e(r) = H_label(ctx,u,L_u,r)
           XOR H_pad(ctx,r,e,H_label(ctx,v,L_v,r)).

This is a nonlinear change, not a public mask, and the old inverse translation is not available from the formula for K_v alone. But Build has to compile those two hidden-label hash evaluations into a public function of arbitrary late r. Publishing L_v or L_u enables direct root-free label computation. A public table would need entries for each admissible root and future occurrence. Publishing T_e from the original row supplies one masked L_u, not its independent root-indexed hash values. Even giving the correct predecessor K_v(r) to a public instantiator does not supply the unknown H_label(ctx,u,L_u,r).

For clarity, consider just one fresh root r, a hidden uniform target label L_u independent of L_v, and an auxiliary transcript consisting of polynomially many classical Build queries into the two fresh typed domains, plus the root-free row. Conditional on neither Build nor the instantiator querying the typed target-label input (ctx,u,L_u,r), the desired target hash at that input is fresh independent uniform in the random-function experiment. The instantiator may know the correct predecessor pad; supplying it only makes this a simpler requirement. The probability of guessing the fresh required target hash under that conditioning is 2^-lambda (the event is analyzed by lazy sampling with an algorithm whose transcript never requests that input). This is not a bound on the probability of hitting the input, not an arbitrary-QPT extraction proof, and not a claim for arbitrary non-black-box encodings. For instance, revealing L_u makes hitting it easy but also breaks the intended binding. It identifies the exact missing operation for this hash-only rekey recipe rather than treating an independently hidden label proof as a source-dependent simulation.

Likewise a late-root terminal mask requires the hidden accept label at a new r. Giving the instantiator a generic terminal normalizer for arbitrary r and arbitrary candidate accept state without binding that state to an original trace would simply return to the raw-gating problem. There is no public function instantiated here that produces T_e(r) or Z(r) with the required hidden label correlations. No concrete SHA theorem follows from the random-function calculation.

## Repair attempt: transport only between roots with the same consumed facts

One need not prohibit *all* cross-root transport. Let S_v be the set of witness coordinates whose values are still needed for future consistency at state v. A semantic transport from (r,v) to (r',v) is safe for repeated-read equality if the two assignments agree on S_v and state v retains all other history-dependent conditions. This proviso is important: equality on just a chosen subset is not sufficient for arbitrary source authentication or relevance. Define a scope

  a_v(w) = H_scope(ctx,v,canonical_projection(w,S_v)),

and bind the label to this scope rather than to the whole root. When a coordinate will never again be needed and all its other effects are captured by v, dropping it permits a genuine quotient; when reading a coordinate still in S_v, incompatible values must not have the same label except through a collision. Merkle proofs for two roots can establish equality of their projections but a publicly executable equality check does not restrict raw label transport.

Try to generate labels using H_label(ctx,v,L_v,a_v(w)). For a transition that removes a live coordinate, the target scope is a function of the remaining assignment; for an added coordinate it includes the new authenticated value. The required encrypted row has exactly the nonlinear rekey equation above with potentially different source and target scopes. Enumerating the possible assignments to S_v would give an explicit table for that part of the graph, but at least potentially 2^|S_v| different scopes at one state. This is a count of possible projections, not a proven lower bound on the original source compiler; source constraints can reduce the count. Compressing the table through a public mask reintroduces inverse translation. Using a GGM derivation for scopes gives descendants of an accessible prefix seed; it does not provide the arbitrary new scope label corresponding to a shared suffix, nor a secure common accepting label, unless the necessary cross-scope transitions are themselves provided. A secret PRF or a programmed public function for just those transitions would be the missing operation, not an implementation. No claim that a small source graph or small live separator is impossible; no proof that the actual verifier admits such a representation at practical size either.

## Handoff

The next constructive equation for this direction is a **public ciphertext rekey compiler** for a nonlinear noninvertible label transform at unknown whole-source root/scope, including membership-gated edge pads and the fixed terminal payload, whose complete serialized distribution prevents arbitrary cross-scope translation. It must be coupled with a verifier representation in which every reachable accepted state yields an actual complete original certificate, not merely a locally consistent label sequence. Mask-based rekeying supplies an explicit transform but no binding; one-way relabeling removes its direct inverse but no public transform has been built; live-coordinate quotient changes which translations may be safe but does not generate their ciphertexts. Neither is an independent complete QPT simulator. Reject further public relabeling variants that just invert the public mask, or change the hash domains without a new method to compute the nonlinear row. No actual source compiler, native signature, malicious setup, full-view QPT security, or same-message/native forgery reduction completed. R225 and R316 qualifications unchanged. No new material correction to a prior secure claim. No tests invoked: the mask variant fails exactly by inversion, the noninvertible variant has an unimplemented equation, and no scaling or synthetic fixture would establish the missing operation. No ordinary PR comment. Preservation only, not progress.

Path checked absent (NOT_FOUND/404) at start; PR head re-read unchanged. Using a single new file contents commit because normalized commit metadata did not expose a base tree SHA; no overwrite or force update. Parent verification may be limited to the compare API's ancestry result rather than a raw parent field.
