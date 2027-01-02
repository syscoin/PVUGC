# Re-encryption binding and witness-dependent encapsulation coins — 2026-12-04 UTC

NONQUALIFYING. Static construction/repair preflight. No implemented original-source release or full-public QPT proof. No ordinary PR comment.

## Selection and provenance

Actual PR #1 start and pre-write head cd0921048b4403a59b3f602411c73bb9cafabf16, open/draft/unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918. Read actual PR metadata, recent substantive comments (including R176/R177/R225), head commit file metadata, exact-head WITNESS_ISOLATION_RELEASE_PREFLIGHT_20261204.md (blob dd20b34751c7823e47e975af13985bf6d32a9a8e), JOINT_DPF_SOURCE_RELEASE_PREFLIGHT_20261203.md and OPENER_GARBLING_TRANSPORT_PREFLIGHT_20261203.md. Narrow commit search "Fujisaki" returned no matches; this is not evidence of archival novelty. Destination lookup returned NOT_FOUND/404 at the rechecked head. No web, external literature, agents, new Core source claim or numerical checker.

Missing operation: classical-PPT witness-independent Build(x,S) and public Open(C,w) yielding the same exact frozen native cancellation capability S for every qualifying ORIGINAL certificate w. Mathematical change from R289/independent wire labels and the immediately previous isolation approach: try making re-encryption consistency of a complete witness-dependent encapsulation transcript, rather than selected intermediate labels or isolated accepting cells, control the key release. This tests whether the re-encryption/implicit-rejection paradigm can bind a fixed encapsulation to arbitrary future original-source coins and supply an extraction handle for a full-public QROM argument. Do not assume ordinary CCA security or a secret decapsulator. There are no garbled source labels in this attempt, so the specific occurrence-splice attack is not the starting mechanism.

Grant the deterministic bounded verifier V_x of the original three OR grounds only as a diagnostic interface. Keep exact BTC work, anchor/relevance, authenticated burn refutation, independently authenticated malformed carrier, actual LC depth/ancestry, claim/window/native-message/capsule binding. No real consensus circuit is instantiated. All hashes below are domain-separated with canonical length-framed inputs and context ctx.

## 1. Fixed re-encryption commitment with witness-dependent coins

Attempt: Build samples S (or takes the exact precommitted S) and encapsulation coins r_B, fixes an ordinary hash commitment

    D = H("reenc",ctx,S,r_B).

Alongside D publish proposed raw recovery data C0. Open with original w computes an encapsulation transcript r_w = Encode(ctx,w) and a tentative secret s = Recover(C0,w). Re-encrypt/compare D to H("reenc",ctx,s,r_w). Intended design: agreement on the fixed ciphertext would enforce a source-dependent transcript, and a successful recovery could be tied to a query whose input contains a certificate rather than merely a label.

This proposal does not yet supply Recover. Even granting it for completeness analysis, on any two original witnesses w1,w2 for which the encoded coins differ and which both correctly recover the same S, exact re-encryption consistency requires

    H("reenc",ctx,S,r_w1) = D = H("reenc",ctx,S,r_w2).

The two framed inputs are distinct. Thus any efficient holder of such a pair plus a correct Open can output a hash collision with probability at least one minus the sum of their completeness error probabilities. This is a direct conditional reduction for this particular fixed-tag design; it does not assert that two qualifying certificates for a specific live claim are cheaply obtainable, or that QROM preimage/collision security implies arbitrary ciphertext extraction. In the ideal fresh hash experiment, conditioned on two distinct inputs chosen independently of their hash values, equality has probability 2^(-lambda) for a lambda-bit output. Do not use that calculation on adaptively selected inputs as a proof.

If Encode injectively includes the canonical certificate, two distinct qualifying original encodings necessarily differ. Even allowing auxiliary local coins, all honestly accepted openings of one fixed D with S must have the same re-encryption input unless collision resistance fails. Taking r_w=H("coins",ctx,w) instead only moves the collision condition to the coin hash: equal coins for distinct canonical w is itself a collision. This violates the intended all-witness completeness of the re-encryption design, not an impossibility for ordinary witness encryption or for source-specific nonblackbox constructions. No parameter sweep or fixture is warranted.

## 2. Repair: use transcript equivalence rather than exact equality

Let a public normalization q map local transcripts to equivalence classes and replace the tag by D=H("reenc",ctx,S,q_B), checking q(r_w)=q_B via re-encryption. This genuinely relaxes the preceding exact-transcript equality requirement: different witnesses may retain distinct local transcripts. It is not an isolation construction. Test the cases before implementation.

If q_B is public, the re-encryption input can be assembled from S and public q_B without any original witness. In particular, a query extractor observing a successful query to H("reenc",ctx,S,q_B) obtains no certificate merely by virtue of that query. Setting q_B to a public statement digest makes completeness easy but eliminates the proposed extraction handle. A commitment that includes only S and context has the same issue. It can authenticate a tentative recovered S; it cannot create its secrecy or source-conditioned recovery.

If q_B is hidden, then Build must know it to compute D. A candidate in which q(r_w)=q_B for every valid original w needs a demonstrated public normalization algorithm on arbitrary w. A normalization to a common setup secret derived from arbitrary original w without knowledge of those witnesses is itself the missing common-value release; it is not supplied by a collision-resistant hash. Alternatively q_B could have a public digest and be a preimage known only to Build, but no original-source transformation to that preimage has been constructed. If q_B is instead a canonical original certificate (or sufficient to reconstruct one), the approach would require a demonstrated transformation from every independently sufficient certificate type into that certificate, contrary to the permitted arbitrary-witness scope absent such a proof. A quotient need not in general identify one certificate, so this is not a claim that every quotient entails canonical witness extraction.

Try putting the full transcript into a separate public proof pi_w of consistency of its equivalence class. A verifier can check pi_w before honestly returning s, but the raw Recover(C0,w) algorithm and all public data remain inspectable. Re-encryption checks are not a cryptographic gate on raw recovery. Even if an inner proof system has soundness, arbitrary extraction of S from the public capsule need not produce any pi_w at all. A QPT reduction cannot simply demand the proof, a witness representation, or the adversary's internal query log. A nonuniform public-view attacker may also hold native verification keys and sibling capsule openings. No standalone proof-system property addresses that gap.

## 3. Repair: witness-specific re-encryption targets under a fixed commitment

Allow witness-dependent D_w instead of demanding one exact hash commitment. Try Build committing to a family of D_w values, each of form H("reenc",ctx,S,r_w), with a public authentication mechanism for the selected target. For explicit finite known accepted transcripts one could enumerate leaves and construct a Merkle root; this is not a PPT Build for unknown arbitrary future original evidence. Further, even for an enumerated list, a membership proof in that list is not a way to derive S from the leaf hash. If the opener constructs D_w after recovering S, authentication of that new target cannot enforce the prior raw recovery.

A stronger repair would have a compact family commitment with an algorithm for evaluating or opening the committed function at an original transcript, without knowing S. This is not an ordinary Merkle membership check. If the function evaluated is merely D_w, it still does not yield S. If it yields a pad or an opening that recovers S, and raw access is restricted to real original evidence, the desired Build/Open operation is exactly what this family algorithm needs to implement and prove. Do not treat it as an independent primitive just because it is called functional commitment.

## 4. Test the implicit-rejection alternative

A conventional implicit-rejection wrapper would set

    s_candidate = Recover(C0,w)
    out = s_candidate if check(D,s_candidate,w) else H("reject",z,C0,w).

For ordinary KEMs the receiver uses a private decapsulation key (and usually hidden rejection seed z), and a security theorem can reason about the receiver's restricted interface. Here all decryption code and capsule data are public. A party can stop at s_candidate before the check; hiding z would not hide that earlier value. If Recover emits S only on valid original inputs even when inspected, this wrapper is redundant for the raw security obligation. If it does not, the check is not a repair. Thus do not run an implementation of this unchanged bypass variant. Hash-based native verification of a signature similarly distinguishes candidate signatures but does not protect the underlying frozen capability. Same-message native forgery remains distinct from recovering the exact signature.

The possible future approach is not to add a rejection branch, but to find a public serialized function that computes only an encrypted candidate and never exposes the raw S except through actual source-controlled decryption. Its independent security proof would still need to explain how Build generates one ciphertext for every possible original transcript, jointly simulate all public data, and reduce arbitrary hard-TRUE recovery or forgery to an original certificate or a separately justified hash/native break. Re-encryption consistency alone furnishes none of these operations.

## 5. Handoff

The distinct candidate was complete-transcript re-encryption binding as the source of an extraction handle. The fixed commitment version cannot support distinct accepted coins for the same S without a hash collision; equivalence-class binding avoids that problem only by dropping the automatic transcript extraction handle or requiring a new hidden common normalization. Witness-specific targets avoid collisions but still need an actual compact source-controlled recovery mechanism. The implicit-rejection repair exposes the same raw candidate in the public view, so reject before implementing. No generic impossibility theorem, concrete SHA attack, native-signature flaw, or correction of a prior accepted security claim.

Next iteration should not repeat this construction with another hash placement or a different coin encoding. A genuinely different candidate must supply the missing source-dependent generation/evaluation equation and jointly simulate its complete public transcript. Preserve all three original grounds, R316 coverage-only, R225 slot-global veto or genuinely activation-bound native message, malicious setup/abort and pre-funding correctness, retained source coins, related capsules/selective openings and QPT extraction. Nothing here qualifies for notification.

Preservation only: use a new research-only file through the contents API (no expected-head lease exposed for that action, no existing file overwritten). No force push, PR comment or unrelated write.
