# Opener-generated garbling and source-conditioned label transport — 2026-12-03

NONQUALIFYING. Static construction/repair iteration; no completed original-source WKEM, QPT simulator, native signature, or ordinary PR comment.

## Selection and provenance

Actual syscoin/PVUGC PR #1 start and pre-write head 2483c324569dda72f8e62e81c74d547f96b71b2e, branch research/pq-wkem-validation-20260918, open/draft/unmerged. Read metadata, recent substantive comments R176/R177/R225 and exact-head NATIVE_AUTH_PATH_GRAFT_PREFLIGHT_20261203.md (cd9cd773fe0f5a7335472176624549ebecaacec1), HASH_CONTINUATION_DIAMOND_PREFLIGHT_20261203.md, COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md, PAIRED_CORRECTION_SOURCE_RELEASE_PREFLIGHT_20261203.md and SECRET_FINGERPRINT_STREAM_RELEASE_PREFLIGHT_20261203.md. Narrow commit search "reverse garbling" returned no matches; not an archival novelty claim. Destination absent (404) at recheck. No web, new Core source claim, external agent or executed numerical checker.

Exact missing operation: serialize classical-PPT Build(x,S) without knowing future original witnesses, with public Open recovering the same exact precommitted native capability S for every qualifying original certificate. Mathematical change from R289: let the OPENER construct a new garbling after selecting a complete canonical source witness, hardwire that witness into a single circuit, and transport a pre-existing encrypted input S into that fresh circuit. Do not give the opener the reusable two-label pairs for individual SOURCE wire occurrences. This changes the timing and ownership of the source garbling, rather than changing coefficient degree, mask basis or label size. It could avoid the particular cross-witness internal-source-label splice if the transport were genuinely tied to a correctly specialized circuit. The test below addresses the required transport itself; a trusted or hidden online sender is not available.

Grant the original bounded verifier V_x as a diagnostic circuit interface, not as an implemented actual BTC/SYS consensus verifier. Keep all three original independently sufficient OR grounds, exact BTC work and relevant anchors, authenticated finite burn refutation, qualified Syscoin history inconsistency/tag fault and LC maturity. Let ctx bind the full claim and native message/VK/capsule scope. No narrower source relation is substituted.

## 1. Reverse the garbling roles

Let S be the fixed k-bit native capability. Build samples independent uniform lambda-bit labels L_i^0,L_i^1 for each secret input bit, rejecting label equality. Publish only the selected labels E_i=L_i^(S_i), plus the source statement and a proposed transport package T. Unlike a normal sender-generated garbling, an honest Open with a full original witness w would independently generate a fresh garbling G_w of the circuit

    f_w(s) = s if V_x(w)=1; otherwise 0^k.

Its independent fresh input labels are M_i^0,M_i^1. Open knows its own full garbling randomness and both semantic labels (it is the garbler). If Open can get the correctly selected M_i^(S_i), ordinary garbling correctness suffices to evaluate and decode f_w(S). This would cover arbitrary w without Build enumerating w. It does not use any separately selected intermediate labels from incompatible source witnesses. However it creates an exact new secret-input transport equation:

    Translate(T,E,G_w,garbling_randomness,w)_i = M_i^(S_i).

The full public view necessarily includes E and T. The recipient's own randomness is not a secret from the adversary.

For concreteness, try ordinary symmetric-hash translation rows of the form

    U_i^b = M_i^b XOR H("transport",ctx,i,L_i^b).

If the two unordered rows are available, the selected E_i lets one recover the matching target label using the appropriate row (point-and-permute or authenticated decryption). But Build cannot form these rows for independent future target labels that do not yet exist, and Open cannot generate both rows from the selected E_i alone. The rows are not a construction of T. If Build later receives the target labels and creates the rows, that is the forbidden online release sender. If Build publishes both semantic L_i labels, the selected E_i itself discloses S. Reject these unchanged raw bypass variants without implementation.

## 2. A different repair: one public translation handle for every future garbling

Try a two-step transport, with a setup-fixed intermediate pair N_i^0,N_i^1. Build can form hash translation rows from L_i to N_i in advance; decrypting with E_i gives selected N_i^(S_i). Unlike the previous construction this stage does not depend on future garbling randomness. With independent labels, the first stage alone can be implemented by the same hash-row formula. But if N_i semantics remain hidden, Open cannot generate ordinary rows from both N_i^b into M_i^b. If N_i semantics are public, the first stage already reveals S. Making the intermediate labels untyped public handles does not yield a translator that preserves a hidden semantic bit across arbitrary caller-generated garblings.

Give the proposed second stage the strongest useful interface: it accepts an arbitrary caller-supplied fresh ordered pair (M_i^0,M_i^1) plus its own valid circuit-description commitment and produces the corresponding selected M_i^(S_i), with no ORIGINAL certificate needed by the raw translation. The following attack uses no garbled SOURCE labels at all: sample a fresh well-formed pair per bit, generate an identity circuit or any source-independent circuit that accepts those pairs, compute the raw transport, and compare the returned labels to the two known candidates. In the collision-free experiment this recovers S exactly. In an ordinary garbling system with a public output decoder, the identity circuit suffices even without comparing labels directly. No hash inversion, malformed circuit, volunteered adversary representation, query log, rewinding, or source witness is required. This applies even if both stages are independently secure as private encodings in a different experiment. The joint public transcript includes their composition. This is a classical PPT chosen-target attack against the explicit interface, not against an implemented bridge.

Unlike R289, this bypass never mixes wire occurrences; it selects one complete alternative target program and uses it honestly. Therefore fixing the original occurrence splice in a garbler's circuit is not sufficient to repair this different direction.

## 3. Restrict the translation to source-valid garblings without a private evaluator

The attack in section 2 presumes unrestricted target translation. Change that premise: a target garbling must have a public canonical commitment D=H(ctx,G_w,description), and there must be a complete proof that the target circuit really is the specialization of V_x at a qualifying w (including actual original source authentication and relevance, not merely an arbitrary satisfiability predicate). An honest opener can check such a proof or simply verify the full w directly. That avoids target program substitution in honest code but not the raw transport unless D and the proof cryptographically control the selected labels.

Try binding the two precomputed hash-row stages to D. For independent random hash domains, the setup-fixed encrypted row for label N_i^b cannot simultaneously be the future ciphertext

    M_i^b XOR H("transport-final",ctx,D,i,N_i^b)

for arbitrary independent M_i^b and future D. These are distinct equations with different target labels and different hash inputs. Even granting a specific future target pair, Build did not know D when serializing the fixed row. An ordinary public digest authenticates bytes, not an encryption translation key. A fresh per-target row generator can calculate these equations if it has both actual semantic N_i labels; giving it those labels publicly reveals the first-stage selected bit. Keeping the generator secret or describing a proof-gated ideal generator is not a classical public algorithm. Choosing the final target labels to equal the decrypted intermediate labels removes the need for a row generator but leaves the target garbler without the semantic mapping required for the source-specialized gates and decoder. Publishing that mapping again exposes the selected bits. This test is about ordinary symmetric hash-row transport, not an impossibility theorem for all label-blind computation.

A narrower possible repair is a public program that accepts an authenticated description of a correct ORIGINAL-witness-specialized garbling and converts the selected intermediate labels without revealing their semantics. This would need a new serialized hash-only construction whose security jointly covers the public converter, selected labels, all public verification keys, and adversarially generated target descriptions. In particular the converter's output itself is sufficient to recover S for a caller who knows the target semantics, so its proof-enforcement cannot be implemented by an optional check. Giving this public proof-conditioned converter as a primitive simply assumes the required source-dependent release for S, not an independent hardness premise. The restricted conversion is the exact next missing equation; the role reversal has not implemented it.

An alternative of having Build garble a universal target-verification/translation circuit with both labels for every source/program input simply reintroduces the independent-occurrence exposure problem from the earlier construction. Do not implement this unchanged variant or run a larger fixture. Source proofs may be useful as a verification input but do not automatically encrypt the converter or furnish a quantum extraction reduction.

## 4. Scope and handoff

The real benefit of role reversal is that one honest opener can locally specialize arbitrary complete future source evidence before garbling, so an honest source evaluation need not splice independently garbled witnesses. The cost is the unimplemented proof-conditioned translation of a hidden semantic bit into a caller-generated encoding; unrestricted translation discloses the entire secret even when the original relation is FALSE. This is not evidence of a native-signature flaw, new source defect, or concrete SHA break. No QPT full-public simulator or arbitrary hard-TRUE recovery/native-forgery reduction is established. No secret input/native key or original evidence was generated. Reject the ordinary hash-row transport variants without a numerical implementation.

Any genuinely different repair must enforce the actual source before raw translated labels become usable, and instantiate that condition using an independently justified hash-only primitive rather than a proof-gated evaluator assumption. Preserve malicious source-coin retention, auxiliary/native correlations, sibling and selective openings, all fixed contributions and useful pre-funding setup; exact recovery versus same-message forgery remains distinct. Retain R316 as coverage-only and R225 slot-global or actually activation-bound native message. No qualifying notification.
