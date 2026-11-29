# Source/decoy whole-relation lifting preflight — 2026-11-29 UTC

Nonqualifying static construction/repair. No secure original-source release.

## Selection and scope

Actual syscoin/PVUGC PR #1 is open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Start SHA 67c8bbd369a4cff15b281ce9cfb5890d3f1399ae. Read PR metadata and recent substantive discussion through R225, exact head commit metadata, SOURCE_EQUIVOCABLE_COMMITMENT_TRANSPORT_20261129.md (blob 440db3c9423d62e0a0b00e154b1d3da0dd5c8125), and SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md (blob 65796b993b75d6dbfdbd476eccc1856cdde058f3). Rechecked unchanged head and absence of this new path (404). No web/literature, other repository, agents, source deployment claims, or executed cryptographic tests. Static derivation.

The exact missing operation is lifting ANY original qualifying future witness into a public recovery of one fixed native cancellation capability, with no witness supplied to Build. Try a different carrier from R289's mixable local labels, R327's low-degree private coefficients, and the preceding known-opening equivocation: encode each payload bit by which of two complete constraint instances an ORIGINAL witness can lift into. The explicit change is to make the second instance a decoy with a witness already known to Build (the native capability), and to use a single global satisfying assignment, rather than combining partial input or gate labels. Neither independent matching nor transport of an initial commitment opening is involved. The candidate asks whether ordinary randomized constraint-instance relabeling can hide the source/decoy orientation while preserving the public witness lift. A whole-instance witness check by itself is not a secrecy proof.

Let S(w)=V(x_W,w) be the FULL bounded original verifier (all three independently sufficient OR grounds, exact context, admission and relevance, claim/depth/window/reset, authentic source). Let C(z) be native signature acceptance on the exact safe message/VK with canonical format; include an explicit validity flag in the padded input encoding so there is a fixed, publicly known rejected z* (flag zero), independently of native verifier edge cases. Build knows sigma, with C(sigma)=1. C is only a decoy relation: it is NOT an alternative qualifying challenge, an artificial source credential or an independent hash puzzle. The original source is unchanged.

## 1. Concrete Build/Open via complete constraint-instance lifting

Write the canonical fixed-length cancellation bytes as bits k_j. For each (j,b), b in {0,1}, construct a Boolean circuit containing BOTH full subcircuits S and C, and the identical final multiplexer

    s=S(w), d=C(z), o = (m ? d : s),
    m = b XOR k_j, o=1.

Use standard definitional Tseitin constraints for the bounded Boolean circuit, with disjoint variables for the two subcircuits. Allocate distinct s,d,o,m terminals (insert copy gates as needed). For a fixed original witness w with S(w)=1 and z=z*, d=0. The complete assignment satisfies the instance iff m=0 iff b=k_j. For the opposite mode, Build has a native decoy witness sigma, so the mere existence of a satisfying assignment on a TRUE source instance does not distinguish the two modes.

Randomize the instance before publication: choose an independent uniform variable permutation pi and independent uniform bit masks a_v. Each original Boolean variable v becomes public variable X_pi(v) = v XOR a_v. Replace all literals accordingly and randomly shuffle clauses. Publish the resulting complete clause lists. Publish witness-lifting metadata (pi(v),a_v) for every variable except m. This deliberately withholds the immediate unmasking of the pinned selector bit; publish no secret initial cover opening or native capability. All statement/native/capsule context is included. In a polynomial-size bounded original verifier, Build has polynomial size/time (twice the verifier circuit per payload bit, not a practical size claim).

Open on an actual w computes the entire trace of S(w), C(z*), sets the output o=1, and maps every non-mode variable through the published metadata. The remaining mode variable is the unique unused variable ID; set its encoded value by the pinned unit clause for that variable. Check the complete randomized formula. Exactly one b passes per j, by the mux equation above. Concatenate b into the exact precommitted sigma bytes. Distinct valid original witnesses can lift into different complete assignments, but the recovered bytes are identical. This is an actual classical algorithm description, not an assumed private evaluator. The correct branch is genuinely a full source relation in the lifted formula, rather than a synthetic source pad. However, as below, the serialized capsule itself leaks the entire payload without solving any of those formulas.

## 2. Full-public structural recovery (not a mixed-label or invalid-trace oracle attack)

The four ordinary mux clauses in unmasked notation are

    ( m OR NOT s OR o)
    ( m OR s OR NOT o)
    (NOT m OR NOT d OR o)
    (NOT m OR d OR NOT o).

The first pair imposes o=s for m=0; the second imposes o=d for m=1. The mode variable appears nowhere except these four clauses and its unit clause. Other constraints never contain m. Masks and permutations preserve variable incidence. From public lifting metadata for s,d,o and the remaining ID for m, the adversary identifies the two clauses involving precisely {m,s,o}, without regard to order or mask on any other variable. Both contain the same polarity of the mode literal. This polarity is positive iff a_m=0, negative iff a_m=1: the unmasked original literal in both is m, and m=X_pi(m) XOR a_m. The mode unit clause fixes a public masked value u. Therefore

    a_m = 0 if the mode literal in the source pair is positive, else 1;
    m = u XOR a_m;
    k_j = b XOR u XOR a_m.

An adversary reads one member of each pair, recovers each k_j, and concatenates the exact native cancellation bytes. It can verify them publicly. It never calls S on fabricated evidence, never obtains a source or native witness, never asks an evaluator for a chosen internal state, and never extracts a rank representation. This is a straight-line syntactic attack on the complete public object, even on FALSE instances, and even with all variable masks independent. It applies to arbitrary underlying source subcircuits and native verification subcircuits with the stated separated terminals. It uses no collision, hash inversion, signature forgery assumption, or quantum rewinding. Both mode copies need not be inspected; their joint publication does not help.

This failure is distinct from incomplete witness lifting: the honest lift described above really works for every original w, including all qualifying types under the unchanged verifier. It is also distinct from the preceding Feistel commitment's public common normalization: the secret mode mask itself is withheld, but its polarity is reconstructed from the serialized relation and required lifting metadata. A shuffled whole-instance format does not hide which branch is accessible.

## 3. Repair preflight: remove terminal correspondence

The exact proposed change is to hide the correspondence and masks of the terminal layer {s,d,o,m}, keeping the rest of the formula randomization. This removes the explicit input to the syntactic polarity algorithm above. It also removes the terminal assignments from the specified Lift: given w, Lift knows the unmasked values s=1,d=0,o=1 but not where to place them or which bit masks to apply. Simply treating the last layer as an unlabeled local constraint problem is not an authenticated hidden-key operation. In particular:

- If metadata, a public map, or a normalizer supplies the original source terminal identity and its two mux clauses, the original polarity recovery works unchanged. Reject this variant before implementation.
- If a public terminal-completion routine takes only the three abstract Boolean values and the public capsule, and returns whether the pinned formula admits that terminal completion, it can be called on (1,0,1) without a source witness. It thereby leaks the orientation by design. Reject this known forced-state bypass before implementation.
- If the completion routine instead needs the entire actual source assignment, one must give its real serialized algorithm. Solving the masked local clauses by unit propagation may be enough for some layouts, but no proof has been supplied that this simultaneously hides the orientation from arbitrary public analysis. Conversely, assuming anonymous graph alignment or hard constraint completion is not a hash-only security reduction, and requiring a solver for an independently hard new instance would not guarantee PPT Lift from every original witness.

A genuine new repair here would need a global, nonlinear witness-lifting transformation which gives the authorized assignment without revealing the source-accessibility orientation from the public formula/metadata. It must also forbid unauthorized direct decoding of k (the attacker need not present an accepting assignment). Merely proving that satisfying assignments of the source branch map to source certificates is insufficient; the straight-line attack demonstrates why. This note does NOT prove that every possible randomized reduction or instance-hiding mechanism is impossible. It rejects the explicit Tseitin relabeling construction and the two immediate public-completion variants, without running larger fixtures or claiming a cryptographic assumption.

## 4. Joint simulator and handoff

A simulator for the public view would have to produce the complete clause lists and public lift metadata with the same native context, related capsules and source commitments. The deterministic bit extraction above applies to that entire view; simulating separate formulas as anonymous random instances would not preserve the clause polarity correlation. Any simulator that produces the actual distribution already supplies the exact signature by the public extraction, and a simulator that changes the extracted bits is distinguishable by the same public algorithm and (where needed) native verification. This is direct full-public recovery, not an inference from the semantic hardness of finding a source witness or a claim about arbitrary QPT extraction. No independent hash security argument, malicious setup/abort validation, same-message forgery proof or sibling capsule theorem was obtained.

Do not continue this carrier by varying clause shuffles, variable masks, dummy witness type, gate count, or by adding ZK proofs of correct formula generation. The missing operation is a **hidden-orientation complete witness lift** generated without future w, with a joint public-view simulator and a proof that arbitrary recovery of the orientation implies an original qualifying certificate or independent hash/native break. It is not supplied by ordinary circuit-to-constraint reduction. No endpoint changes: R225 slot-global veto versus activation-specific native binding remains explicit; R316 remains coverage-only; the original three OR grounds and network/maturity assumptions are retained. No qualifying notification or ordinary PR comment.
