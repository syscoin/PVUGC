# Source-session rekey of garbled transitions — construction/repair preflight, 2026-12-06

NONQUALIFYING. Static construction attempt with functional but insecure rekey and rejected repair. Not an original-source WKEM or a QPT security result.

## Provenance and selection

Actual syscoin/PVUGC PR #1 is open, draft and unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 0fbc0bb9df41225a78308332fa73350f6cb84eb9. Read exact head SOURCE_EQUIVOCAL_COMMITMENT_PREFLIGHT_20261206_d8a2c29.md (blob 6e4b5b11fe28e12ee1814ab61b9c7115f947ba43), and exact-version SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md, SOURCE_FSS_COUPLED_TREE_PREFLIGHT_20261206_347c0f6.md and SOURCE_AUTHENTICATED_JOIN_PREFLIGHT_20261206_2c2fab5.md; recent substantive R225/R177/R176/R153 discussion. Narrow commit searches for rekey, session binding, session garbling, rerandomizable gave no matches; not proof of novelty. No external literature, web, full PR diff or new Core-source claims. Rechecked actual head and unique note path absent (404).

Missing operation: witness-free serialized classical-PPT Build_inc(x,S) before future original evidence exists, public Open_inc(C,w)=S for EVERY qualifying original witness, same exact frozen safe native capability S, and joint FALSE/hard-TRUE recovery and native-forgery proof.

Selection before implementation: try a public session-specific rekey of a hash garbling, where the session is the commitment to the COMPLETE original certificate. The intended mathematical change relative to R289 is not merely including an identifier in a gate hash, but making every usable label and every row encryption specific to a nontransferable session, while allowing the builder to serialize a single reusable set of rows before the session exists. This would remove incompatible-witness label transposition if the session-specific label issuance and rekey really were nontransferable. The exact gate-ciphertext rekey and joint simulator are tested below before implementation. The older constrained-PRF input layer is granted its strongest intended consistency property for the diagnostic; that grant is not an instantiated source-dependent input encoder.

## 1. Explicit functional rekey, and the attack that must not survive

Let w be canonical original evidence; s=H("session",ctx,enc(w)), with ctx binding the capsule and entire original/native scope. Let R_x be the actual original relation circuit; use a schematic two-input gate g with truth function f_g. Build samples independent lambda-bit base labels L_i^0,L_i^1 for each wire i. A row for input bits a,b and output c=f_g(a,b) is

    E_g,ab = L_o^c XOR H("base-row",ctx,g,a,b,L_i^a,L_j^b).

We expose row indexes in this diagnostic, which is already more information than a normal one-time garbling. The argument is not a general proof about any secure garbling. Suppose public session labels are

    U_i^a(s) = L_i^a XOR H("wire-session",ctx,i,s).

For functional rekey, recover the two base input labels by undoing the public wire masks, evaluate the base row with those labels, and mask the output for s. Correctness for a valid row is an exact algebraic identity. At the accepting output, Build publishes S XOR H("unwrap",ctx,L_accept^1); the evaluator unmasks its accepting label to unwrap. This is a serialized functional gate/output algorithm under the input-layer grant, not a protected original source release.

Attack: given U_i^a(s), anyone can compute U_i^a(t) for any t by XORing the two public masks. This preserves the bit while discarding the source-session restriction. For two incompatible witnesses w,w' with differently sourced labels, their usable labels can now be combined in one chosen session without finding H(w)=H(w') or forging a source certificate. Even if issuance were restricted to enc(w)'s actual bit, the subsequent public rebase erases that restriction. The R289 splice remains applicable wherever its required incompatible labels are available. No claim that an arbitrary gate graph has a specific splicing attack without its premises. Reject this functional variant without fixtures. Multiplying by a public invertible map or a public reversible permutation gives the same transfer algorithm.

More generally, a public session transport that maps an obtained usable label for (wire,bit,s) to a usable label for (wire,bit,t) without checking an original source trace is precisely the capability that must be absent. Public verification of a session commitment is not a cryptographic restriction on a transferable label.

## 2. Noninvertible session rekey: the gate equation must change too

Try independent domain-separated hash rekeying

    U_i^a(s) = H("wire-session",ctx,i,s,L_i^a).

This removes the elementary public inverse/transport of section 1 (no claim of nontransferability under all auxiliary correlations). Retain the exact intended functional gate evaluation with session pad

    P_g,ab(s) = H("session-row",ctx,g,a,b,s,U_i^a(s),U_j^b(s))
    E_g,ab(s) = U_o^c(s) XOR P_g,ab(s).

If Build could provide compact public corrections D_g,ab(s)=E_g,ab XOR E_g,ab(s), any legitimate session evaluates a row using its session-specific labels. This formulation has no independently selectable base labels in the honest Open. The actual rekey algorithm must, however, evaluate D for future s without the hidden base labels. Build can compute it for a known s but cannot merely assume a public hash transformation of E_g,ab generates it for all s.

A restricted fresh-input calculation diagnoses the proposed ordinary hash rekey. In a classical ideal random function experiment, suppose the view of a public rekey routine (including base rows, any exposed session input labels, its own queries and C) leaves the fresh output label H("wire-session",ctx,o,s,L_o^c) independently uniform. Grant it the exact session input pad P. Then any public guess Ehat for the rekeyed row satisfies Ehat XOR P=U_o^c(s) with probability exactly 2^(-lambda). The assumption fails if the view really includes a suitable setup-created correlation with that output label; such a correlation is precisely what the construction must implement. It is not an impossibility for all rekey functions, an adaptive coherent QROM calculation or a theorem about concrete SHA.

The candidate rekey procedure Ehat=H("row-rekey",ctx,g,a,b,s,E_g,ab) has no such correlation in the fresh-input model. Exposing the base output label to make this formula correct instead enables deriving all its session labels and, for the accepting output, the base unwrap. Merely hiding the base labels and declaring that a public rekey evaluator knows them is not Build/Open. A public function that computes the needed D by first verifying w and then using publicly available base labels is bypassable. A generic obfuscated D containing hidden base labels would itself be an unconstructed secret evaluator.

The accepting terminal also requires the session-specific common unwrap, not just the rekeyed gates. With K=H("base-unwrap",ctx,L_accept^1), a session opener has U_accept^1(s) but cannot derive K by the intended one-way map. Publishing a function W(s)=S XOR H("session-unwrap",ctx,s,U_accept^1(s)) is sufficient only if the full public W is compactly generatable without exposing the base accept label or S. This is a second correlated-function requirement, and cannot be discharged by assuming a separate independent-label lemma. It also cannot be solved by publishing one W for all independent sessions. No canonical witness or common preimage is required by the original bridge; this terminal construction was a candidate only.

## 3. Attempted row-local delegation repair

Try to avoid public base-label exposure by using a distinct random per-row seed r_g,ab to generate a correction for a session, e.g. GGM hash-tree expansion along the bits of s. Let r_g,ab(s) be its leaf. Build could publish a root capsule, with the idea that possession of the two matching session input labels unlocks only this leaf. There are two sharply different cases.

(a) If the unlocked row value is a reusable root/ancestor seed from which other session corrections or output labels can be obtained, an opener for ANY one row can expand the public hash tree in another session. In particular a row-specific key that produces U_o^c(t) for arbitrary t makes the row's output transferable; subsequent rows can be assembled from outputs obtained on incompatible source sessions. This is a delegation-scope error even if obtaining the seed initially required authentic input labels. A reusable seed permitting the terminal's accepted label in arbitrary sessions is likewise not a protected session-bound output. Restricting the honest code to its original s has no effect on an attacker holding the ancestor seed.

(b) To return only a leaf, use a per-session encapsulation

    B_g,ab(s) = r_g,ab(s) XOR H("leaf-unlock",ctx,g,a,b,s,U_i^a(s),U_j^b(s)).
    Q_g,ab(s) = U_o^c(s) XOR H("leaf-output",ctx,g,a,b,s,r_g,ab(s)).

The evaluator XORs B with the input hash to obtain the leaf and XORs Q with its output hash to obtain the output label. This is an explicit correct two-stage row algorithm given B,Q for the session. It can keep ancestor seeds out of Open. But Build needs a public compact representation of BOTH B(s),Q(s) for every possible original session, before those sessions exist. Ordinary GGM delegation of a root gives the wrong scope; materializing every leaf is exponential in the identifier length. Merely publishing a leaf generator together with the unmasked row output hash does not enforce the gate: anyone with Q and the leaf obtains the output label. Publishing generators for the XORs without separately revealing their components would need a new jointly correlated-function primitive. A per-bit or per-occurrence replacement of the full session condition restores the prior splice, rather than implementing leaf-only delegation. The same issue persists if leaf keys are punctured at a polynomial list of known sessions: future qualifying evidence is not such a list.

A repair must give an actual serialized hash-only generator of the leaf-masked B,Q, or a different gate-rekey with no session-universal delegation capability. Do not repeat by changing the hash tree fanout, choosing new public session masks, increasing the identifier size or storing more fixtures. The point of the test is the cryptographic rekey/leaf-only delegation equation, not an improved input or verifier.

## 4. Full-public simulator obligation

A simulator cannot independently sample fresh session labels, then independently sample rekeyed rows, then claim the honest evaluation equations hold; each equation fixes a row value given those labels. It must generate one joint capsule and support arbitrary public rekey/leaf requests (including invalid and mixed input combinations and related capsules) with the actual correlations. In particular, a secret simulator that programs fresh oracle replies only after a valid w is presented is not an honest concrete-hash classical Build, and the adversary's quantum queries cannot be treated as a classical list of sessions. A native VK/message permits public checking of candidate released capabilities; arbitrary recovery is not required to submit a session, row path or a log. Neither ordinary garbling privacy for one fixed input, one-key PRF security, nor collision resistance of H(w) proves the joint release/forgery statement.

No such rekey/delegation generator or simulator was constructed. This was a static construction/repair iteration; no checker, agent, parameter sweep, new Core audit, or executable cryptographic test was invoked. The simple invertible scheme was rejected algebraically; the noninvertible and row-local delegation repairs stop at exact missing public-generation equations rather than running larger versions of known attacks. No qualifying notification or ordinary PR comment. No general hash-only impossibility claim. Future work on this path is warranted only with an independently justified compact nontransferable gate/terminal correction, not another rebase or independent-label simulation.

All original constraints remain: three independently sufficient OR grounds with strict relevance and original authentication, actual LC maturity (R316 coverage-only), R225 explicit slot-global veto or genuinely activation-bound native message, exact native capability for every witness and all contributions, separate one-honest offline N-of-N, graph/capsule/DA and malicious setup, full-public FALSE/hard-TRUE QPT recovery and accepted native forgery including same-message alternatives, and source-coin retention/selective openings. No deployment or production change.
