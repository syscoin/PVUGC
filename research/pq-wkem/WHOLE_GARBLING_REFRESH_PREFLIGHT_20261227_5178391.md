# Whole-certificate garbling refresh — construction preflight

2026-12-27 UTC. Actual starting syscoin/PVUGC PR #1 head 517839150c5084914b76b3701631c1fc7ced2e4e, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read actual PR metadata, recent returned substantive comments R176/R177/R225, head commit changed filename, exact PAIRED_SEED_GRAFT_PREFLIGHT_20261227_dbde6a5.md (blob c9aa043263404a64a20fbef56bc487a1521b5cd0), FULL_INDEX_CONSTRAINED_SHARE_PREFLIGHT_20261227_c0507fc.md, ROOT_ORBIT_RELEASE_PREFLIGHT_20261227_83c2fe7.md and POSTERIOR_SEED_TRANSPORT_PREFLIGHT_20261227_f8d5860.md. Unique new path checked absent (404 NOT_FOUND) at exact starting head. Rechecked head before writing. No external search/literature, new Core source claim, agent or executed cryptographic test. This is a mathematical preflight, not a novelty claim against the entire archive.

## Selection before implementation

Missing operation: provide a reusable public representation of a garbled computation that releases the same hidden native capability on every complete original certificate, but cannot be evaluated on a splice of labels from incompatible certificates. Mathematical change relative to R289: instead of transporting fixed occurrence labels, bind every wire label and every garbled row to a complete certificate index, with one-way refresh from base labels and no public inverse to the base label. Attempt to construct the public refresh of the *whole* garbling, rather than independent corrections to fixed labels. Relative to the full-index constrained-share attempt, this uses ordinary nonlinear garbled gate relations rather than an invariant XOR of tree shares. The desired security is of the serialized refreshable representation, not of independently sampled garblings. Reject simple publication of both base input labels immediately: anyone could choose inconsistent labels within the same refreshed index, so the closest existing splice applies unchanged.

Grant symbolically a bounded Boolean circuit V_x for the full original relation, with a canonical padded complete certificate t and original evidence projection. This is not a source verifier implementation and does not change any OR ground, maturity or claim binding. For binary gates g with inputs u,v and output z, let L_i^a be independent lambda-bit base labels for wire i and bit a. A conventional base row has the form

    B_g^{ab} = L_z^{g(a,b)} XOR H(enc("base-row",ctx,g,L_u^a,L_v^b)).

Ignore permutation bits by trying all four rows with a separate domain-separated authenticity check; this does not supply source authentication. The intended fresh labels are

    M_i^a(t) = H(enc("refresh-label",ctx,i,a,t,L_i^a)),

and the required fresh row is

    B_g^{ab}(t) = M_z^{g(a,b)}(t) XOR
        H(enc("fresh-row",ctx,g,t,M_u^a(t),M_v^b(t))).

For the final output, additionally require an index-specific translation that releases K from M_out^1(t), where K is one fixed uniform lambda-bit key and D = sigma_cancel XOR Expand(H(enc("native-pad",ctx,K))). A row implementing this translation would have to contain K XOR H(enc("translate",ctx,t,M_out^1(t))). The output translation is as necessary as the ordinary gate rows. The refresh function must be an actual public algorithm over a polynomial serialized capsule, not an ideal oracle computing these expressions with secret labels.

If each independent t had its own garbling and only the input labels selected by t were exposed, direct cross-index label exchange would not preserve row decryptability except accidental label equality. That is an intended structural change, not a proof of arbitrary recovery security. We have not established even the full-public distribution of such correlated garblings; the same base labels, chosen K, native checking key and sibling capsules are shared auxiliary context.

## Concrete public input provision attempt

Use a separate hash tree for each input bit position i and bit b, with tree order placing i first. Publish only the subtree seed corresponding to the required b, and define a leaf label as the domain-separated hash-tree output for the complete t. Both subtree keys can be published if they come from distinct trees indexed by b: for tree (i,b), the published seed is for the cylinder t_i=b. In this version define M_i^b(t) by that tree rather than the direct base-label hash. On an index t, ordinary subtree evaluation provides only M_i^{t_i}(t); obtaining its opposite label requires computing an unexposed subtree output or breaking the tree pseudorandomness. The per-input order need not be shared, because a garbled row can use distinct input labels as long as both correspond to the identical complete t. This does not solve internal gate row generation. No single-key constrained-PRF statement proves joint simulation of the public garbling. In particular all input subtree keys are in the adversary's view.

The actual required operation for gate g is to construct a compact PUBLIC representation of the function of t in the fresh-row equation, including rows whose input labels are not derivable from the public input subtree keys at that t. Generating only the row that matches the honest execution is also a possibility, but then deriving that row must preserve cryptographic source enforcement rather than merely run V_x and print a secret in an honest-code branch. The following two attempts address the former.

## Attempt 1: refresh ciphertexts without refreshing their plaintexts

For a direct hash-refresh variant, compute B_g^{ab} once and try to refresh it with a public function of B_g^{ab}, g, t and the public context. The necessary correction for an XOR refresh is exactly

    Delta_g^{ab}(t) =
      L_z^{g(a,b)} XOR M_z^{g(a,b)}(t)
      XOR H(enc("base-row",ctx,g,L_u^a,L_v^b))
      XOR H(enc("fresh-row",ctx,g,t,M_u^a(t),M_v^b(t))).

This equality follows simply from B_g^{ab} XOR B_g^{ab}(t). It couples a plaintext-label change AND a row-encryption-key change. A public hash of the base ciphertext does not compute that correction. For example, in an ideal random oracle, fix independent base labels and all base-domain values and grant an evaluator the two fresh input labels for a particular row and t. If it has not accessed the fresh-output-label oracle address (which contains the secret base output label), the fresh output label is uniform independent of that granted information. The fresh ciphertext is thus uniform conditional on the accessible values. This conditional calculation is for the proposed direct hash refresh with no additional correlated correction metadata; it is not a QPT lower bound on an arbitrary new construction or an assumption about concrete SHA. The gate evaluator can derive the fresh row pad from its two fresh inputs but lacks the refreshed output label needed to generate the ciphertext. For the output-translation row, even granting the refreshed accepting output label does not permit constructing K XOR its pad unless correlated with K.

Publishing base labels to let Refresh compute the corrections invalidates the input provision premise, including if the labels are given as public invertible refresh transforms. This returns to the fixed-label/mixed-input regression. Publishing an independent correction for each complete t instead requires the complete index table. Neither is an implementation worth testing.

## Attempt 2: derive output labels from row decryption, not vice versa

Try to avoid computing Delta altogether. Choose independent public row-seed functions P_g^{ab}(t) and define the output label by

    N_g^{ab}(t) = P_g^{ab}(t) XOR
         H(enc("fresh-row",ctx,g,t,M_u^a(t),M_v^b(t))).

Now each row ciphertext is simply P_g^{ab}(t), computable without any secret output label. The label produced by decryption is well defined and can be propagated, so this changes the direction of label definition rather than approximating a missing correction. If there is only one actually reachable pair (a,b) for each t, it is not necessary to identify the output labels of other rows with the same output bit. Carry the complete execution-dependent N as the next input label, preserving the full index t. There is no separate per-occurrence output correction.

However, with this direction the construction no longer has a hidden predetermined accepting output label. Inductively all labels along the actual evaluation are determined by the public chosen input labels at t, the public P functions and public hash evaluations. Build can sample these representations without knowing any certificate, but it has not embedded K in the computation. The exact remaining translation would be

    T(t) = K XOR H(enc("translate",ctx,t,N_out(t)))

on every accepted t, with the serialized T representation hiding K on arbitrary other accessible indices. Computing N_out for an arbitrary t is now feasible even for an invalid trace. A candidate T formed from a public seed independent of K cannot satisfy the specified equation for a freely chosen K; explicitly publishing K as an offset in that representation exposes it. A table for accepted t needs witness enumeration, and an honest-code branch computing the translation would require a public representation of the hidden K. Changing the definition to preselect the terminal label from K and solve row equations backwards returns to the ciphertext-refresh correction issue; it also introduces consistency requirements at fan-out. This attempt does not justify an assumption of efficient backwards evaluation of SHA or an unconstructed public translation.

There is a second functional issue if P is available for every row: with mismatched inputs the ordinary XOR decryption always produces *some* N. Adding authentication tags to validate the correct input/output combinations would itself require Build to compute the intended secret per-index row data. A hash of a public P value does not authenticate the semantic bit of a decrypted N. Even granting an ideal gate authenticity mechanism does not repair the missing terminal translation established above. No tests or larger fixtures are warranted.

## Handoff

Reject the direct ciphertext refresh with no correlated metadata, publication of base labels and the forward-defined public-row variant as candidate complete constructions. The exact missing operation for this direction is a polynomial classical hash-only algorithm producing a *whole-index reusable garbling refresh and fixed accepting-output translation together*, with input constraints and a joint simulator for the union of all public representations. An ordinary one-input garbling simulator or independent constrained PRF security does not supply that operation. The forward-defined variant highlights the need to embed the chosen K while preserving nonlinear source-dependent labels, not simply simulate gate-by-gate functionality. Do not continue by another public hash placement, another affine rekey rule or an exponential table. This note is not an impossibility theorem or a demonstrated original release advance. No source-specific proof, native forgery reduction or deployment claim was made.

All three original OR grounds, R316 maturity/ancestry correction, R225 native scope, one-honest preauthorization, malicious capsule correctness and DA, arbitrary QPT correlated auxiliary/sibling security and network limitations unchanged. No ordinary PR comment, user notification or disablement.

Preservation: unique create-only path. Contents API has no expected-head CAS; actual head reread immediately before write. Read back exact bytes/blob at returned commit; verify parent only if connector supplies parent metadata.
