# Global-transcript rekeying of a hash garbling — 2026-12-15

Nonqualifying analytical repair iteration. Start: syscoin/PVUGC PR #1, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, 4c91f75f6ff59d6bfa2abf63159a18bb50fbc482. Read exact head PUBLIC_RECHALLENGE_20261215_6d27dd4.md (blob 1da0de81e07dd4b17e3bc7691adadeaf837ec17a), its predecessor CHALLENGE_TRANSFER_20261215_fa49c87.md (blob 98f6d627073a1dc44157705c1ef388848afd4527), and recent substantive discussion including R225. Commit-object root tree 07bb873a76637b1669cae3d1124245a5eb7b5c31; re-read PR head unchanged and checked new note path absent (404). No web or external literature, no new Core source claim, no deployment.

## Selection: try fresh globally bound label spaces, not row coverage

Missing operation is the actual conversion from any qualifying ORIGINAL certificate w to the changed fixed capability response z_S' in the preceding two notes, or directly to the same frozen cancel capability s. In particular a global source commitment chosen by an opener must participate in cryptographic release, rather than serving as metadata after recoverable label assembly.

Consider public rerandomization of a garbled source checker into a label space unique to the entire canonical source transcript. This changes the mathematical mechanism from pooling selected committed row openings to *nonlinear rekeying of all transition labels and pads under a common transcript digest*. If a row of one transcript cannot be used in another and the derived garbling has exactly one cryptographically obtainable label per input, it might eliminate occurrence switching. Grant canonical bounded deterministic Boolean V_x for the unchanged original three-branch relation, with x binding the original withdrawal, source, LC maturity, network, and native endpoint context. No replacement relation and no assumption of a source secret. Do not take a local-table count, label-width or packing measurement before the translation equation survives. R289 split-mask mixing and the preceding public-row-opening union are the closest attacks.

## Explicit proposed algorithms and equations

For a conventional hash garbling of a fan-in two gate g with ordered input wires a,b, output wire o and truth table f_g, let L_i^0,L_i^1 be independently sampled lambda-bit wire labels (point-and-permute bits omitted, or placed in canonical encodings). One row ciphertext is

 T[g,u,v] = L_o^{f_g(u,v)} xor H("row",x,g,L_a^u,L_b^v).

Here H has a lambda-bit output in this domain; other messages use independent domains and suitable length expansion. The honest builder chooses all labels, computes the table, and masks the fixed s using H("cancel",x,L_out^1). The row relation is a design equation, not a security theorem for a particular garbling implementation. The usual single-evaluation input-distribution security assumption is not granted for the public capsule.

For Open choose a fresh nonce n and canonical d = H("transcript",x,w,n). The proposed new labels are M_i^b(d)=H("rekey",x,d,i,L_i^b); the new row domain also contains d. Desired equations:

 U_d[g,u,v] = M_o^{f_g(u,v)}(d) xor H("row/d",x,d,g,M_a^u(d),M_b^v(d)).
 E_d = s xor H("cancel/d",x,d,M_out^1(d)).

Build must serialize a public D permitting generation of U_d and E_d, plus distribution of only the correct M input labels from authenticated original input, for every qualifying w (and allowed n). The new-label and row hashes have unambiguous encodings and disjoint domains. Open on actual w should use D,w,n, evaluate the rekeyed circuit, and recover s. The full public view is D together with any base tables, correction records, public algorithms, source authentication data and native checking context. A simulator must sample this entire view jointly, not just the marginal distribution of M at a fixed d. No secret retained by Build. The proposed d is not assumed to hide w or be evidence by itself.

### Attempt 1: direct public affine rekeying instead of fresh output hashes

Try M_i^b(d)=L_i^b xor delta_i(d), with public deltas computable from x,d,i (a public label-bit-dependent delta would require identifying that bit, which does not rescue a public decoding of the rekeyed labels). To translate row ciphertext while using a genuine fresh row hash, the exact correction is

 U_d = T xor delta_o(d) xor H("row",x,g,L_a^u,L_b^v)
       xor H("row/d",x,d,g,L_a^u xor delta_a(d),L_b^v xor delta_b(d)).

Likewise E_d = E xor H("cancel",x,L_out^1)
                    xor H("cancel/d",x,d,L_out^1 xor delta_out(d)).

Public deltas by themselves do not supply either hash difference. A superficially efficient repair replaces the fresh hash with the old pad xor public per-row offset q_d. Then U_d=T xor delta_o(d) xor q_d, exactly computable from the original public row, and the cancel pad can be similarly translated. This is a real algebraic rekey algorithm, but the entire transform is publicly invertible given d; the new labels convert back into the original labels, and U_d converts back into T. The original table and correction data are visible in the full public view, not destroyed by a local Open. The known split-mask/occurrence-switching adversary can normalize any obtainable labels from different transcripts back into the same old label space and run the original mixing computation. If input distribution includes both labels for a wire because all source row salts are public, each transcript can be normalized the same way. A pre-verification of d or w in honest code does not make this translation cryptographically restricted. This argument is conditional on the underlying exposed label carrier having the R289-style mixing property; it is not a claim that every affine map between secure independent label spaces is insecure.

Reject before implementation. No fixtures or parameters.

### Attempt 2: keep genuinely nonlinear domain-separated rekeying

The exact row correction instead becomes

 Q_d[g,u,v] = L_o^{f_g(u,v)} xor H("rekey",x,d,o,L_o^{f_g(u,v)})
              xor H("row",x,g,L_a^u,L_b^v)
              xor H("row/d",x,d,g,M_a^u(d),M_b^v(d)).
 U_d = T xor Q_d.

This avoids the public inverse normalization used in attempt 1. It is the selected repair, not merely a renamed affine mask. If one retains the old inputs in a public evaluator, however, it can recover the old output label from T before rekeying. If these old inputs come from the old mixed source carrier, the same original adversary can compute the old accepting label directly; hashing the result into a per-transcript token afterwards does not retroactively impose source consistency. Making the old labels unavailable is precisely why nonlinear rekeying is attractive, but then the row translator must be given another method to compute Q_d.

Consider the simplest possible hash-only translator: a fixed polynomial list of precomputed output-image corrections from Build, plus public random-oracle calls by Open, with no old output label or hidden evaluator. In the explicitly idealized random-function model, take a fresh d not used in setup for the particular hidden label L_o. Conditional on the setup transcript and on not querying ("rekey",x,d,o,L_o), its lambda-bit image is fresh uniform for a classical evaluator with classical oracle queries. If the new input pad is known (grant it to the translator for this local feasibility check), obtaining U_d entails obtaining that fresh image. A list of corrections for other d values supplies no equality for this new point. Thus this particular lookup-plus-public-hashing proposal must either query the hidden label at the new point, already contain a corresponding correction, or guess the missing image. The fresh-image conditional reasoning is only classical ROM, does not assert a quantum conditional-oracle lemma and is not a reduction against arbitrary recovery. In particular d may depend on the source, and unknown labels may be correlated with auxiliary input. Do not assume the absence of prior queries, or label entropy, in a composed QROM argument. The purpose of the calculation is to identify what concrete operand the selected public translator is missing, not to establish a universal impossibility.

A fresh nonce permits many d for any w. Build cannot enumerate all such d with polynomial storage for exponential nonce space. Omitting the nonce does not supply the missing operand for unknown future witnesses; nor does reducing the nonce length address the actual source binding. A public seed for generating *new independent* labels from d lets the opener compute both labels for every wire and the accepting output label without source authentication. To preserve s across such locally generated garblings the builder still has to implement the conversion E -> E_d involving the old hidden accepting label, or supply the cancel mask publicly for any d. If the latter uses the new labels generated from the public seed alone, the adversary computes that accepting label too and unmasks s. This last observation is a direct correctness/bypass argument for the public-seed variant even if its garbling is otherwise correct.

A witness-dependent d and a public Verify_R(d,w) do not calculate the nonlinear correction. The predecessor's re-challenge supplies selected row openings with correct consistency, but z0 already contains all local row openings. Using them as old-label credentials would recreate the previous pooling problem. Restricting the translator to the exact committed globally consistent tuple needs a new cryptographic computation, not only a check of tuple hashes. A witness-holder that creates its own fresh garbling cannot solve this by retaining randomness either: the holder knows the generated accepting label. The hidden base accepting label must be translated without being revealed by mixed source traces.

## Decision and next equation

No secure instantiation of the nonlinear translator was found. Do not run another per-delta, hash-domain or rekey-width experiment. The precise candidate-specific remaining equation is a public, polynomial representation of Q_d and the corresponding cancel-mask translation, evaluated from original-source-authenticated new input labels *without* exposing a usable old label carrier or an unrestricted seed for the new accepting label. That equation has to be solved jointly with input-label delivery and an arbitrary-adversary simulator. A public evaluator computing Q_d only after an ordinary verification check is not a solution if it contains the old labels, and treating it as an ideal evaluator assumes the missing operation. An alternative design may abandon garbling entirely. No claim that all nonlinear hash-only encodings or all source-specific WE fail.

No full Build_inc/Open_inc, FALSE/hard-TRUE proof, native forgery reduction, malicious setup or multi-capsule simulation. No code/tests executed: the public affine alternative is rejected by the known mixing regression at selection; the nonlinear alternative is examined algebraically before implementation because its public row/cancel translation has no specified algorithm. No benchmark, source checker modification, source admission claim, or agent invocation. R316 and R225 corrections stand. Preservation only; no top-level PR comment.
