# Fixed-view MPC completion for original-source release — preflight

2026-12-05. NONQUALIFYING research, not an implemented WKEM. Preserve the exact candidate and repair decision, not a user-facing checkpoint.

## Scope and selection

PVUGC PR #1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start e56363e7629a43b3d8b1ae0d2ed58db6cf69b003. Read actual metadata, recent substantive discussion through R225, exact head GLOBAL_RELATIONAL_MASKING_PREFLIGHT_20261205_4d76dcb.md (blob b3d319018e72b9957ad80f4d15b5dc380fc2ca85), and the preceding REVERSE_SIGMA_OPENING_PREFLIGHT_20261205_4482205.md at 4d76dcb5ad0068cd1351797257ef83f6e8348aaf. Scoped commit search "Beaver" returned no matches; this is not a novelty claim or historical sweep. Refreshed head before preservation; proposed path absent (404). No Core reads or new source claims, no external literature/web. R225 native slot scope and the R316 corrected LC interpretation unchanged.

Missing operation: classical-PPT serialized Build_inc(x_W,S) and public Open_inc(C,w)=S for EVERY qualified ORIGINAL w, with the original three OR grounds, exact source admission/relevance/maturity/window and native-message binding. S is the same precommitted safe cancellation capability. Need a joint full-public simulator/reduction for FALSE and hard-TRUE arbitrary recovery/forgery, not a proof that a voluntarily supplied transcript extracts a witness.

Mathematical change before implementation: replace independent wire-label tables (R289 cross-witness splice) and public translated constraint tables (previous head orientation recovery) with a globally consistent *completed MPC transcript*. Use a hidden party's reconstructed view as the key-bearing object. All repeated variables have one shared value throughout an execution; no independent local-label openings. The opened parties' preprocessing and all broadcast differences are fixed by Build, rather than chosen independently by the opener per gate. The proposed repair is to let the original source witness determine the missing party's input and multiplication correlations, then use its completed output share to reconstruct the native DEM key. This does not invoke the old additive private-coefficient evaluator or graph cycle extractor. Check whether completion actually determines the secret and whether making its randomness binding would still admit arbitrary original witnesses.

## 1. Concrete fixed-view candidate

Let R_x(w) be the full bounded original source verifier, with a deterministic Boolean circuit as a hypothetical compiler interface, not an instantiated compiler or consensus fixture. Let k be a fresh uniform lambda-bit native DEM key, independent of x, S and any fixed admitted original w; D=DEM.Enc(k,S;ctx). Use the circuit F_x(w,k)=R_x(w)*k, coordinatewise in F2. The goal is that a completed hidden-party view yields the additive output shares of F. All XORs and products below are field operations over F2.

Three parties hold additive input and wire shares, with party 3 hidden. At every multiplication gate (x,y)->z, use a fresh Beaver triple with a,b uniform, c=ab. Each of a,b,c has additive shares; sample shares a1,a2,b1,b2,c1,c2 independently uniformly, determine the third shares from the total values. Broadcast d_i=x_i+a_i and e_i=y_i+b_i, so d=sum d_i=x+a and e=sum e_i=y+b. Party i computes

    z_i=c_i+d*b_i+e*a_i+[i=1]*d*e.

The sum equals xy, since ab+(x+a)b+(y+b)a+(x+a)(y+b)=xy. XOR gates are evaluated locally on shares. Constants have a fixed public sharing. Input shares of parties 1,2 are independently uniform, with party 3 receiving the residual. Do not reconstruct the output publicly (otherwise on valid input the output itself is the key).

Define V to contain the complete input, randomness and wire shares for parties 1 and 2, and all gate broadcasts, including d_3,e_3. It does not contain their hidden counterpart's shares or the reconstructed output. Build can sample V by selecting any dummy w,k for the MPC execution; the actual encapsulated k can be independently sampled. Publish C=(ctx,x,V,D), optionally a conventional H(ctx,k) commitment. Intended Open: supply original w, complete the hidden party view consistently, reconstruct the key from the three output shares, check native binding and decrypt. For this to be a construction, completion must fix the actual k for EVERY admitted w, while the public view does not give unauthorized key recovery. Neither k nor the hidden party's input share of k may be supplied by a trusted online actor.

## 2. Exact whole-transcript completion lemma

For ANY choices w',k', including invalid w', there is a deterministic polynomial completion of the hidden view for that pair and every honestly generated V. This is a global completion, not local label mixing.

At inputs, set hidden share u_3=u'-u_1-u_2 for every input coordinate u', with u' drawn from w',k'. At XOR gates compute hidden shares by XOR. For a multiplication gate use the already completed x_3,y_3 and fixed public broadcasts to set

    a_3=x_3+d_3, b_3=y_3+e_3,
    a=a_1+a_2+a_3, b=b_1+b_2+b_3,
    c_3=ab+c_1+c_2,
    z_3=c_3+d*b_3+e*a_3.

This produces a valid triple, the same fixed d_i,e_i for all parties, and the correct shared product. Parties 1 and 2 reproduce their original gate calculations exactly: their local triple shares and the total d,e are unchanged. Proceed topologically; all occurrences of the same wire use the same completed share. It follows that the output is F_x(w',k') exactly. For every admitted w', every k' is consistent with V, including all broadcast checks and all global multiplication constraints. A native commitment H(ctx,k) or D may distinguish which candidate is correct, but no source-dependent correlation has been supplied to select it.

In fact there is an exact joint simulator for V alone, for all fixed w',k'. Sample opened-party input shares and all opened-party triple shares uniformly. At each multiplication gate calculate their d_i,e_i normally and draw independent uniform d_3,e_3. The latter are uniform even conditional on the preceding public transcript and the full fixed inputs, because the fresh residual a_3,b_3 are independently uniform conditional on the opened shares and previous gates. c_1,c_2 are independent of those values. Compute the opened-party output shares using the same formula. Induction through the circuit proves equality of distributions, including the entire public history, not just individual marginals. This simulator is classical PPT, with no programmable oracle or extractor. It is NOT a simulator for a successful WKEM: it simulates exactly the wrong, source-independent transcript.

In particular, for a fixed x and qualified w independent of the fresh DEM key, the joint distribution of (V,k,D,H(ctx,k)) factors as the simulated V times the conventional secret-key/DEM/commitment view. Giving the opener w does not instantiate a missing correlation between V and k. If Open could recover k in this candidate, an algorithm given the conventional key-hiding challenge and that fixed w as independent auxiliary input could simulate V and run Open. This is a conditional statement about key hiding under that auxiliary input, not a claim that DEM confidentiality alone implies key recovery resistance for every key-dependent ciphertext or that all source witnesses are independent of every native context. The DEM key is sampled after x and S for this candidate. For the hidden transcript alone, all k' are equally consistent even given w. Merely reconstructing an accepting MPC computation does not recover the actual k. Publishing a specific candidate output share to force equality leaks k on a qualified evaluation without making access to that share conditional on the original source. A hash commitment to the share instead leaves an independent preimage-opening operation.

## 3. Binding repair and its exact correctness problem

Attempt to repair the adaptive completion by adding domain-separated binding commitments to the actual hidden preprocessing shares, e.g. H(ctx,gate,a_3,salt). This forces the hidden masks to be the masks of the precomputed transcript (except for a hash collision). But with fixed d_3 and opened input shares, the hidden a_3 at a gate whose first operand is a raw witness input bit u is

    a_3 = u+u_1+u_2+d_3.

For two admitted original witnesses differing in u, the required a_3 values differ. The same commitment cannot be opened to both values under collision resistance, even with different salts. Consequently one fixed transcript with that commitment is not correct for both witnesses. The same statement holds at a gate whenever its hidden input share differs between completions, with the same d_3. This is a scope-specific correctness failure for this repair, not an assertion that every compiler necessarily has a witness-dependent first multiplication. A genuine source compiler must not quietly reduce all witnesses to a common preimage or restrict their allowed variation to avoid the issue.

Committing only to a witness-independent hidden native input share avoids this specific two-witness binding contradiction, but provides no way to open that commitment from the source witness. Revealing the share supplies k directly because the other two input shares are public. Hiding it leaves exactly the missing release operation.

One might make d_3,e_3 depend on the supplied w by publishing a program that recomputes the opened parties' views. The fixed-view simulator above no longer applies to arbitrary such programs. If the hidden triple shares remain adaptable, the same gate recurrence works for any k'; if they are fixed and hidden, the program must somehow give the opener the correct hidden masks for each actual input without leaking the native key. A publicly callable hash/MAC computed using a key known to all evaluators cannot authenticate that hidden share as having come from a unique original computation. No such program or joint proof was constructed.

## 4. Decision and handoff

Reject this fixed-view MPC route before code implementation: the proposed global consistency repair does not select the native key, while binding its adaptive preprocessing can destroy every-witness correctness. This is not another degree/basis, salt/graph or source-pad test, and the attack does not ask the adversary to expose a representation. It is an explicit derivation of the candidate's missing key selection equation using a complete consistent execution.

The next MPC-based candidate would need a new mechanism for *witness-dependent but setup-bound hidden correlation*: generate from x and k a serialized public object such that every original w determines a consistent hidden view whose reconstructed output is exactly k, and unauthorized computation of k reduces to an original certificate or independent justified hash/native break. The independent opened-view simulator above cannot supply that correlation. Do not rename it a conditional MPC preprocessing oracle or repeat the same fixed-view scheme with larger circuits/triples.

No code execution/checker (the recurrence and distribution argument are exact), no original source compiler/admission tests, no actual native signature, no full-public QPT security, no malicious setup/multicapsule proof. No qualifying release construction or ordinary PR progress comment. No impossibility claim for general hash-only WKEM.
