# Source OR-transcript fork release preflight — 2026-12-01

Nonqualifying construction/repair attempt. No completed WKEM, no ordinary PR comment, no notification.

## Selection and provenance

Actual starting PR #1 head 71aaa6446f9059dca9cee342ab1fe829e8040a7a, syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, exact head commit file metadata and SOURCE_SEEDED_ROW_INVERSE_GARBLING_PREFLIGHT_20261201.md (blob 98df9c39811076cad2cfe6b6da766732b4102d89). Destination absent at this head (NOT_FOUND 404); rechecked unchanged PR head. No external research, other repository access, local executable checker, subagents or timing claims. This is a static mathematical preflight.

Missing operation is still classical-PPT Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) for the complete original three-ground relation V_x, with the identical precommitted native cancellation capability for every qualifying witness. Security is FALSE full-public and hard-TRUE recovery/accepted-forgery reduction against arbitrary QPT. Native VK/message, source/claim commitments, auxiliaries and sibling capsules are part of the actual view.

Mathematical change selected: abandon source-dependent garbled row generation and transferable intermediate labels altogether. Instead attempt an adaptor based on a fixed public proof first message, a dealer-produced transcript, and a source-witness-produced second transcript, with the capability recovered by special soundness across the two transcripts. The nearest recorded splice attack on reusable wire labels is not literally applicable: there are no wire labels, no per-gate corrections, and the proposed extractor checks a single common transcript prefix. This is a different possible carrier, not a claim that it supplies the missing cross-branch extraction property. Preflight checks whether ordinary hash commitments plus OR composition actually implement it before building a full source proof system. No new source assertions.

## 1. Target transcript adaptor

Let N be a relation for knowledge of the fixed native capability, with public statement y containing the context and native VK/message; let S be the original source relation V_x. An attractive target is:

    C = (x,y,a,e,z,aux)
    (e',z') = Adapt(C,w)
    sigma = Ext(x,y,a,e,z,e',z')

Here a is the first message (fixed before future source evidence), (a,e,z) is the dealer's accepting transcript, and (a,e',z') is an accepting transcript with e' != e. Adapt is ordinary public classical computation on C and an original certificate w. Extraction should return the dealer's exact sigma, not merely an arbitrary native signature or a source witness. Security requires that no unauthorised extractor or native forgery succeeds from the complete public capsule. A standard proof-of-knowledge extractor invoked by honest Open on two explicitly available transcripts would avoid rewinding the adversary. It is the availability of the second, appropriately coupled transcript that needs construction.

For this preflight, generously grant a source protocol in which any actual original witness can produce a response for any desired source challenge under the already fixed source first message. In reality this is itself nontrivial for a simulated first message from a hash-based commitment proof. Granting it deliberately isolates whether standard OR composition could supply the native release even if the source response problem were solved.

## 2. Challenge redistribution in an OR transcript

Write a=(a_N,a_S). For ordinary binary OR composition using additive challenges in an abelian challenge group E (XOR is enough), the dealer transcript is

    e_N + e_S = e
    Accept_N(y,a_N,e_N,z_N) = 1
    Accept_S(x,a_S,e_S,z_S) = 1.

The dealer knows the native witness, simulates the source response, and constructs the native response. Consider all ways of adapting the local challenges when a source witness becomes available.

A. Reuse (e_N,z_N) and choose a fresh source challenge e_S'. Under the generous source response grant, set z_S' to the corresponding accepting response and define e'=e_N+e_S'. Then e' differs from e but the native branch has exactly the same transcript. Ordinary OR special soundness can extract from the source branch if it has the applicable local special soundness; it cannot apply native special soundness to two identical local native challenges. Changing the global challenge does not imply a change to the native challenge. This is true even when every original witness can produce the alternate source response. It is not a solution based on a different proof distribution.

B. Keep global challenge e fixed, replace e_S by e_S' != e_S. Then necessarily e_N'=e-e_S' != e_N. Native special soundness would now be useful, but only if a second accepting z_N' is available. In a generic OR proof, the source response relation is independent of z_N'. Nothing in the challenge split computes it. The required concrete public map is

    z_N' = T(C,w,e_S',z_S')
    Accept_N(y,a_N,e-e_S',z_N') = 1.

If T exists with this correctness and the required extraction, T followed by native special soundness is precisely a public original-source release. Standard OR composition provides the challenge arithmetic, not T. A function computing the second native response for arbitrary challenges without w would instead let anyone obtain the native witness by special soundness.

C. Change global challenge and both local challenges. If native local challenge stays unchanged, this reduces to A; otherwise it retains exactly the missing response in B. Fiat-Shamir hashing the common first message/context into a global challenge can restrict permissible redistributions but cannot create z_N'. Changing the native first message to permit an independently generated response destroys the shared-prefix premise of native special soundness.

Thus this candidate must construct a genuinely cross-branch response coupling or a different extractor, not simply use OR composition with a stronger source proof. No conclusion about all proof adaptors or all witness encryption follows.

## 3. Explicit hash-only two-response construction and attempted repairs

To make the extraction issue concrete, use a length-L byte string sigma (the entire fixed native capability). Choose a uniformly random L-byte share u and set v=sigma XOR u; choose independent lambda-bit salts r0,r1. Use injective domain-separated encodings with the actual claim/capsule/native context ctx. Define

    c0 = H(ctx,0,r0,u)
    c1 = H(ctx,1,r1,v)
    C  = (x,y,ctx,c0,c1,0,r0,u).

A native two-response checker accepts challenge i only on an actual opening (ri,share_i) of ci. Its exact extractor XORs the two shares. This is a literal polynomial classical Build, and it pins the recovery target to sigma at honest setup. It is not by itself an implementation of the required source Open, nor a full-public hiding proof. In particular y can have nontrivial correlations with sigma.

Repair 1 (source-produced alternate actual opening). Try to make public Adapt(C,w) give an actual second opening (r1',v') to c1 for every qualifying w. It is tempting to let different witnesses produce different salted second openings and extract via a witness-dependent normalization.

There is a precise collision-resistance test before attempting such normalization. Consider the honest correctness experiment retaining the dealer's opening (r1,v). If a classical honest Adapt on a qualifying w returns an accepting (r1',v') different from (r1,v), these two injectively encoded inputs are a hash collision. A reduction simply samples the honest Build, retains r1,v, runs Adapt on the supplied qualifying original certificate and outputs both hash inputs if distinct and accepted. For a distribution of efficiently supplied qualifying certificates (or nonuniform fixed certificates on a chosen instance sequence), nonnegligible probability of that event gives a collision finder. This also applies if Adapt is QPT, without observing its internal state, provided it returns a classical actual opening. This is a straight-line correctness-experiment statement; it makes no claim about preimage extraction from arbitrary native forgery or about all hard-TRUE instances. Neither a concrete SHA proof nor a programmed oracle is used.

Consequently, in the actual-opening repair, except for collision events Adapt must return the *dealer's exact* salt and second share. The latter immediately releases sigma. A source witness may have arbitrary different states, but a single ordinary binding hash commitment cannot turn those into distinct valid native openings without this collision. Deriving the dealer's actual opening from arbitrary original evidence remains precisely the missing operation. No reason is known for the independently established original certificates to be collisions of this additional setup hash. Do not postulate such collisions as part of the original relation.

Repair 2 (disjunctive response checker). Change challenge 1's response grammar to a tagged union:

    (native,r,v): accept iff H(ctx,1,r,v)=c1
    (source,w):   accept iff V_x(w)=1.

This is now an actual polynomial public alternate-response algorithm, returning (source,w), for EVERY qualifying original witness, without a common source preimage. It avoids the ordinary hash collision requirement by changing which condition is checked. But the two-transcript extractor has different cases:

    Ext((0,r0,u),(native,r,v)) = u XOR v
    Ext((0,r0,u),(source,w))  = ???

The second input contains no native opening; the first input is public. The standard XOR extractor has no second share. One cannot use an arbitrary source-dependent v_w without an additional equation enforcing v_w=v (or an independently constructed decoding mechanism with the same result). Using w as the response also gives source verification exactly, not cryptographic release. In a noninteractive proof variant that hides w, ordinary OR extraction still may return a source witness and need not recover the native opening. The explicitly typed checker exposes the same issue without relying on any proof-system assumption.

Repair 3 (mixed response): require both an original source certificate and an actual opening of c1. This restores native extractability but Open must already know the opening. Requiring a source proof of correct native opening merely changes the witness relation. It does not explain generation of the opening from original evidence alone. A public checker cannot be mistaken for a public generator of the checked secret response.

The one-commitment diagnostic is not a proposal to require a globally canonical source witness. Only the exact precommitted native opening is pinned; the original certificates remain diverse.

## 4. Joint distribution and security preflight

The disjunctive response simulation is explicit given a source witness: copy the public challenge-0 transcript and append the source-tagged certificate. It needs no native response, so it gives no extraction of sigma. Conversely the native opening simulation that samples a fresh salt/share and programs H at that point to match the already published c1 is NOT an honest public algorithm; even a QROM simulator with legitimate programming rights cannot be used as Adapt. The first response is correlated with the second share via sigma, and y may bind sigma or its signing key. An independent-hidden-share or marginal transcript-hiding argument does not account for the real joint view. No QROM indistinguishability or arbitrary-recovery theorem is proved.

A viable next adaptor must exhibit one jointly sampled fixed first message and actual transcript algorithms satisfying both:
(i) a public source-witness-specific response transformation that changes the native-relevant challenge while maintaining the extractor's shared-prefix conditions, or an explicit different cross-branch extractor that recovers exactly sigma from the source response and public transcript;
(ii) an independently justified simulation/reduction for the actual full capsule, including native VK/message and all related data, not merely special soundness for whoever voluntarily supplies two transcripts.

For (i), the checker must do more than recognize the source proof or put it in an OR branch. For (ii), the honest extractor's existence alone does not bound arbitrary QPT recovery or accepted forgery, and ordinary extraction of a source witness from proof transcripts is insufficient. No assumption named 'source-equivocal native commitment' or 'cross-branch special soundness' will be counted as construction until the algorithms and reduction are instantiated. Reject ordinary OR challenge redistribution and independent disjunctive hash-opening variants without scaling fixtures. This note did not establish a new secure primitive.

## 5. Composition boundary

All original premises remain unchanged: independent BTC greater-work, finite authenticated burn refutation, and qualified Syscoin inconsistency/tag-fault grounds; strict contextual canonical tags and actual claim-prefix/maturity coverage, R316 coverage regression only; R225 choice of slot-global veto versus native activation binding; N-of-N setup erasure, correctness and DA before funding with no online release authority; same-message native forgery and malicious auxiliary/related-capsule handling. No source verifier, native signature or endpoint was implemented or rechecked this run. No generic impossibility, deployment claim, or completion claim.
