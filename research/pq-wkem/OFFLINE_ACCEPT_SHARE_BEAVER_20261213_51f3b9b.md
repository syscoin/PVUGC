# Offline accepting-share transport via Beaver multiplication — 2026-12-13

Nonqualifying construction/repair iteration. Actual start syscoin/PVUGC PR #1 head 51f3b9bddc9ecae155f72faadce05fd2c0462418, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata and last substantive comments including R153/R176/R177/R225; exact head REVERSE_SIMULATOR_TAPE_COUPLING_20261213_9bc77d6.md (blob ed2e81fe1baedb3d34e1084a462a48a9bac4f7fb) and STREAMING_TRACE_FS_CORRELATION_20261213_18c52a5.md. No new Core claims, no external research, no source fixture or native-endpoint changes. No claim of exhaustive archival novelty.

## Selection: transport an accepting additive share, not a common source tape

The missing ORIGINAL operation is to calculate a receiver's masked accepting output from the ORIGINAL authenticated evidence, such that combining it with a static dealer response reveals the same native cancellation capability for all qualifying witnesses. Unlike the previous reverse-simulator tape proposal, additive output reconstruction does not require different witnesses to open the same independently sampled commitment randomness or graph permutation. Unlike the R289 independent local label path, the intended repair uses a single global accepting-output share and a fixed response for a multiplication with the dealer's native secret. No independent per-occurrence label choices are proposed. Examine whether preprocessed two-party multiplication can eliminate the dealer's online dependence specifically at this accepting response. This is not another low-degree source-coefficient evaluator: the arithmetic identity below is a one-message conversion attempt for the final multiplication of an interactive secret-sharing protocol.

Keep R_x(w) the entire unchanged ORIGINAL relation, including all three independent OR grounds, exact authenticated admission, claim relevance, ancestry, maturity/depth/work, and window. We use an abstract polynomial arithmetic circuit for its Boolean result; no claim to have implemented or audited that verifier. Let context u bind all prescribed fields, fixed native VK/message, capsule ID, replay/deadline/reset and R225 slot-global or genuinely activation-bound native endpoint. Encode sigma_cancel injectively in field words s_j (or use the field word as a key masking the exact sigma by a domain-separated XOF, not as a substitute native credential). Arithmetic below works in any finite field with at least two elements; for security discussion take a field of cardinality at least 2^lambda. Dealer D knows s and not w; evaluator E knows qualifying w only at Open time. Any dealer preprocessing must be classical PPT and serialized, all of E's state in the public capsule. An actual interactive dealer is forbidden.

## Attempt A: freeze a single accepting multiplication response

For additive shares of x,y and an independently dealer-generated Beaver triple a,b,c=ab, write v=v_D+v_E. The standard multiplication opens d=x-a, e=y-b, giving

    z_D = c_D + d b_D + e a_D
    z_E = c_E + d b_E + e a_E + d e.

The sum is c+d b+e a+d e=xy. D could send fixed d_D=x_D-a_D and e_D=y_D-b_D when D's input shares are static. The remaining dealer multiplication response is in general adaptive: its variation between two honest inputs is b_D Delta d+a_D Delta e. At a gate whose reachable opening pairs affinely span the plane, a constant response for *all* honest inputs requires a_D=b_D=0. This need not be true at every gate of a particular verifier; no such assertion is made. Setting a_D=b_D=0 forces d_D=x_D and e_D=y_D in this protocol, exposing any private input share used there. Thus one cannot simply remove the interactive multiplication messages gate by gate with arbitrary nonzero private masks.

However the final multiplication is x=s (one secret word), y=R_x(w). The dealer only needs to supply the response when y=1. This is a genuine change to the offline conversion: there is only one accepted value of y, even though the authentic witnesses and earlier execution traces vary. Choose x_D=s, x_E=0, a_D=s so d_D=0; choose random a_E,b_E, set b_D=0; let c=(s+a_E)b_E, choose c_D uniformly and c_E=c-c_D. Dealer freezes the accepting response at e*=1-b_E and d*=-a_E:

    U = c_D + (1-b_E)s.

Build can serialize a_E,b_E,c_E,U, public native checking data and context without knowing w. For honest accepted R=1, reconstruction gives z_E=c_E-a_E b_E (the e a_E and d e terms cancel); z_D=U, so U+z_E=s. No private tape transport or common witness required. This would be correct for *every* witness if one could cryptographically constrain the receiver's use of these shares to acceptance.

But raw public reconstruction is simply

    s = U + c_E - a_E b_E.

It does not consume R, e, an input share, a source hash preimage, or any proof at all. The equation follows immediately from the specified setup even when x is FALSE. All field arithmetic is public. For multiple words independently repeat, and decode sigma; for the key variant unmask the frozen native signature. Therefore this concrete Build cannot be repaired by placing an honest-code verifier before the reconstruction. It breaks even if the honest evaluator has a perfect original-source verifier. No attack is claimed on an interactive Beaver protocol with private parties. No artificial source or target-prefix test was needed.

## Attempt B: hide the accepting opening, preserving additive transport

Instead choose a_D,b_D nonzero random, retain x_D=s,x_E=0. Let a_E,b_E,c_E be public receiver preprocessing shares; D publishes d_D=s-a_D, hence d*=d_D-a_E is fixed and public without revealing s by itself. Keep b_D private. At an accepting y=1, e*=1-b_D-b_E is fixed for this capsule but unknown to the receiver before an authenticated execution. D can still freeze

    U = c_D+d* b_D+e* a_D.

The receiver reconstructs

    z_E(e)=c_E+d* b_E+e(a_E+d*)
    s= A+B e*, where A=U+c_E+d* b_E and B=a_E+d*=d_D.

This identity is exact, for the standard multiplication, independent of the representation of the source verifier. The explicit mathematical repair of A is to choose B nonzero and withhold e*: public final reconstruction no longer collapses to a constant raw secret because the accepting opening is hidden. Build samples a_D conditioned on s-a_D != 0 (or chooses B uniform nonzero and sets a_D=s-B), a_E,b_D,b_E,c_D independently, computes c_E and U as above. It knows e* and s. This is classical PPT and all published field quantities are well-defined, including on FALSE instances.

Now an honest evaluator needs e=e_D+e_E with e_D=y_D-b_D and e_E=y_E-b_E, for shares of the actual source result y. If y_D is a fixed dealer share then it can publish e_D. For an accepting execution y_E=1-y_D. The exact missing public operation becomes

    D_source(C,u,w) = y_E = 1-y_D   for every R_x(w)=1,

without allowing arbitrary QPT recovery of y_E on FALSE or hard-TRUE in the complete public view. The dealer's share y_D must be correlated across the preceding computation, not independently invented by the evaluator. If y_D is public, e* is immediate from e_D and the receiver can choose y=1 by hand. If y_D is private and the evaluator can traverse a publicly labeled masked circuit with inconsistent occurrence choices, this is R289 again; reject that subvariant without testing. If E receives an actual hidden authenticated output share via interactive MPC, the offline requirement has been violated. An honest-code source check prior to evaluating z_E does not restrict an adversary who obtains e* by another method.

The final response can be an actual noninteractive linear output transport, but it does not implement D_source. In fact B is public and invertible, so for this proposed Build the maps

    e* -> A+B e*,         s -> (s-A)/B

are efficient mutually inverse maps in the same full public view. If using one key word, exact key recovery and exact accepting-opening recovery are equivalent. If using independent native words with a common e*, any nonzero coefficient suffices for the inverse from the corresponding exact word. One must still account for auxiliary information from the other words and checking data. If a public source decoder supplies e* with the requested arbitrary-recovery-to-ORIGINAL-certificate reduction, the multiplication is unnecessary: use e* itself as the capsule mask key with the proper joint simulation. If that decoder does not have this property, the multiplication adds none. This is a reduction between exact recovery tasks for these explicit equations, not a general impossibility for MPC-based WE. Native accepted-signature forgery is separate; no inversion from an arbitrary alternate valid signature is inferred.

## Check of a digest-indexed repair before implementation

Can e* be recovered from a witness-specific pair of shares rather than fixed y_D? Set y_D(t)=y_D+H(u,t) and y_E(t)=1-y_D-H(u,t) for a full canonical original trace t; use the analogous rerandomization b_D(t)=b_D+H(u,t), b_E(t)=b_E-H(u,t), so e_D(t)=e_D and e_E(t)=e_E. This changes both party states without changing the final accepting opening, and differs from a common-tape requirement. But the receiver's actual y_E(t) still includes the same unknown -y_D. Publicly canceling the digest recovers that fixed share. If H uses a public trace digest with no secret, it imposes no source relation on a raw holder of the share; if its key is secret, the dealer has not supplied the actual evaluator of it across future t. Also a rerandomized b split would require corresponding triple corrections preserving c=ab and the frozen response; the displayed transformation alone does not supply them. Therefore do not promote this proposed rerandomization to a working repair. The attack on the first fixed response is unchanged and the second needs the original missing correlation. Do not repeat with alternative fields, more triples, or larger source fixtures.

## Simulator and handoff

The standard private-party MPC simulation interface is not a simulator for this offline public capsule. In Attempt A the public response and receiver preprocessing reconstruct s, so any hybrid discarding the correlation is distinguishable directly (e.g. exact message/native checking for the recovered word sequence). In B, the desired joint simulator would need to sample all public receiver shares, U,d_D, source computation transcript or encoder, native VK/message, mask/capsule and correlated auxiliary/sibling data while retaining the e* correlation for arbitrary qualifying original w. Marginal simulation of isolated views, or an independent QROM label lemma, cannot establish this. The source-dependent decoder plus that joint simulation is the next missing operation, not another multiplication response. A future MPC candidate must supply actual one-message preprocessing of a globally authenticated original output share, with a new mechanism avoiding local-label splices and not requiring the receiver to access a private party or secret evaluator. Do not revisit the static accepting-gate response by itself.

This was an analytic preflight of explicit one-message conversion equations and a repair; no tests run, since A is algebraically broken and B's essential decoder is absent. No working original Build/Open, full-public QPT FALSE/hard-TRUE recovery or native-forgery argument, malicious setup/pre-funding correctness, sibling/retained-source-coin proof, or genuine source evidence fixture. No ordinary PR comment. Unique note path checked absent at exact start (404); PR head reread unchanged before create. Contents API lacks expected-head parameter; append only and verify returned commit and exact bytes, preserving concurrent work.
