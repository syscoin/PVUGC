# Source-witness special-soundness adaptor preflight — 2026-11-28

Nonqualifying, static construction/repair attempt. No completed hash-only ORIGINAL release.

## Selection, provenance and precise target

Actual starting syscoin/PVUGC PR #1 open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 1c75d35f829d2df14788a0a66e07d927455d9e72. Read PR metadata, recent substantive PR comments through R225, head commit metadata, and exact-version SOURCE_SEPARATOR_RECTANGLE_PREFLIGHT_20261128.md, blob 81697589a180c8475e8a17f85c0e964e95d39328. Rechecked same head and new path absent (404). No external web/literature, other repository access, agents, code tests, or new Core source claims. This note contains the actual symbolic preflight.

Missing operation: before the future ORIGINAL source evidence exists, Build must publish a serialized classical-PPT capsule that enables every qualifying original witness to release the same frozen native cancellation signature, not just certify that a release should happen. Full-public arbitrary QPT security and all three original OR grounds remain required.

Mathematical change considered: replace independent intermediate wire/assignment labels (R289 splice, most recent exact separator joins) entirely by a single fixed first proof message and two challenge responses. Use special soundness as a public extractor, rather than treating a proof verifier as a secret gate. The prospective adaptor would give Open the ability to compute a second response to the fixed message from any original witness, and a public extraction map would yield the exact native signature from the response pair. A globally fixed commitment and challenge transcript is meant to remove the independent-label mixing attack. The question is whether ordinary hash-only proof commitments and OR composition supply this operation, without assuming an adaptor. This is not a degree/basis/hash-placement variation or a separator table compression.

## 1. Necessary equation and actual attempted compiler

Let N(vk,m,sigma) check the exact safe native cancel authorization; let W(x,w) be the unchanged bounded ORIGINAL verifier. For a relation R, write a three-message proof as (a,e,z) with verifier T_R(statement,a,e,z); write Ext_R for its special-soundness extractor on two accepted transcripts with the same a and distinct e. Assume for the diagnostic that Ext is public, deterministic classical PPT and exact. No claim that an actual proof for all these relations has been instantiated or that such an extractor automatically gives a QPT theorem. This idealization gives the proposed adaptor favorable conditions.

A genuine special-soundness release would need:

    Build(x,vk,m,sigma) -> (a,e0,z0,aux)
    Open(x,C,w) -> z1 at a fixed e1 != e0
    Ext((a,e0,z0),(a,e1,z1)) -> sigma

where z1 is computable with every W(x,w)=1, not by anyone who only knows C. Ext must output the native capability rather than merely w or a proof of possession; if it outputs any valid alternate signature, separately specify recovery vs forgery and safety. All public data must bind context, claim, native outpoint/message and capsule ID.

First try the standard OR-proof construction for N OR W, with challenge space an additive finite group, and component challenges satisfying e_N+e_W=e. Knowing sigma, Build chooses a genuine first message a_N and a response at e_N0. It generates a simulated accepting W transcript (a_W,e_W0,z_W0) with no w. Publish the resulting accepted OR transcript at e0=e_N0+e_W0. This is an executable description at the abstract Sigma-protocol level; it does not depend on enumerating witness states.

For a fixed a=(a_N,a_W), a second accepted OR transcript at e1 has e_N1+e_W1=e1. If the challenges differ in the W component only, then

    e_N1=e_N0,
    e_W1=e_W0+(e1-e0).

Even granting an efficient witness-assisted algorithm to answer this new W challenge for the simulated a_W, Ext_W returns w', which is allowed to be the original witness or another W witness. There need not be any new native transcript information at all: z_N1=z_N0 is a valid choice. This supplies no native signature recovery from the pair. In a conventional proof with native honest-verifier zero knowledge at the given challenge, the entire one native transcript has a simulator independent of sigma; attaching a separately generated W response does not invalidate that simulation. This is an exact distribution argument when the component transcripts are independently generated conditioned on the public statement/challenges and their simulation is exact; with computational HVZK it would instead need a compatible joint security argument. No QPT lifting asserted.

If a second transcript is instead forced to change the N challenge, then the desired Ext_N is available, but generating z_N1 is the missing native-response adaptation. The independent source proof carries no operation that changes the native response. Fixing total challenge and changing the W share merely imposes a new N challenge algebraically; it does not construct its response. Replacing addition by XOR has the same challenge-split property.

An AND construction with common challenge e forces both N and W challenges to change, but Open still has to answer N for a_N. Moreover ordinary AND-proof honest construction already needs a W witness before Build unless the protocol's first message/first response can be simulated for the fixed challenge. Granting that simulation does not help answer a second N challenge. Repetition and Fiat-Shamir do not add native-response adaptation. FS gives a way to derive or bind the challenge, not a method to produce a new valid response to the fixed commitment.

This identifies the exact point where the proof-composition candidate fails even if the underlying source verifier and proof system are made ideal. No attempt to modify the ORIGINAL relation to a proof of knowledge of the native signature.

## 2. Try a crossed commitment rather than independent proof components

To escape the preceding factorization, consider a joint hash-committed MPC-in-the-head-style first message. Build commits to all fixed party views v_i with c_i=H(domain,context,i,r_i,v_i), publishes the accepted opening subset for challenge e0, and reserves the openings required by challenge e1 as the source-dependent adaptor. Extraction would combine the views and recover sigma. This has one joint transcript, not an OR-proof that can extract the wrong disjunct. This is a concrete choice of carrier, not a claim that a particular MPC-in-head protocol has been implemented.

For ordinary binding commitments, each unopened commitment has a fixed underlying (r_i,v_i) chosen during Build. For e1, every newly exposed i must be opened to its original view or to a colliding preimage (assuming canonical encoding). The actual future original evidence may contain any qualifying witness/trace, and in general has no correlation to the independently sampled r_i or to those fixed views. Thus there are two attempted implementations:

* Publish the full openings or their ordinary hash-derived seeds. Then an outsider can answer e1 as well, and extraction releases sigma without a source witness.
* Keep the openings hidden. Then Open needs an actual serialized correlation from w to the fixed openings; a call to the public verifier or a proof of W does not calculate those values. Changing the view to reflect the supplied w after the first message is fixed would require an alternate commitment opening. Ordinary binding hash commitments provide no such operation.

For a more explicit diagnostic, suppose r_i is a fresh uniform lambda-bit salt, independent of w conditional on x and independently committed before w is used. Even if the committed view v_i were public, recovering r_i from the commitment alone is an ordinary random-oracle preimage search over salts in the ideal model. If the salt is concealed this way, the identical search remains for an authorized witness holder given no extra correlation; using an actual W witness does not change the target or shrink the salt search space. Conversely, computing the salt deterministically from x and public proof data before Build makes it public, while computing it from the complete future witness during Build is unavailable. This diagnostic assumes a single independent commitment and does not prove an arbitrary joint random-oracle impossibility. It rejects this specific construction without a parameter sweep.

One might introduce a source-witness-adaptable equivocal commitment in place of the ordinary hash commitment. But this is precisely the missing operation: Build must generate one commitment with an opening derived from the native signature and another opening computable by every actual W witness, with public extraction yielding the native capability. Claiming such a commitment is available from hash binding, or introducing a retained equivocation trapdoor, would be circular or outside the scope. A trapdoor that lets the setup simulate a source proof is not automatically a trapdoor that gives genuine future witnesses the required fixed native opening. No such commitment was constructed.

## 3. Simulator and disposition

The independent OR transcript variant admits the ordinary one-native-transcript simulation under the stated independence premises, precisely because no native response adaptation occurred. It therefore has no demonstrated release correctness. The crossed commitment variant has a possible extraction map from a complete accepted transcript pair, but no honest Open algorithm supplying the missing views from actual original evidence, so a joint full-public simulator cannot be completed. If one supplies public opening seeds, a straight-line outsider gets the same complete pair. No adversary query log, volunteered representation, classical rewinding or private evaluator has been invoked as an alleged QPT reduction.

Do not continue by choosing another proof challenge length, number of MPC views, proof hash, Fiat-Shamir salt, or source trace fixture. A genuinely different continuation would require an independently constructed source-dependent response adaptor: for every original w, recover the specific hidden native response or hidden commitment opening needed by the fixed first message, without allowing public simulation of that response on invalid evidence. This is not supplied by ordinary special soundness, proof recursion, OR/AND composition, or public proof verification. In particular, extraction of a source witness from a forged proof would not by itself release the fixed native signature. Keep the two requirements separate.

No claim of general impossibility for hash-only WE or for a source-specific construction. No practical original Build/Open, full-public QPT proof, hard-TRUE unauthorized recovery reduction, malicious setup, multi-capsule composition, native endpoint theorem, or qualifying missing advance. The three ORIGINAL challenge grounds, actual source authentication/maturity and R225 slot/activation binding remain unchanged. R316 remains a stale-reference coverage regression only. No ordinary PR comment or completion.
