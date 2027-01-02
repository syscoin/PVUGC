# Source-controlled planted search transport — 2026-12-08

NONQUALIFYING static construction/repair preflight. No original-source release or security result.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start and rechecked head 5715818c7ae84a72d5c30dd5e2ed7866732b6fc9. Read head commit's single-file patch SOURCE_MASKED_BOOLEAN_TRANSITION_PREFLIGHT_20261208_ed51115.md and exact-version SOURCE_SESSION_REKEY_PREFLIGHT_20261206_0fbc0bb.md (blob 624d31ebd59e0b89b45c0506d89daf489fc5c036), SOURCE_SIGMA_TRANSFER_PREFLIGHT_20261206_eefe764.md, recent substantive discussion through R225. Narrow commit searches for planted, frontier, reconfiguration returned no matches; not proof of novelty. Unique new path absent at start SHA (NOT_FOUND / HTTP 404). No whole PR diff, web, outside literature, new Core claims or source tests.

Missing operation: serialize classical-PPT Build_inc(x,S) and public Open_inc(C,w)=S for every qualifying ORIGINAL w; protect the same exact frozen safe native capability S under arbitrary full-public FALSE/hard-TRUE recovery and accepted native forgery. R_x(w) denotes the complete original relation, including all three sufficient grounds, relevant anchors, actual authentication, finite burn refutation, applicable LC maturity and claim/window binding. Grant a public polynomial verifier for the preflight, not an implemented source compiler.

The mathematical change being tried: transport a **complete valid original witness** into a planted search instance whose secret endpoint is a fresh wrap key, through a succinct public reconfiguration graph. Unlike R289's per-occurrence labels, the proposed path starts at a complete witness, every source-side transition checks the full relation, and the endpoint is the SAME planted key. Unlike the previous masked deterministic transitions, the target is a preimage search endpoint, not a public Boolean complement or an accepting wire label. No local secret shares are issued. Test whether public local validity and search-to-search reductions can produce a *constructive witness-preserving path*, not merely prove that it exists. This is a diagnostic of a proposed transport, not replacement of the original witness by a hash puzzle.

## 1. Actual succinct graph candidate; connectivity is not transport

Let k be uniform in {0,1}^lambda sampled by Build; y=H_1(ctx,k); D=S XOR XOF_2(ctx,k,len(S)). Hash domains distinct. Native public data and ctx are included. The candidate publishes y,D and the following graph predicate, in ordinary executable form. Vertices are tuples (w,z,b), with z in {0,1}^lambda, b in {0,1}, and a fixed bounded padded original evidence format for w.

    P(w,z,0) = R_x(w)
    P(w,z,1) = [H_1(ctx,z) = y]
    Edge(u,v) = P(u) AND P(v) AND [u,v differ in one bit].

Start at (w,0^lambda,0). On every TRUE witness w a path to (w,k,1) EXISTS of length <= lambda+1: flip the appropriate z bits, then switch b. It exists without changing or normalizing the original witness. The graph is polynomial-size as a serialized circuit, despite exponentially many vertices; Build knows k and the target. FALSE has no source-side start. If Open could efficiently find the path, it could unwrap D at its first b=1 vertex. This is a precise candidate, including actual Build, but not yet a functional Open. The tempting inference that a short path and efficient edge tests provide efficient witness-to-key transport is incorrect.

For any candidate first transition across b, the very same z must satisfy H_1(ctx,z)=y. The source-side graph permits ALL z for the valid fixed w. Its neighborhood gives no information selecting the right next z bit. In fact one can choose any z on that side with a path of length <=lambda; getting to a target is still preimage search. Including w in the graph description, giving its verifier transcript, or permitting polynomially many queries to R_x on other strings does not insert any k correlation.

Restricted correctness diagnostic: in a classical ideal random-function experiment take H_1 output length 2lambda and independent XOF_2 (or a random function of the required output length). Fix any qualifying (x,w) independent of fresh k; grant S and all other independently generated source/native data to the search routine. Thus it sees y and the exact pad D XOR S. Sample k uniformly, sample the two outputs independently and program the two functions at their domain-separated k inputs. Until a query at k, the functions at other inputs are independent of k; neither graph description nor public checks add other k-dependent bytes. An adaptive classical q-query routine hits k or guesses it as endpoint with probability at most (q+1)/2^lambda (count the final candidate test). A different preimage of y among queried or guessed candidates adds at most (q+1)/2^(2lambda). This follows by lazy sampling, or by running against unprogrammed functions first and union-bounding the queries/output against the independent uniform k. The estimate is about this particular serialization and honest classical-PPT path finder, not a QROM theorem, nor a concrete SHA proof. Even granting plaintext does not make the graph path finder work. No arbitrary-attack proof is needed to reject a candidate whose required honest algorithm cannot follow the promised path in its proposed ideal model. No claims about the entropy of actual native signatures (k is independently sampled).

An alternative endpoint predicate [Verify_native(M,z)=1] does not improve this: for an independent native key it asks the honest witness holder to produce an accepted signature. Under the corresponding native unforgeability assumptions, an independently available source certificate alone does not do that. Giving the signature as a public target vertex trivially gives recovery. There is no need to treat alternative accepted signatures as equivalent to exact S. Neither endpoint change implements the desired transfer.

## 2. Concrete repair: guided planted-prefix edges

Try replacing free source-side moves in z by forward prefix moves whose correctness can be efficiently decided. Build knows k and can compute, for i=1..lambda, commitments

    c_i = H_3(ctx,i,k[1..i]).

Use vertices (w,p), where p is a bit prefix, and a forward edge appends b iff

    R_x(w) AND H_3(ctx,len(p)+1,p||b) = c_{len(p)+1}.

Build publishes the c_i and ordinary circuit code. Starting from empty p, a valid w tries both bits; barring hash collisions this yields k in lambda steps and exactly S. Domain-separated hashes and 2lambda-bit commitment outputs make the functional collision probability negligible in the ideal model. This is a serialized, functional repair of the search obstruction, without requiring a hidden evaluator or a common original witness.

But the same public equality tests can be performed without satisfying R_x. The c_i are independently readable from the full public capsule, so anyone simply tests the two possible extensions directly. This recovers the entire wrap key on FALSE, and on hard-TRUE without a certificate. It is NOT a hash inversion or collision attack: the supplied prefix checks reduce search to two evaluations at each step. The original validity check in the edge predicate has no control of raw recovery. Public salts per prefix do not change the attack; the attacker evaluates both candidates with the supplied salts. Keeping a salt for the first edge hidden would remove the attack only if a real source-controlled mechanism supplied it. Salt derived from preceding bits has the same bootstrap problem; the initial prefix is public. No fixture implementation warranted for this algebraic failure.

## 3. Repair target: source-dependent path guidance, not ordinary local verifiability

To make the *path search* route different from the previous total-table/label approaches, one might try a compact globally witness-dependent guidance value for each planted-prefix comparison:

    G_i(C,w,p,b) = [p||b = k[1..i]] for all R_x(w)=1,
    with no source-independent access to the comparison.

A particularly direct hash proposal sets s=H_4(ctx,canonical(w)) and replaces c_i with

    c_i(s) = H_3(ctx,i,s,k[1..i]).

Given these commitments for its session the opener can follow the prefix path; a different session need not share any intermediate data. However Build precedes the unknown future w. An explicit table of all session commitments has exponential worst-case size, and merely serializing the generator with k in its code gives the planted key outright. Public rekeying of a common unmasked prefix test likewise gives the source-independent test; this is the previously recorded session-rekey attack unchanged. Reject those variants without implementation. Deriving s by hashing the full original witness does not give Build a way to compute hidden-key-dependent session commitments without exposing k. Even if there were a compact evaluator for c_i(s), it must restrict generation to qualifying ORIGINAL sessions: a routine accepting arbitrary s can choose its own s and reconstruct k from its outputs. Publicly verifying w then calling a public unconditional generator is bypassable. Requiring a hidden server to perform the check is outside scope.

The specific missing operation on this search-transport path is a compact source-controlled **prefix-guidance generator**, generated witness-free and tied to k, with a jointly simulatable public representation; or another actual search-preserving reduction mapping each original w to the planted target. Connectivity, short path length, proof-of-reachability, existence of a witness to an OR relation, and oracle-aided search do not construct it. Do not assume G_i as a new primitive: its lambda sequential applications already implement common-value release. A full public simulator must account for the correlation of every comparison, y,D, native VK/message, auxiliary data and related capsules, including invalid prefixes and mixed sessions. Replacing each comparison by an independent bit or simulating only an honest path is not that proof. Arbitrary QPT recovery need not exhibit any graph path or oracle log. No generic complexity impossibility inferred.

This iteration was static: no agents, native cryptographic test, or checker invoked. It rejects the proposed graph at the witness-preserving search step and the concrete guided repair at its public prefix disclosures; do not repeat with larger graphs, more hash bits, more elaborate paths or prefix enumeration. A different candidate needs a genuine cryptographic source-dependent transport rather than another existence-to-search inference.

## Preserved scope

All three independent original grounds: relevant same-anchor strictly greater exact BTC work, finite authenticated missing/invalid burn, and qualified SYS inconsistency/tag fault at actual LC depth. No greater SYS work, additional notary, independent puzzle as challenge, retained source secret, online issuer, lattice/DL fallback, new opcode or on-chain source verifier. R316 coverage-only; R225 explicit slot-global veto or activation-specific native message remains necessary. Preserve carrier/tag typing, original ancestry and relevance, complete claim/replay/graph binding, one-honest erased N-of-N distinct from challenge parties, pre-funding correctness and DA, network assumptions, malicious setup/abort, every-witness opening of all contributions, source-coin retention, sibling capsules and selective openings, joint full-public FALSE/hard-TRUE QPT recovery and accepted-native-forgery including same-message alternatives. No qualifying result or ordinary PR comment.
