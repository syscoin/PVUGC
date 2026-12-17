# Unique proof tokens as a common release route
2026-12-17 UTC. Bounded analytic construction/repair preflight; nonqualifying.

## Continuity and selection

Actual PVUGC #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, start e687cae751a7ae04dbbcae72a2aa5c1d6c787996. Read recent substantive discussion through R225, exact latest PUBLIC_SECTION_TRANSPORT_20261217_d6572dd.md (blob 86eb3623eccbeaa02c004e8f6e29cecf45ef83cf), and WHOLE_TRANSCRIPT_COIN_SWITCH_20261216_6b32e4a.md. Targeted commit searches for unique proof, canonical proof, proof irrelevance, unique NIZK, proof canonicalization, deterministic proof and canonical argument returned no matches; not a historical novelty claim. Head re-read unchanged, proposed path returned 404. No new Core claims or external research.

Missing operation: produce the SAME private-to-setup but publicly recoverable release token from either setup's private coins or ANY qualifying ORIGINAL source certificate. Mathematical change from public section transport and whole-transcript coin switching: do not publish an explicit state graph, and do not require the original proof to match the first message of a published simulator transcript. Instead attempt independently generated, *unique proof bytes* for an OR statement with a setup-known hash-opening branch. Proof generation could need a whole valid witness, so public graph reachability and local label pooling do not immediately apply. Need to construct uniqueness for the computational proof, not just truth of the proposition. Check the actual transparent hash-proof construction before implementing anything.

## 1. Concrete wrapper, explicit distributions

Let c bind all claim/chain/slot/capsule/native-message/VK context; x is the bounded original relation statement. R(x,w) includes the three independent ORIGINAL challenge grounds with authentication, relevance and maturity. Let S be the frozen safe native cancellation signature, VK,M its public checking data. All hashes use distinct domains, canonical encodings, and explicit lengths. Choose t uniformly from {0,1}^lambda and set z=H("setup-opening",c,t). Define the public NP statement y=(x,c,z) with relation

    A(y,(b,v)) = (b=0 AND R(x,v)) OR
                 (b=1 AND H("setup-opening",c,v)=z).

The auxiliary branch is ONLY a construction-time device: its opening t is independent of source evidence and must not be retained or given to observers. It does not become an allowed ORIGINAL challenge. This is not a change of the source verifier.

For a candidate public hash-based proof producer Prove(pp,y,(b,v);r) and verifier V, try the following complete wrapper:
    Build: sample t, choose public transparent pp, set z as above;
           p0 = Prove(pp,y,(1,t); Coins(pp,y))
           D = S XOR Expand("release",c,p0,|S|)
           publish C=(pp,y,D,VK,M).
    Open:  p1 = Prove(pp,y,(0,w); Coins(pp,y))
           return D XOR Expand("release",c,p1,|S|).

Here Coins is a public deterministic generator; alternatively a genuinely unique proof producer would not need common coins. Build does not publish p0. Authentication must be inside the proof generation/release correlation, not a call to V after recovering the plaintext. This wrapper is executable with an ordinary proof producer but is NOT yet a correct WKEM. Its exact completeness equation is p1=p0 for every original witness (or an actual common secret computational projection of the proofs). We do not require original witnesses themselves to be unique. No witness table or public path graph is assumed.

Ordinary soundness of V for y cannot establish the requested release security: y is ALWAYS true by construction, even when the original x is false. Ordinary witness indistinguishability or zero knowledge compares distributions and does not assert equality of independent samples. If p0 and p1 are independently drawn from even the SAME high-entropy distribution, their equality probability is its collision probability, not one. Reusing deterministic public coins is a different joint experiment from WI and cannot inherit its security without proof.

## 2. Instantiate the producer with a trace-binding transparent proof

Take the natural hash-only trace/PCP commitment proof producer: evaluate the bounded circuit for A, encode its complete assignment/trace as a canonical message (including branch selector b and witness-dependent wires), use an injective error-correcting encoding E of that trace, commit via domain-separated Merkle root m, derive Fiat-Shamir queries from (pp,y,m), and return p=(m,query responses,authentication paths,other checks). This is the relevant serialization of such a producer, not an implementation or assertion that any chosen PCP is QPT sound. Padding and public coins are identical for the two branches.

For the setup branch the trace's b wire is 1; for EVERY source branch the corresponding wire is 0. Thus the two traces differ even if some source data overlaps t. Injectivity of E gives different encoded messages. For the same canonical Merkle tree layout, equal roots of the distinct leaf vectors imply a hash collision: follow a differing subtree from the root until equal parent digests have different encoded children (or different leaf messages with equal leaf digest). This is a deterministic implication on the actual trees, not a random-oracle assertion about SHA. Since m is included in p, p0=p1 itself would imply such a collision. It follows that the natural proof producer does not provide common proof bytes under its ordinary hash-binding premise. Randomizing salts does not create a common proof; public deterministic coins do not remove the branch bit from the committed trace.

Consequently, in an ideal domain-separated fresh pad oracle, for distinct fixed p0,p1 the two full pad strings coincide only with probability 2^(-|S|). This calculation conditions on their generation without the fresh pad domain; it is NOT a full-public QROM theorem. For concrete SHA we assert the unequal-input result, not an independent-output theorem. The common-token condition fails before attempting arbitrary-recovery extraction, malicious setup or native forgery reduction. The failure is not that the source verifier cannot recognize a valid certificate.

## 3. Try canonicalizing the proof rather than its witness

The meaningful remaining possibility is to normalize computational proof objects for the same y, independently of branch and witness. Consider these concrete normalizers:

* Erase branch-specific commitments, response values and authentication paths, retaining only the statement and public acceptance bit, then hash those remaining bytes. This is proof irrelevance for the proposition: every honest proof accepts. Build's normalized value can be computed directly from pp,y and the literal bit 1 without proving anything. Since the capsule includes pp,y, a classical adversary recovers the exact S even for FALSE original x. No checking key, sibling or auxiliary correlation repairs that identity.
* Retain the Fiat-Shamir challenge seed q as token instead. In the actual producer q=H("challenge",pp,y,m), so the two committed traces give different challenge inputs; equality would require a collision at that hash step if roots differ. If we modify q to depend only on pp,y, the token becomes public. This is a token-equality check, NOT a claim that statement-only challenges are sound.
* Retain a hidden witness-independent normal form N(pp,y,p) other than those projections. The crucial distinction from the previous two normalizers is that N would have to compute the same secret value for two unrelated proof trees, not merely erase their private data and return a public statement invariant. Public executable N is permitted to require a valid proof. There is no generic argument that all such N are easy to bypass: the proof itself may be hard to find. But specifying that N has secret equal outputs for all valid proofs of y is precisely the missing construction, not a consequence of ordinary proof normalization. A proof system with a unique *verifiable computational proof* of y, generated in PPT from either witness branch, is a concrete alternative target; the ordinary trace-binding producer above does not instantiate it.

This differs from requiring a canonical original source witness or a common original preimage. It asks for a common computational proof token derived from any of the original witnesses, including witnesses of different OR grounds, and independently from setup's hash opening. The setup branch is useful only if the corresponding token does not expose t or become publicly derivable from z. No proof of uniqueness for an applicable hash-only system was found.

## 4. Independent security requirements for a successor

Even if a unique-token producer is found, uniqueness alone only supplies correctness. A successor must prove that a joint-view QPT adversary producing the hidden token (including from malicious source coins, native VK/M and related capsules) yields either a qualifying original certificate or a preimage of z. Proof verification soundness on always-true y does not do this. An extractor that sees only a proof string cannot simply be assumed to recover the witness used by its producer, especially when exactly the same string has two valid derivations; a justified QPT proof-of-knowledge or other reduction is needed, with the precise access model and auxiliary dependence.

A fresh random-oracle KDF may be a tool for reducing plaintext recovery to hitting its hidden proof-token input, but that would need a joint quantum hybrid incorporating native verification, correlated auxiliary information and all relevant capsule openings, not classical inspection of a query log. In particular a different valid signature on M is a separate accepted-native-forgery case, not automatically excluded by exact-token hiding or ordinary EUF. No such hybrid or extractor is supplied here. The wrapper also has no malicious-setup/capsule-correctness protocol: a malicious producer could encrypt under a different p0 or wrong S. Unique verification of proofs, if obtained, would not by itself prove a ciphertext was generated correctly.

The next construction equation is therefore:
    p* = ProveUnique(pp,(x,c,z),(1,t))
       = ProveUnique(pp,(x,c,z),(0,w))  for ALL R(x,w)=1,
with actual classical-PPT transparent hash-only algorithms, token recovery bound in the full public view, and an independently established ORIGINAL-or-hash-break reduction. Replacing the proof producer with an assumed secret-normalizing evaluator does not solve it.

## Handoff

Rejected the concrete deterministic trace-proof wrapper and public proof-erasure repair at their exact equality/public-recovery equations. Do not repeat with a new Merkle layout, more PCP queries, different public coins, proof size optimization, or different pad hash while the trace commitment still binds different branch assignments. No code/tests/agents invoked; the selection rule stopped implementation after analytical failure. No claim of general impossibility of unique computational proofs or original-source WE; no actual unique producer, full-public simulator, source verifier, native-signature reduction, or qualifying release. All original OR branches, network and setup constraints remain unchanged. R316 is stale-reference coverage only; R225 endpoint scope remains open. No ordinary PR comment.
