# Source-dependent fixed-transcript challenge switching — 2026-11-30

Nonqualifying analytic construction/repair attempt. Not a completed WKEM, a consensus finding, or a deployment proposal.

## Continuity and selection

Actual start f22c2985be6f7a471fe712d0f36ee1deea9d13e2, syscoin/PVUGC PR #1, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive discussion including R225 (first comments invocation failed schema validation; corrected read succeeded), exact head commit metadata, and SOURCE_TOTAL_PERMUTATION_PREFLIGHT_20261130.md at start (blob c3da85c64882643ca82330471bd5016b4e3c446e). Destination absent (404 NOT_FOUND); reread PR head unchanged. No web, Core source claim, external literature, agent, executable checker or native test. No measured runtime claim.

Missing operation is still pre-evidence classical-PPT Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) yielding the same native safe capability for every qualifying original w, with arbitrary QPT full-public FALSE and hard-TRUE security. Let V_x denote the full bounded ORIGINAL relation, with all three independent OR grounds; do not replace it by a hash puzzle. Use diagnostic independent lambda-bit K, not an entropy assumption on signatures.

Mathematical change investigated: make the witness authorize a second challenge response to ONE fixed globally binding proof transcript, and use cross-extraction rather than reusable secret local labels, private coefficient evaluation, or hidden permutation frames to recover K. Global commitment binding could eliminate R289 label mixing because all openings must refer to exactly the same committed proof object. This is a different mechanism; it is not a verifier-only proposal or a claim that proof soundness itself releases K.

## 1. A genuinely witness-dependent public operation exists

For diagnosis, compile the full bounded Boolean verification relation to Hamiltonian cycle by a standard uniform witness-preserving NP reduction; call the graph G_x and the witness-to-cycle algorithm T_x(w). This section is conditional on ordinary exact reduction correctness and does not claim its implementation for the deployed source or any concrete graph-size benchmark.

Define a domain-separated hash commitment per ordered adjacency bit, D_ij=H("source-adj" || capsule-id || i || j || b_ij || r_ij), with fixed-length encodings and independent lambda-bit salts. Choose a random vertex permutation pi and commit to the adjacency matrix of P=pi(G_x). The two responses are:
* challenge 0: pi and every b_ij,r_ij, proving the whole committed graph is a relabeling of G_x;
* challenge 1: an ordered Hamiltonian cycle in P and the openings of its edges as 1.

Build can generate the challenge-0 transcript without a source witness. Publish it. A future holder of any actual w computes T_x(w), translates by pi, and takes the required openings directly from the fixed published response. This is a serialized classical polynomial-time *switch of challenge response* on the original relation (subject to the reduction), not an ideal evaluator. The same published commitment is used by every valid witness. Given two accepting responses, unpermute the cycle, unless there is a conflicting hash commitment opening; no mixing of unrelated commitments supplies a valid cycle. This is an elementary straight-line two-response implication, not a QPT proof-of-knowledge extraction theorem. It requires actual response data, not that a QPT attacker voluntarily reveal its state.

However all commitment openings and pi are already public. The challenge-1 transcript contains only a witness-derived cycle plus a subset of the public data. It does not introduce any hidden data chosen at Build. Inserting K as an opening or a permutation field exposes it in the challenge-0 response. Embedding an independent secret in the verifier and relying on an honest challenge-1 validity check is not cryptographic release.

## 2. Attempted repair: OR challenge transfer to a second secret branch

Use a second graph G_y for the independent relation H("key"||k)=y, where y=H("key"||K). Assume witness decoding from a valid cycle of G_y to k. Grant two binary-challenge, special-sound protocols for the graphs. Let the OR proof fix commitments a_S,a_K and an overall challenge e=e_S XOR e_K; a complete response is (e_S,z_S,e_K,z_K). Build knows K and can publish an accepted OR transcript, generating the source-side simulated response for a fixed e_S. The proposed extraction would recover K if a valid ORIGINAL witness enabled a second accepted OR transcript with the SAME commitments and DIFFERENT e_K. For the key graph the two differing challenges yield a cycle/preimage; on collision-free decoding the preimage is K, or a second-preimage event for the key hash.

There are two cases even if we choose the source-side simulation to be the switchable challenge-0 transcript from Section 1:
* Change e_S and change overall e, keeping e_K fixed. This is implementable with the source witness, but special soundness extracts a SOURCE witness, not K. The key-branch response is unchanged.
* Change e_S and keep overall e fixed. This forces e_K to change. The new source response supplies no opening of the fixed key commitment. The key branch needs either the secret cycle for challenge 1 (if the public response is 0), or the previously hidden full graph openings for challenge 0 (if public response is 1). The XOR constraint only determines the required bit; it does not construct the response.

Trying to prepublish both key responses exposes a key witness immediately, independently of V_x. Prepublishing a hash digest of the other response gives no opening. Programming the Fiat-Shamir challenge in a proof simulator does not construct a real missing response and is not a capability available to Build with a fixed public hash. A challenge bit being unpredictable or transcript-bound is not a release secret.

## 3. Cross-statement common commitment repair

Attempt to use one committed graph P for both branches so that the actual source witness supplies the key-branch challenge-1 cycle, while a fixed public challenge-0 transcript proves isomorphism to G_y. For this to work with the explicit protocol, need a public map from a cycle of G_x into P; choose the natural isomorphism pi_S:G_x -> P, plus the disclosed isomorphism pi_K:G_y -> P. Then the candidate key operation is

    k = Decode_y(pi_K^{-1}(pi_S(T_x(w)))).

This is an actual polynomial evaluator if the maps are available and both are correct. The premise of the proposed repair is the missing part. In particular, because Build knows K, G_y has a Hamiltonian cycle. On a FALSE source instance G_x has none, so the two isomorphisms cannot coexist. A Build that publishes both correct maps on TRUE and fails or publishes an invalid map on FALSE is publicly distinguishable by checking the maps, and cannot be assumed to recognize hard TRUE instances. Publishing only pi_K and keeping pi_S private leaves public Open unimplemented. Publishing a non-isomorphic map that nevertheless sends EVERY source witness cycle into a key cycle would itself be a source-to-key release construction: the ordinary NP reductions do not give that map. No known hash-only method was obtained to generate such a conditional map from x,y,K without an original witness while hiding it on unauthorized inputs.

This does not establish a general impossibility of cross-extractable proof systems. It precisely identifies why ordinary OR composition and ordinary hash-commitment binding do not implement the needed transfer. The needed change would be an independently constructible, jointly simulatable coupled commitment whose *public* source response computes the missing key response (or K directly), without publishing it to a receiver that lacks qualifying original evidence. The joint public distribution would have to include both proof branches, native key/message and capsule masks, aux information and related capsules. It cannot be assumed as a primitive already promising the desired source-to-key operation.

## 4. Disposition

The explicit source-side switch is useful for diagnosing the mechanism: proof transcript binding can enforce global consistency without transferable garbled wire labels, but it does not couple source and independent secret branches. No practical construction of the coupling or full-public QPT simulator was found. Reject the ordinary OR/challenge-transfer route before implementing larger graphs or changing hash parameters. Do not treat the source-side switch, special soundness, or proof transcript as the missing advance. No source-rule changes, no change to R316 or R225, no setup/endpoint shortcut, no generic-NP WE claim. Next direction must implement the coupling or a different genuine serialized source-to-secret mechanism, not repeat label/frame/coefficient variations or assume an ideal extractor-as-decryptor.

No user notification or ordinary PR progress comment.
