# Clausal backdoor source release preflight — 2026-12-01

Nonqualifying construction/repair attempt. No WKEM, no ordinary PR comment, no notification.

## Selection / provenance

Actual starting PR #1 head b16dadc143c551180d2a33fc9d8a8948156cf079, syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read metadata, recent substantive comments (including R225), exact head commit file metadata, and exact SOURCE_OR_TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261201.md (blob 6bb474b37c7a998c6a7c21f106890f211f3bf882). Narrow commit search "projective hash" returned no hits; this is not evidence of archive-wide novelty. Destination absent at starting head (NOT_FOUND 404), and PR head rechecked unchanged. One fetch_file call initially had wrong argument name; corrected read succeeded. No web, other repository access, subagents, executable checkers, or timing claims. Static construction and repair preflight.

Missing original-source operation: Build_inc(x_W,sigma_cancel) publishes one fixed, efficiently serialized capsule; public Open given ANY qualifying original certificate w must recover the same safe native capability, with source authentication in the cryptographic path. FALSE and hard-TRUE full-public security must include VK/message, auxiliaries, related capsules and malicious source coins, not merely an honest evaluator's if-check.

Mathematical change: attempt a public constraint-solving backdoor instead of private coefficient evaluation, source-dependent garbled wire keys, or a second native proof response. The source certificate fixes a single globally consistent verifier trace; conditional unit propagation on public clauses should recover a hidden native mask. There are no intermediate transferable cryptographic labels, no supplied low-rank representation and no private evaluator. In particular the earlier split-mask splice is not the assumed attack. Check both a shared-mask and a trace-dependent auxiliary-state construction before spending on fixtures. This note is not an assumption of security of planted SAT.

## 1. Compiler candidate with a common assignment to mask variables

Let V_x be the actual bounded verifier for the original OR relation, with its public inputs fixed and its whole Boolean execution trace t. Abstract its exact circuit as a polynomial collection of bounded-arity local relations R_i on scopes S_i (NAND gates, equality, fixed public bits and acceptance). An original witness permits computation of t with t[S_i] in R_i for every i. This circuit representation does not retype or weaken the original witness; no particular Core/source circuit is implemented in this run.

For clarity use a lambda-bit random mask k and a native capability sigma of length L. H_ctx(k) denotes a domain-separated hash expansion to L bits, with the actual context and length encoded injectively. Build sets E=sigma XOR H_ctx(k).

Proposed capsule: public guarded CNF blocks
    B_{i,a} = (t[S_i] != a) OR D_{i,a}(z),  a in R_i.
Each clause of D receives the same disjunctive guard. z includes mask and auxiliary variables. Build knows k and samples the D blocks so that all have one common satisfying assignment with mask k. Honest Open specializes using the actual trace, then unit-propagates on the specialized blocks to derive k.

A literal PPT compiler achieving the propagation correctness property is as follows. For each bit j select stage polarities b_{0,j},...,b_{m,j}, with b_{m,j}=k_j and independent intermediate random bits; publish the initial unit z_{0,j}=b_{0,j}. For each i,a,j choose a fresh aux p_{i,a,j} and random polarity c_{i,a,j}. In D_{i,a}, include the implications
    (z_{i-1,j}=b_{i-1,j}) => (p_{i,a,j}=c_{i,a,j})
    (p_{i,a,j}=c_{i,a,j}) => (z_{i,j}=b_{i,j}).
The two implications are ordinary two-literal clauses. Guard each by the local tuple as above. For any valid t the selected row at every i propagates the next stage bit. The final units give exactly k and hence sigma. All clauses, indices and ciphertext are serialized; Build and Open run in polynomial time in the original bounded verifier size and lambda. This is correctness only. The candidate does not implement a secure release.

## 2. Exact attack on common-assignment clausal backdoors

The attacker discards guards and constructs the unguarded union U = union_{i,a} D_{i,a}, with the same initial units. It is satisfiable: in the literal compiler set each stage to b and each per-row aux to c. From any one row of every i the implication chain yields k. No original certificate is needed.

More generally, suppose the same z assignment satisfies every row block and every initial unit, and any accepted trace selects blocks from which unit propagation yields all bits of k. Adding clauses cannot destroy a valid unit-resolution derivation: the attacker runs monotone unit closure on U. There can be no conflict because of the common satisfying assignment. Consequently all derived k literals remain true and available. This implication requires an accepted trace for a general compiler; the explicit staged compiler works whenever each local R_i is nonempty, independent of whether a globally accepted trace exists. Empty local R_i do not fix it as a WKEM: on such a syntactically false instance Build would require a separate secure mode, and all other FALSE instances remain vulnerable.

This attack doesn't need the adversary to produce any proof, supplied state, trace, rank certificate, or opening. It is a classical algorithm on the actual public capsule, and also a QPT attack. It holds before considering the native verification key. Adding native checks, proof of trace consistency to the honest Open code, or a hash commitment to the public clauses leaves the attack unchanged. The public material already determines k by a different algorithm.

The point is not to forbid different auxiliary states for different witnesses. Indeed allowing those states is the next repair, and this monotonicity argument alone does NOT cover it.

## 3. Repair attempt: genuine witness-dependent shared state

Replace the common planted assignment by a trace-dependent assignment to shared variables, not separate per-row fresh copies. Contradictory local tuples can now force contradictory state literals, so the preceding satisfiable-union attack is no longer justified. Use a NAND-only verifier circuit, with constants and public bits fixed at input, and for each mask bit j pick independently random Boolean wire polarities m_{v,j}, subject only to m_{out,j}=1 XOR k_j. Build publishes, as ordinary CNF, the exact transformed gate relation
    q_{g,j} = NAND(q_{u,j} XOR m_{u,j}, q_{v,j} XOR m_{v,j}) XOR m_{g,j}.
Encode this by the four forbidden triples, one for each pair of input bits and its wrong output. Input q variables have the corresponding public maps from actual witness/public input bits. If a gate repeats the same wire as input, it can be represented by an equality-copy variable; this avoids any ambiguity about triple semantics. No need to publish a hidden polarity vector separately. Build includes the same E. Shared variables enforce one consistent execution in honest Open.

For any w, the unique forward assignment is q_{v,j}=t_v XOR m_{v,j}. Fix actual inputs, then unit-propagate gate relations in topological order. For qualifying w, t_out=1 so q_out=k. Honest Open recovers precisely sigma. Incompatible witness traces can indeed induce incompatible shared q assignments: the union attack's common assignment premise has been removed. This is a serialized classical-PPT construction with correct every-witness behavior, but not with security.

There are two independent exact public recovery attacks on this repair.

(a) Known invalid evaluation. Choose any correctly sized input vector w0, without requiring it to be a valid original certificate. Run the public verifier and transformed circuit on w0. They give t_out and q_out. Recover
    k_j = q_{out,j} XOR t_out XOR 1.
Both computations are public. FALSE is broken, including instances where V_x(w0)=0 for every input. Hard-TRUE is broken without searching for a qualifying w. A public if-check returning failure on rejection cannot remove the intermediate circuit output from a serialized public capsule.

(b) Even the input-map-free variant fails locally. For a final NAND gate with distinct input variables, enumerate its four pairs in the public CNF relation. There are three pairs where the unmasked output is one and one where it is zero; input flips permute the pairs and cannot change this multiplicity. The majority transformed output bit is therefore 1 XOR m_out = k_j. Four local assignments per bit suffice, with no evaluation of the original verifier or traversal of any prefix. The repeated-input case can be avoided in Build by using a separate equality copy. This is a truth-table counting attack, not an affine coefficient fit, a source-pad experiment or the old transferable-label splice. It does not require revealing the wire polarity as a setup value.

An explicit reject-output repair was considered: append a fresh terminal mask variable, and make the native mask derivable only if the actual verifier accepts. If the terminal CNF block Q(a,k,z') depends on a single public accepting bit a and local auxiliary variables z', and unit propagation on Q(1,k,z') yields k, the attacker sets a=1 and runs exactly that propagation on the isolated terminal block. It need not satisfy the verifier clauses. Cryptographic release cannot rely on the attacker respecting the globally checked trace. This attack is conditional on that terminal-block separability; it is NOT a theorem about arbitrary nonseparable CNFs or all planted CSPs. Do not scale or tune either repair.

## 4. Joint distribution and simulator preflight

For both explicit compilers, a deterministic classical recovery algorithm A on the public bytes computes k and therefore E XOR H_ctx(k)=sigma, without a qualifying certificate (for the first, take the nonempty-local-row case). Thus a simulator that replaces the masked native capability by one for another message or a random string, holding the public checking-key/context distribution fixed, cannot justify full-public hiding: A distinguishes the exact payloads, and an actual VK/message can test the recovered capability. Even an ideal programmable hash cannot help when A and honest Open evaluate the same public hash at the same recovered k. No claim of QROM reduction or accepted-forgery extraction is made. The attack is already a recovery attack; no assumptions about native SUF or EUF needed.

Remaining operation in the clausal direction, if pursued at all: a compiler for arbitrary original V_x and hidden k to a public formula with genuinely nonseparable witness-conditioned propagation/backdoor structure, whose full public distribution is computationally hiding even against algorithms not using the intended inference system. Every original valid trace must expose the same k; an independently justified QPT reduction must convert arbitrary unauthorized recovery into an actual qualifying certificate or hash/native break. Neither planted-SAT hardness for unrelated random instances nor hardness of finding a valid assignment to V_x proves hardness of recovering a common hidden bit string from the published formula. The nonseparable compiler and its simulator are precisely unconstructed. Do not promote a new SAT-obfuscation assumption that already promises them.

## 5. Composition / handoff

Original three independent grounds, canonical contextual source checking, claim-prefix and maturity coverage, R316 coverage correction, R225 slot-global veto vs activation-specific native scope, native exact-message binding and same-message forgery, malicious setup and erasure, DA and no online release authority remain unchanged. No source verification or native signature was executed, and no new Core claim is made. Avoid retrying common-assignment row clauses, masked public NAND tables, or terminal guard-only propagation; they already have explicit attacks. If moving to a different carrier, identify a concrete public source operation and a nonseparable cryptographic decode plus joint simulation before implementation. This static preflight is not a solved release and does not qualify for a user update.
