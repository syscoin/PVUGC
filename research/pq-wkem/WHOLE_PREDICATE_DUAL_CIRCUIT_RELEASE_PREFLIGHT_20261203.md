# Whole-predicate dual-circuit release with randomized constraint encodings — preflight, 2026-12-03

NONQUALIFYING. A static construction/repair attempt, not an original-source WKEM. No source-security or native-signature theorem and no ordinary PR comment.

## Selection and provenance

Actual PR #1 start and rechecked head ce7a5cf576e17b3d5cb7b274311ab99f04b95f24, branch research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, recent substantive comments including R176/R177/R225, exact head commit file metadata and exact head COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md (blob 41089c46e9fcb13dfe846f5db08f3ad4cd5d5c1a). Destination checked absent at start (404). No web, no new Core source claim, no external agent or executed checker. This is an analytical preflight, not an assertion of novelty against every archived note.

Missing operation: witness-free Build(x,S) serializes a public object from which every ORIGINAL witness computes the same exact native capability S, while FALSE and unauthorized hard-TRUE adversaries cannot do so. Change from R289's mixed local wire labels and the preceding commitment-retarget attempt: use satisfiability of an ENTIRE pair of independently encoded source circuits to orient the secret bit, not a collection of encrypted gate labels or a transfer between proof openings. This makes the source witness govern global constraint consistency; no source-to-native label conversion, additive evaluator, independent hash puzzle or canonical witness is used. The test is whether a hash-compatible randomized constraint encoding can hide which of two global predicates has a valid extension while retaining explicit witness-to-extension completion.

## 1. Explicit candidate

Grant for this diagnostic a bounded deterministic Boolean circuit V_x(w) implementing the complete ORIGINAL OR relation, with actual original witness input pins (not a simplified tag comparison). This is an interface, not a claim that the real source compiler was implemented here. Use NAND gates and append a final NAND(NOT y,1) with distinct physical input wires, where y is V's original Boolean result. The appended output equals y. All gate constraints are local Boolean truth tables and the public circuit topology identifies wires and the final result pin.

For each bit s of S, Build makes two independent branches indexed i=0,1. Branch i contains two copies A_i,B_i of V, constrained to the same original input. Copy A_i's final output must be 1. Copy B_i's final output must be [i=s]. Consequently a whole satisfying assignment exists for branch i iff V has a witness and i=s. No splice of intermediate assignments is a valid completion: deterministic gates with shared inputs fix the two semantic outputs to the same value.

Randomize each physical wire occurrence using an independent fair bit mu and represent semantic v by encoded v XOR mu. Build emits the transformed gate truth tables, transformed input-equality constraints, and transformed forced output conditions. It may permute wire IDs and shuffle constraint blocks, but for explicit completion each block has its scope and gate/output interface available. Publish input encoding information, or equivalently public equality constraints tying encoded inputs to the original witness bits. Repeat independently for all bits of S. This is polynomial in source circuit size and native signature length.

Open(C,w) runs V and obtains full assignments of both copies; it determines which branch admits the original witness by evaluating the serialized transformed constraints. With public input encodings and known gate scopes it can propagate encoded outputs (the transformed gate is a deterministic function of its encoded inputs), then check the unary conditions. On a qualifying w there is exactly one valid branch per bit, and concatenating indices yields S. It does not choose a canonical w. On an invalid w, A's semantic condition fails in both branches, so honest Open returns failure. This establishes the specified diagnostic correctness only, not security.

## 2. Public orientation attack before finding any source witness

For a final NAND gate with encoded inputs a,b and output c, the serialized relation is

    c = NAND(a XOR mu_a, b XOR mu_b) XOR mu_c.

Uniformly enumerating the four encoded input pairs produces the encoded output for semantic 1 exactly three times, and the encoded output for semantic 0 exactly once. Input masks merely permute those four rows. Thus the majority output is 1 XOR mu_c, even if the true source circuit inputs could never reach three or all of these local assignments. The publicly forced output in B_i equals the majority value iff i=s. This directly recovers every native capability bit from local public data on FALSE or hard-TRUE instances without checking ANY source witness, forging a proof, mixing labels, or breaking a hash. The added final NAND ensures the property holds even when the underlying verifier ends in a balanced gate or an arbitrary output wire. Constant pins or upstream constraints do not alter the public local gate table. No experiment needed for the exact four-row identity.

With fixed native VK/message one can independently verify the recovered capability, but verification is not required for the attack. Randomized variable naming and clause order do not hide this comparison when gate blocks and acceptance scopes are public. Expressing the truth table as ordinary Tseitin clauses does not change the attack if scopes/blocks are public or known by the compiler. This is not a theorem that all CNF anonymization is efficiently invertible.

## 3. Attempted repair: balanced nonlinear encodings of a complete wire

The attack is not just an XOR mask artifact. Try to eliminate the output-majority leak by representing each logical bit with a k-bit encoding, with independent randomized equal-size disjoint fibers E_{j,0}, E_{j,1}, partitioning {0,1}^k at wire j. Use any nonlinear partition; no affine structure or known decoder is assumed for this attack. For a gate with distinct physical inputs and output j, publish an extensional relation (or public polynomial-time membership evaluator)

    T = {(a,b,c): a in E_{A,u}, b in E_{B,v},
                    c in E_{j,NAND(u,v)} for some u,v}.

Publish output-condition membership A_i(c) = [c in E_{j,[i=s]}] for B_i. Grant, even if it costs a further compiler operation, that every true witness efficiently finds a compatible encoding assignment. This repair is expressly a preflight on the extensional relation, not an implemented nonlinear encoder or a private evaluator. Making the input-to-output gate support nondeterministic or making raw output bits individually balanced does not hide the correlation with the public acceptance condition.

Let a,b,c be independent uniform k-bit strings. Exactly half of c values satisfy T for each a,b, so Pr[T]=1/2. The two decoded input bits are independent unbiased bits by fiber balance. Among valid local triples, the decoded output is 1 with probability 3/4. Consequently

    Pr[T AND A_i] = 3/8 if i=s, else 1/8.
    Pr[A_i | T] = 3/4 if i=s, else 1/4.

This identity holds for every choice of partitions, with no assumption of independence of the masks across the capsule beyond the specified equal fibers and local complete Cartesian support. An ordinary classical attacker samples uniform triples and evaluates both public membership predicates, classifying i by whether the empirical joint frequency exceeds 1/4. Hoeffding bounds error by exp(-m/32) for m independent samples (gap 1/8). Use m >= 32(lambda ln 2 + ln L + ln 2) for total error <= 2^-lambda over L capability bits and two branch classifications. This is polynomial even when the tables are succinct; if explicitly enumerated, an exact count is also possible. No extraction from adversary internal state, QROM programming, hash assumption or real source oracle needed. Any QPT security notion admitting this classical adversary fails. The probability statement is solely about sampling the specified public gate relations.

If a proposed balanced lift supplies extra random pad wires, simply making their marginal raw bits uniform does not fix the attack when the joint output condition can be evaluated publicly on the entire encoded wire. The two membership tests are the relevant joint view. Conversely, if a future scheme destroys Cartesian support, hides scopes or output-condition membership, or requires authenticated entire-source assignments even to evaluate the local gate support, the displayed argument need not apply; those are new operations that would need actual public algorithms and a joint security proof. In particular, don't replace T with an inaccessible ideal evaluator or count a syntactically balanced truth table as a simulator.

## 4. Simulator and next precise operation

No full-public simulator for the proposed carrier: the deterministic four-row distinguisher (or the public joint-frequency distinguisher for balanced fibers) recovers the secret orientation even when V_x is identically false. An encryption wrapper using a key derived from the recovered orientation has the same problem. Publishing a proof that a branch is correctly encoded does not erase public gate marginals. Merely replacing both forced conditions by hashes of their values also fails if the public membership evaluator can still test candidate encoded outputs, as assumed here.

The candidate is rejected before any code fixture or parameter sweep. This is distinct from the prior two-transcript OR conservation failure: there are no missing proof responses in the simple carrier; witness-to-assignment completion works, but the entire serialized relation exposes its orientation. It is not a general impossibility of computational hash-based witness encryption, globally anonymized CSP encodings, or even all source-specific dual-circuit designs.

For a future whole-constraint candidate, the missing equation is a PPT public completion map on every ORIGINAL witness coupled to a serialization whose secret orientation cannot be determined from either local acceptance correlations OR arbitrary public evaluation. A genuine repair must change the accessible joint relation, not just increase wire width, insert balanced pads, shuffle tables, or change gate basis. It must implement completion and the simulator together, and retain exact original source extraction on recovery rather than merely NP satisfaction of a different easier predicate.

All three original OR grounds, claim/source binding, mature authenticated ancestry, finite burn refutation, tag-fault carrier admission, network assumptions and malicious source-coin retention remain required. No new source-consensus facts are asserted. R316 remains a coverage regression; R225's slot-global veto versus activation-bound native message, useful one-honest N-of-N setup, all-contribution release, exact same-message native security, related capsule exposure and selective openings remain open. This file only preserves the rejected attempt and does not meet the notification gate.
