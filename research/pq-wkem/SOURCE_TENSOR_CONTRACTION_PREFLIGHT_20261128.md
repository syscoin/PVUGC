# Source-conditioned tensor contraction preflight (2026-11-28)

Nonqualifying construction/repair. No completed hash-only original-source release.

## Selection and provenance

Actual starting syscoin/PVUGC PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA 1ec1e8efd280a606e526ba8837f5effb75f622ce. Read PR metadata and recent substantive comments through R225; read exact-version SOURCE_CORRELATED_TRANSCRIPT_SAMPLING_PREFLIGHT_20261128.md (blob ad612a8399466e22b0aa46d9b1ed224f3b5514c3), SOURCE_RELATIONAL_LIFT_PREFLIGHT_20261128.md, SOURCE_PAIRED_INSTANCE_COMPLETION_PREFLIGHT_20261128.md, SOURCE_DPF_PATH_CORRECTION_PREFLIGHT_20261128.md and SOURCE_CONDITIONAL_CLAW_TRANSPORT_PREFLIGHT_20261128.md. Rechecked unchanged PR head and new path absent (404). Bounded static derivation, no external web/literature, agents, code tests, new Core-source inspection or native-signature generation.

Missing operation: classical-PPT pre-witness Build and public Open giving the SAME exact frozen safe native cancellation capability for every qualifying ORIGINAL certificate, with arbitrary unauthorized recovery/forgery reduced to actual original evidence or independent justified QPT break in the full public view. The mathematical change tested here is a global tensor contraction of the complete verifier, using linear copy tensors that couple fanout outputs. Unlike publishing independently usable gate labels, copy outputs carry an entangled representation of the multiplicative normalization (although each honest Boolean copy output is rank one). The candidate uses a secret scalar normalization of the complete contraction as its key, not a private-coefficient low-degree evaluator, a fixed transcript, a degree/basis sweep or a hash of the terminal label class. A projective splice alone need not give the exact scalar. We must check that scalar and its public correlations before implementing. Finite-field operations are public correctness machinery only; no lattice, discrete-log or other algebraic hardness is assumed.

## 1. Serialized candidate

Let R(x,w) be the unchanged bounded ORIGINAL deterministic verifier including all three independently sufficient OR grounds, authentic relevant source evidence, claim binding, maturity, and canonical parsing. Compile into a NAND circuit with constant and witness inputs and explicit binary copy nodes, so each directed edge is used once. Append two NAND negations implemented with copies, so the terminal output edge is driven directly by NAND and its semantic bit remains R(x,w). Malformed encodings are rejected. For this compiler preflight we use the abstract circuit and do not claim to have implemented the actual Core verifier.

Work over a field F of cardinality at least 2^lambda. For each edge e, sample an independently uniform ordered basis (v[e,0],v[e,1]) of F^2 (invertible two by two matrix). Use a bounded sampling cutoff with negligible failure if sampling from uniform field elements; setup aborts on failure. These basis choices are initially private. For each witness input expose the two exact input vectors; for constants expose the exact required vector and both projective directions (the latter are an explicit part of this candidate). Each copy node with input edge a and output edges b,c publishes the coefficients of the linear map D:F^2 -> F^2 tensor F^2 determined by

    D(v[a,i]) = v[b,i] tensor v[c,i]       for i=0,1.

Each NAND gate with inputs a,b and output c publishes the coefficients of G:F^2 tensor F^2 -> F^2 determined by

    G(v[a,i] tensor v[b,j]) = v[c,NAND(i,j)].

All maps are uniquely specified by their actions on bases; they are computed using small field matrices at Build and serialized in the ordinary public coordinate systems. No secret evaluator remains. Sample independent uniform nonzero field elements k0,k1, and publish the terminal linear functional T:F^2 -> F given by

    T(v[terminal,i]) = k_i.

With ctx binding the full statement, exact native VK/message, graph/capsule ID, domain-separated hash and canonical field encoding, publish payload

    P = sigma XOR Expand(H("tensor-wrap",ctx,encode(k1))).

Here sigma is the exact fixed safe native contribution, not merely an arbitrary accepted same-message signature. Build needs no future original witness and no knowledge of whether the predicate is satisfiable. Capsule size and classical Build are polynomial in circuit size and lambda.

Public evaluation E(w) initializes the witness and constant input vectors, evaluates the maps in circuit order, and returns T on the final vector. At a copy, the output on an honest input is a nonzero rank-one tensor, so factor it into two nonzero vectors by selecting any nonzero pivot and splitting the corresponding matrix row/column with its pivot normalization. Continue with these factors as the inputs of subsequent gates. No exponential full tensor contraction is necessary. Inductively every live edge vector is a scalar multiple of its correct semantic basis vector; the product of live-edge scalar factors is initially one. A NAND absorbs the product of the two incoming factors into its output; a copy redistributes its single factor between two outputs with their product unchanged. At the end the only live edge has factor one (discarded unused edges can be removed from the circuit). Thus E(w)=k_R(x,w) exactly. Open unwraps P with H of this scalar. This is an actual polynomial raw release algorithm at the abstract verifier-circuit level, with correctness for every qualifying original certificate, including different witness encodings and grounds. Unlike a guard after recovering the pad, the honest scalar is computed by the verifier contraction. The question is whether the full public tensor data also lets an adversary obtain it without qualifying evidence.

## 2. Check direction-only variants and repair with scalar

A tempting smaller candidate hashes the projective class of the terminal accepting vector as the key instead of the exact scalar. It fails: the adversary obtains both projective semantic directions on every edge by topological traversal without a global consistent witness. At a copy, compute D on a representative of each direction and factor the resulting rank-one tensor, obtaining the corresponding directions on both child edges. At a NAND, apply G to independently selected representatives of input directions (0,0) and (1,1), which gives nonzero representatives of semantic outputs 1 and 0 respectively. Every step needs only the public maps and known input semantic directions, and does not require knowing the unknown exact per-edge scale. In particular the attacker can compute the terminal accepting direction, even when the original verifier is FALSE. A projective-key version fails before simulation.

The full candidate above deliberately uses an exact field scalar instead. Simply finding the terminal direction or factoring a copy tensor with an arbitrary scale does not, by itself, justify recovering k1. Hashing the scalar prevents treating a projective representative as the key. The proposed repair aims to make the global normalization, not merely a direction, contingent on one complete consistent original witness. Check the joint public tensor correlations rather than assuming that the arbitrary factorization scalars are hidden random pads.

## 3. Exact normalization recovery

From the projective traversal above obtain any fixed nonzero representative u[e,i] of each semantic direction. For analysis write u[e,i]=a[e,i] v[e,i], with unknown nonzero a[e,i] in F. The attacker does not need to determine any of these individual a values. At the final NAND gate denote its two input edges by p,q and its output by z. For each i,j the public G and the known representatives give a unique nonzero coefficient c_ij by

    G(u[p,i] tensor u[q,j]) = c_ij u[z,NAND(i,j)].

Compute c_ij as a ratio of corresponding nonzero coordinates. No discrete log or secret representation is needed. By multilinearity the exact coefficient identity is

    c_ij = a[p,i] a[q,j] / a[z,NAND(i,j)].

Because NAND has the same output 1 on the three pairs 00,01,10, while output 0 occurs on 11, the four public coefficients satisfy

    c_10/c_00 = a[p,1]/a[p,0],
    c_01/c_00 = a[q,1]/a[q,0],
    c_11*c_00/(c_10*c_01) = a[z,1]/a[z,0].

These identities are independent of every hidden normalization, copy factor choice, or upstream trace. The terminal functional yields the two public nonzero field elements t_i=T(u[z,i])=a[z,i] k_i. Consequently the attacker computes the exact key ratio

    rho = (t_1/t_0) * (c_10*c_01)/(c_11*c_00) = k1/k0.

Take a known rejected original input w_bad (e.g. a malformed bounded evidence encoding; this diagnostic assumes the circuit includes such a known rejected input as the actual parsing interface does). Public E(w_bad)=k0 by the same correctness induction, including exact normalization. Thus rho*E(w_bad)=k1, and the attacker unwraps the exact frozen sigma. All operations are straight-line classical PPT field operations plus the honest public evaluator and payload hash. The attacker does not have to find a qualifying trace, make a hash collision, solve a discrete log, provide an internal representation, or guess any hidden scalar. It uses the full public tensor view. The attack works on FALSE and hard-TRUE statements with a known rejection input. In fact on a FALSE instance every well-typed input to the padded verifier is rejected.

This attack on the repaired scalar key is not merely the earlier projective splice: it removes the exact residual normalization by a local joint multiplicative identity and one globally consistent rejected trace. No probabilistic hardness assumption or QROM programming is involved. The genuine original predicate remains unchanged; only its representation is attacked. Reject the specified scalar candidate. Do not spend another run varying field size, basis, factorization pivots or hash placement while retaining these equations. No need for larger fixtures after the algebraic attack.

## 4. Handoff and scope

The attempted serialized Build/Open is correct at the stated abstract-circuit level, but has an explicit full-view classical recovery attack and hence cannot have the required simulator. The missing mathematical operation remains a source-dependent public evaluator which does not expose either reusable semantic labels OR a publicly computable relation between rejection outputs and the exact accepting key. A new construction must change the joint data that enables this recovery, rather than assuming hidden normalization in public linear maps. Do not treat this preflight as evidence against arbitrary nonlinear hash-based encoders or general WE. No independent QPT theorem, malicious setup, auxiliary/multi-capsule composition, native signature generation or actual original extraction was established. No Core consensus or maturity claims changed; R316 remains only stale-reference coverage, and R225's native slot/activation scope is separate. No qualifying update, material correction, ordinary PR comment or completion.
