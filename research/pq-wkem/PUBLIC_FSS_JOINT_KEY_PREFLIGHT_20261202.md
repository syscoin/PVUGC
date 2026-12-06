# Public function-secret-sharing joint-key preflight (2026-12-02 UTC)

Nonqualifying construction iteration; no ordinary PR comment, native signature, source consensus test or executed fixture. Static derivation only.

Provenance: syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, starting and rechecked head 8b566659d442b56ca11b9ad811267bc67faba3e8. Read actual PR metadata, recent substantive discussion (R225 included), head commit filename, exact GLOBAL_ISOLATION_COVER_PREFLIGHT_20261202.md (blob 311ab789b1b7cd7da68a5e7c31303693d0d718cb), and SOURCE_OR_TRANSCRIPT_TRANSFER_PREFLIGHT_20261201.md at that head. New path checked absent (404). No external web or new Core claims.

## 1. Selection and candidate

Missing original operation: build before future evidence exists a serialized public capsule yielding the SAME fixed native cancellation capability S for EVERY qualifying original w, with joint full-public QPT security including checking keys, source commitments, auxiliary information and related capsules. Closest recorded attacks are R289 local-label splice, R327 private-coefficient trace evaluation, and the immediately preceding exponential singleton cover. Explicit change: abandon per-wire secret labels, isolated witness buckets and low-degree evaluator. Investigate a pair of correlated hash-PRG function keys that implement the *entire global release function* as a difference of two publicly evaluable masked functions. The source certificate is a whole query, not a set of interchangeable local labels. Neither a verifier-only check nor an independent puzzle is an acceptable release.

Let R_x(w) be the original complete bounded relation, unchanged. For a diagnostic candidate define

    F_{x,S}(w) = S if R_x(w)=1, else 0^ell.

Use a fixed canonical encoding of the entire original certificate, rejecting malformed strings. Context x binds the full claim and native message, not merely a digest prefix. Suppose a classical PPT function secret sharing (FSS) generator accepts the public verifier circuit and the secret S and returns two polynomial-size strings k0,k1 with classical public evaluation

    Eval(k0,w) XOR Eval(k1,w) = F_{x,S}(w).

Build would publish both keys and the ordinary public endpoint data. Open evaluates both on an original certificate. This would give all-witness same-capability correctness without choosing a canonical witness, and cryptographic source gating at the function-output level (not an honest-code if-check). But ordinary single-key FSS privacy is insufficient. Both keys, not merely chosen evaluation results, must be given to the attacker. The proposed change must survive this exact joint distribution. No such circuit FSS generator with joint security is constructed here.

## 2. Exact preflight on a hash-PRG tree primitive

A point-function DPF is a tempting candidate for the FSS generator: it represents one accepting point a with payload S using two compact keys. Its standard binary seed-correction tree is enough to examine the joint-key obstacle without implementing a new fixture. Write each key's current state as (s_b,t_b), b in {0,1}, with initial t0 XOR t1=1. At each depth, a public PRG expansion produces two child seeds and control bits; key-specific corrections are applied conditional on t_b. The generator chooses corrections so that:

* on the branch NOT containing the designated point, the two corrected seeds and control bits are equal;
* on the branch containing the point, the two corrected control bits differ;
* on paths that have already left the designated point, equal states remain equal under identical correction words.

These are the normal correctness invariants of this particular two-share DPF tree. The terminal correction makes the share difference equal S on the active path and zero elsewhere.

Both public root states and correction words allow the following deterministic evaluator, which is not ordinary point querying:

    p = empty
    state0,state1 = public root states
    repeat n times:
        compute both corrected child states for both keys
        choose j such that t0[j] XOR t1[j] = 1
        p = p || j
        state0,state1 = child0[j],child1[j]
    return p, Eval(k0,p) XOR Eval(k1,p)

There is exactly one such child on each active path by the stated invariants. By induction p=a, and the final returned value is S. Cost O(n) PRG expansions and one paired leaf evaluation, not a search over 2^n points. No guess, hash inversion, native forgery or adversary-supplied representation is needed. This is not a security failure under the standard one-key privacy definition; it is a failure of the proposed both-public use as a black-box evaluator. For the original project there is an additional independent problem: the DPF generator would need to know a at Build, and there may be many qualifying original w. A capsule generated for only one such w does not meet completeness. This calculation does not assert that every FSS encoding has this tree invariant, or establish an attack on an unconstructed general circuit encoding.

One proposed repair is to apply a public input relabeling pi_x to make branches depend on whole source witnesses rather than raw bits. If pi_x has an efficient public inverse, the same walk returns the relabeled point and then its inverse, so nothing changes. If pi_x is a one-way mapping, the paired keys still expose S by leaf evaluation at the recovered relabeled point, even if inverting pi_x is difficult. Requiring the honest opener to produce a preimage of that point before allowing leaf evaluation is an optional software check. If the leaf evaluation itself must consume authenticated preimage evidence to recover S, that is a different primitive, not provided by the relabeling. A secret relabeling with a public evaluator usable only on qualifying original witnesses likewise needs an explicit source-dependent release algorithm; an arbitrary source witness does not contain Build's new secret permutation seed.

A second repair is to use FSS for a public set of valid *hash outputs* rather than witness strings, e.g. a compact interval predicate for a target. Even a perfectly hidden point traversal would not suffice: the attacker can choose any output in the public accepted interval and evaluate at that value, without a header preimage. In the real relation, matching a target is only one part of authentic, relevant and qualified history. Moving the entire original relation inside the shared function is mandatory. No new target-prefix fixture or DPF parameter sweep is warranted.

## 3. What a genuine repair would buy: exact coherent-query reduction target

For selecting a future candidate, there is a concrete sufficient simulation interface stronger than ordinary FSS privacy. Assume for the moment a simulator Sim^O that gets the whole public context Z (including x, native VK/message, checking keys, commitments and allowed auxiliary input, but not the target S or an original witness) and produces the view of the adversary including the public key pair. It may make at most q coherent queries to a reversible release oracle

    O_F: |w,z> -> |w,z XOR F_{x,S}(w)>.

The real joint view plus attack outcome must be QPT-indistinguishable from the simulated experiment. Equivalently combine simulator and attacker into a QPT algorithm B^O that outputs the attack outcome. This equivalence requires simulation of all public data and arbitrary key inspection, not just ordinary evaluation transcripts. Any shared hash oracle is a separate consistent interface, included in both experiments; no programming argument is claimed.

Compare B^{O_F} to B^{O_0} where O_0 is identity on the release query registers. Purify internal classical randomness/measurements and pad to q oracle calls. For the i-th query in the all-zero experiment let p_i be the probability its witness register lies in R_x^{-1}(1). The operators differ only on this subspace, and the norm of their difference is at most 2, hence for that prequery state psi_i,

    ||(O_F - O_0) psi_i|| <= 2 sqrt(p_i).

Telescoping over hybrids with zero-oracle prefixes and real-oracle suffixes (all other unitaries/oracles identical) and using norm preservation gives

    |Pr[E_real] - Pr[E_zero]| <= 2 sum_i sqrt(p_i)
                              <= 2q sqrt((sum_i p_i)/q).

This holds for arbitrary final binary measurement E, using trace distance bounded by Euclidean distance of normalized pure states. It also holds after averaging over the public context/setup coins by concavity of sqrt, provided those distributions are identical in the two experiments. For q=0 the two outcomes are identical. For q>=1 a straight-line extractor selects i uniformly, runs B with the zero release oracle up to query i, measures that witness register in the computational basis, and checks the complete original R_x. Its success is pbar=(sum p_i)/q, at least delta^2/(4q^2) for measured event gap delta. No QPT rewinding, access to an external attacker's private state, or volunteered transcript is required: the reduction runs the assumed simulator/attacker composition and measures its own oracle interface. The measured string must be the full original certificate (or independently extractable losslessly), not an intermediate proof label.

On FALSE, O_F=O_0 exactly. On hard TRUE, if the zero experiment's exact recovery and accepted native forgery events are negligible, and real-to-simulated error is negligible, nonnegligible attack success would yield a nonnegligible probability of finding a qualifying original certificate. The zero-case baseline is an independent obligation: public signature/checking-key data, authorized openings and native same-message forgery cannot be assumed harmless. A simulator with S or target signing secret as auxiliary input would invalidate that baseline argument. A simulator that gets a secret native signing oracle or depends on maliciously retained source coins needs an independently justified reduction. No ordinary EUF-to-same-message shortcut.

For multiple related capsules, the candidate would need a joint oracle indexed by context and witness, with authorized siblings kept identical in both hybrids. The changed subspace is the union of qualifying witnesses for the target contexts whose release oracles are zeroed. Measuring the full context and witness returns a qualifying certificate for one of those contexts; if the security goal requires extraction for a specified attacked context, keep only that target oracle changed and justify all sibling correlations in Z. This is not a composition proof for ordinary independent FSS keys.

This conditional reduction identifies why a black-box simulation of the *whole joint key distribution* is meaningful: it would directly support arbitrary QPT recovery-to-original-evidence extraction rather than a representation-only argument. It does not implement the simulator. In particular invoking general two-key function privacy in the sense of exactly this release oracle is not an independently justified hash-only assumption; it imports the missing operation. Single-key privacy cannot supply it, as the paired DPF walk demonstrates for that construction.

## 4. Handoff / status

A viable next step in this direction must give a concrete serialized two-key generator for the full original circuit, and a joint simulator with only the public context and release-oracle access; it must eliminate exposed paired state traversal or provide a reduction for any such traversal to actual full original witnesses. It cannot use a known-point DPF, hide one key behind an unimplemented source evaluator, enumerate all accepting leaves, choose arbitrary digest-range hits as evidence, or assume full joint function privacy. Do not spend a subsequent run on larger DPF fixtures or another input permutation without an independent mathematical change. The exact missing public generator/simulator remains open. The coherent-query inequality is conditional proof scaffolding, not the requested advance.

Original scope remains unchanged: same-anchor exact cumulative BTC work; finite authenticated burn refutation; independently authenticated complete relevant SYS carrier/tag fault or qualified incompatible histories at actual LC depth; R316 stale-reference coverage only. R225 endpoint scope, complete malicious setup/capsule correctness before funding, one-honest N-of-N erasure, DA and enforceable inclusion remain necessary. No deployment claim, native cancellation signature, generic NP impossibility, or complete WKEM.
