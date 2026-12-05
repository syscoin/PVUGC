# Whole-source MPC two-view completion release preflight — 2026-12-01

Nonqualifying construction/repair iteration. No completed WKEM or qualifying notification.

## Selection and provenance

Start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 1d372d10d0aaab34b4d4b62862e7fd970ca7fc2b. Read PR metadata, recent substantive discussion including R225, exact head commit metadata and SOURCE_ATOMIC_HASH_QUERY_COVER_PREFLIGHT_20261201.md (blob 1f1daf1cefb220e5485f7bb616bd779ac7946a71), and SOURCE_OR_TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261201.md. Narrow commit searches for MPC-in-head, MPC view, universal coupling, simulated view, smooth projective, hash proof system and projection key returned no hits; this is not an archive-wide novelty claim. Rechecked unchanged PR head and absent destination (404 NOT_FOUND). No web, other repo access, executable checker, subagent or duration claim.

Missing operation: actual public classical-PPT Build_inc(x_W,sigma_cancel) and Open_inc(C,w) producing the SAME safe native capability from every qualifying ORIGINAL certificate, with arbitrary QPT full-public FALSE and hard-TRUE security/recovery/accepted-forgery reduction. Let V_x be the entire original source verifier with the agreed three independent OR grounds and claim relevance/maturity. Use its bounded Boolean circuit, not a replacement source relation.

Mathematical change: instead of transferable gate labels or an OR proof whose two branches are independent, try a globally coupled three-party computation in which two complete views are generated before future witnesses and a third consistent view is constructed using ANY original witness. This explicitly implements part of the fixed-first-message response grant that the earlier OR-transcript preflight left hypothetical. The two public views are single fixed strings; no label selection, garbled correction, occurrence switching or independently spliced source/native challenges. The question is whether the *hidden tape* of that third view can carry a dealer-known fixed release value without leaking from the two public views. This is not a new private evaluator assumption.

## 1. Concrete universal completion, no hidden evaluation interface

All arithmetic below is over F2. Use XOR, AND and public constant 1; NOT is XOR with 1. For a wire a, its actual bit is a=a0+a1+a2. At each AND gate with inputs a,b and output c, define cyclically for i=0,1,2:

    ci = ai*bi + ai*b(i+1) + a(i+1)*bi + ri + r(i+1),

where subscripts are modulo 3 and each gate has its own tape bits ri. XOR gates operate sharewise. Summing the three AND equations gives c=ab because all nine cross products occur once and the random tape bits cancel in pairs.

Setup can sample the following two views without knowing any original certificate:
* Choose shares a0,a1 uniformly independently for each input wire; for public constants do the same, reserving a2 to be forced by that public constant.
* At each XOR gate compute c0,c1 sharewise. At each AND gate choose independent uniform d and c1 and set c0=a0*b0+a0*b1+a1*b0+d. In the full-tape variant choose independent uniform r1 and set r0=d+r1. Publish the input shares, all two-view wire shares and d at each gate; optionally publish r0,r1 as specified by the variant.
* Context binds source statement, capsule ID and native checking key/message. There is no hidden third-party computation in the serialized transcript.

Given any w, evaluate the real V_x circuit (including actual hash computation). At each wire define a2=a(w)+a0+a1. At each AND gate define

    E_g(w)=c1+a1*b1+a1*b2+a2*b1
          =c1+a1*b(w)+a(w)*b1+a0*b1+a1*b0+a1*b1,
    r2 = E_g(w)+r1.

The second equality expands the two missing shares; it is the same F2 expression (three copies of a1*b1 reduce to one). If r1 is public, these are explicit classical polynomial algorithms for completing the third tape and every wire. Party 0's equation holds by d=r0+r1; party 1's equation holds by definition of E. The sum identity then implies party 2's equation. XOR gates and constants are correct by construction. This works for *every* w, whether accepting or rejecting. With a public requirement that the reconstructed outputs sum to 1, completion is a valid accepting transcript precisely for V_x(w)=1. That requirement is not cryptographic release.

The sampler of d,c1 and the first two input shares has exactly the same distribution as projecting a real three-party computation with independently uniform input shares (subject to their sum), and independently uniform per-gate tapes, onto these fields: at an AND gate, (r0,r1,r2) maps to (d,r1,c1) bijectively for fixed prior inputs/shares. This proves the stated local distribution by induction, for any fixed w and actual wire computation. It does NOT establish a simulation of any hidden-tape commitment, native pad or auxiliary correlated capsule. In particular the third view is not fixed by a public commitment at setup.

## 2. Actual release attempt using an accepting output gate

Append one AND gate to the circuit taking the actual acceptance bit A=V_x(w) and B=1, leaving the verifier predicate unchanged. Replicate this output gate lambda times for a lambda-bit tape-derived pad. Sample fresh d,c1 and r1 independently at these gates. The public wire shares of A and B are already fixed from the sampler. For each final gate, define E* by the formula above with A=B=1. Setup knows E* without w.

Try full-tape Build:
    t* = vector of (E* + r1) on the appended gates
    C = (ctx, two public views including r0,r1, sigma XOR KDF(ctx,t*)).
Open evaluates the actual source circuit, completes third view by the equations in section 1 and uses the vector t(w) of final r2 values to decrypt. For all qualifying original w, t(w)=t*; therefore every original witness returns exactly the dealer's sigma. This is a literal PPT correctness construction, including its pad, not a claim of secrecy.

Attack: without any w, set A=B=1 in the public formula for E and XOR the published r1 vector. This produces exactly t*, then the original sigma. Works on FALSE instances as well as hard-TRUE, since no source evaluation is needed. No hash inversion, collision, internal adversary trace, source forgery or native-signature break. The attacker need not assemble a consistent transcript. KDF and native VK/message correlation are irrelevant because the attack computes the exact pad and capability. Checking acceptance or transcript consistency after decryption cannot repair it.

This failure is distinct from label mixing: the single accepting completion is constructible given w, but its invariant final tape coordinate is publicly determined. No scaled fixtures or parameter sweep are useful.

## 3. Repair: publish only tape differences, not the tape

Keep r1 private, publish d=r0+r1 as above, and calculate the same t* and ciphertext at setup. Now every w gives the other tape difference E(w)=r1+r2. For any vector q over the AND-gate coordinates, the transformation

    (r0,r1,r2) -> (r0+q,r1+q,r2+q)

preserves both differences, every gate equation, every wire share and the full actual output, including an accepting output. It preserves the complete public projected transcript for each w. Under the independent uniform tape sampler r1 remains independently uniform even conditional on that transcript and the fixed w. For the appended gates, t* is uniform conditional on the projected transcript. This statement is about the projection *before* adding the ciphertext or any commitment; those additional fields can correlate with t*.

Thus hiding r1 prevents the explicit decoder in section 2 from operating: an original certificate determines E but not the selected representative of the gauge. Using E itself as the KDF input is no repair: for the appended gates E=E* on every accepting witness, and E* is public. Revealing an arbitrary gauge representative gives a valid completed transcript but generally a different t from the dealer's selected t*. There is no reason a new representative decrypts the fixed ciphertext. The repair has no correct public Open.

Consider a nonlinear gauge fixing: enforce r2=J(ctx,r1), for a vector-valued public hash expansion J, and publish d and a hash commitment to r1 (or to the pair). The exact required equation is

    r1 + J(ctx,r1) = E(w).

If the dealer uses a single fixed tape pair, all valid witnesses would have to produce the same entire E(w). For arbitrary internal gates, E(w)+E(w')=a1*(b(w)+b(w'))+b1*(a(w)+a(w')); this is not a general invariant of accepting witnesses. In particular at an AND on a varying witness input and constant 1 it changes when the constant's public share b1 is 1. Even if we restrict the link to the appended final gates (where E is genuinely invariant), E* is publicly computable, so solving the displayed nonlinear equation from E*, public context and commitment cannot rely on original source authentication. If some additional source-dependent data enables its inversion, the explicit operation relating that data to the dealer's r1 must still be supplied. We have no such operation. The uniform-tape projection proof does not survive the nonlinear link without a new joint sampler and proof.

Replacing J by a freely programmable oracle and using a programming trapdoor to manufacture a preimage for every w would not be a public classical Open under the real hash. Allowing separate witness-dependent tape pairs and a common pad requires an explicit common-value decoding map, not a fixed-gauge commitment; neither its sampler nor its arbitrary-adversary security follows from the view completion. A hash commitment to an exact hidden complete view is also not useful: it either rejects differing legitimate completions or requires an actual opening of that fixed commitment, which is the missing release.

## 4. Precise joint-security handoff

The standalone two-view sampler and completion are explicit (linear overhead in the Boolean verifier size, apart from ordinary source evaluation); the correctness construction with public final tapes is attacked exactly; hiding tapes removes correctness. This does not establish a secure capsule, arbitrary recovery extraction, a QROM simulation or even a hidden final output share that honest Open can recover. Do not repeat ordinary OR proof challenge redistribution, full public invariant tape coordinates, or independent-gauge hiding with larger circuits/longer tapes. The next candidate must exhibit a nontrivial source-dependent gauge selection (or abandon the gauge carrier): a real sampler before future evidence, a witness-driven public completion whose release value is known at setup but inaccessible from the projected transcript and public acceptance bit, and a joint reduction that does not assume the attacker outputs any completed view. No new assumption naming the desired selection mechanism counts.

In particular, even a perfect simulation of the two-view projection is insufficient: the native VK/message, capsule ciphertext, source commitments, retained source coins, auxiliary input and sibling capsules must be in the simulated view. The public-tape bypass already succeeds in their presence; the hidden-tape repair has no decoder. Same-message native forgery is not settled by an ordinary proof extractor.

Original three independent challenge grounds, actual claim relevance/LC maturity, R316 coverage correction, R225 activation-specific vs slot-global native scope, N-of-N preauthorization/erasure and pre-funding correctness/DA are unchanged. No online release authority, fabricated puzzle, new source consensus assertion, native implementation, or deployment claim. No generic impossibility claimed.
