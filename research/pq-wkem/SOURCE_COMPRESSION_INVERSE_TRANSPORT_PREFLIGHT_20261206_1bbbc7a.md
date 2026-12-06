# Original-source compression inverse transport — preflight, 2026-12-06

NONQUALIFYING. Static construction/repair iteration. No completed source-dependent release or full-public security proof.

## Continuity and selection

Actual syscoin/PVUGC PR #1 start 1bbbc7a0b15eb66525b771399cba22d018ba732c, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive discussion through R225, head commit metadata, its REJECTION_FRONTIER_SOURCE_RELEASE_PREFLIGHT_20261206_b449ea1.md (blob b2c432f6fa3eb5de60d067a2b92d5a83bebc08bc), and exact-head TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261205_94080a7.md, DUAL_MODE_SOURCE_HASH_GATE_PREFLIGHT_20261203.md, SOURCE_SAMPLER_TRANSPORT_PREFLIGHT_20261129.md and SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md. Scoped commit searches for "MAC" and "herding" returned no matches; not a claim about archive-wide novelty. Rechecked same PR head and destination absent (404). No web, external literature, other repos, Core reread or new consensus claims.

Missing operation is a serialized classical-PPT Build(x,S) before unknown original evidence, public Open(C,w)=S for EVERY qualifying ORIGINAL w, with arbitrary unauthorized full-public QPT recovery/forgery security. S is one exact frozen safe native cancel capability. Preserve all three independently sufficient original branches, actual admission, complete claim relevance and maturity, and full context. No new source work.

Rejected during selection without implementation: public input labels with a global linear MAC (the two choices expose the unmasked MAC-key difference, or independent masks require the same missing joint source-dependent correlation); ordinary OR-transcript substitution (already checked); an explicit collision diamond indexed solely by a qualifying digest (a fabricated digest enters the public tail without a source preimage, the old digest-only authentication shortcut). No new rank theorem, hash-filter experiment, or enlarged fixture for these.

The distinct mathematical change tested below is to use the **inverse of the source hash's fixed-message working-state permutation** as a whole-block transport, rather than local labels, a public digest-only diamond, additive private coefficients, or a proof transcript. The raw original message block selects the permutation, not merely its output digest. In principle the inverse transport might depend on actual raw evidence and bypass the digest-only substitution and local label splice; it needs a secret-correlated target state for every actual block. Do not assume such a target compiler exists. This is a preflight of that missing equation and the most direct known-state translation, before implementation.

## 1. Exact algorithm candidate, including the distinction between a round permutation and compression

For a fixed SHA-256 message schedule, the working-state round on eight 32-bit words (a,b,c,d,e,f,g,h) has

    T1 = h + Sigma1(e) + Ch(e,f,g) + round_constant + schedule_word
    T2 = Sigma0(a) + Maj(a,b,c)
    (A,B,C,D,E,F,G,H) = (T1+T2,a,b,c,d+T1,e,f,g).

Addition and subtraction are wordwise mod 2^32. Given the output and schedule word, recover a=B,b=C,c=D,e=F,f=G,g=H; compute T2, then T1=A-T2, d=E-T1 and h=T1-Sigma1(e)-Ch(e,f,g)-round_constant-schedule_word. Thus the fixed-schedule round and their composition P_m on 256-bit working states are public permutations. This is an algebraic observation, not a new cryptanalytic claim. SHA compression instead includes feed-forward F_m(s)=s+P_m(s) (wordwise addition), so the same inverse does NOT invert F_m. The equation for inverting compression at z would be P_m(s)=z-s with unknown s. Nor is a final double-SHA digest itself the working state of an arbitrary selected compression block. A full raw certificate allows honest recomputation of its relevant known internal state pairs, not the opening of a new unrelated hash preimage. No assertion about an active consensus implementation is made here.

Consider the attempted wrapping:
    Build(x,S):
        K <- uniform 256-bit state
        Y = H_cap("commit",ctx,K)
        E = S XOR ExpandHash("wrap",ctx,Y,K,len(S))
        return (x,ctx,Y,E,T_description)
    Open(C,w):
        parse/check entire ORIGINAL w
        deterministically select raw message block m and its actual input working state s
        p = P_m(s)
        Z = T(C,m,s,p,other known original-state pairs)
        K' = P_m^{-1}(Z)
        return E XOR ExpandHash("wrap",ctx,Y,K',len(E)).

Use distinct hash domains, canonical encodings and actual source typing; a public commitment and native verification can check a candidate K' or payload but cannot create it. A proposed source-dependent translation was to compute a state target from the known state pair, e.g. Z=p XOR H_cap("offset",ctx,Y,m,s,p), or wordwise addition instead. More generally T can be any efficient publicly serialized computation of the indicated already-known values and the other public capsule fields. Build may include polynomially many precomputed independent hash-state corrections (T_description), but cannot know the raw future message schedules. This is an actual partial Build and explicit Open attempt. Its precise correctness equation is

    T(C,m,s,p,...) = P_m(K)

for every qualifying ORIGINAL w, regardless of which raw m and known state pair it supplies. The same K must open every branch. Publishing P_m(K) for a particular m works for that m, but anyone given m and its target can invert; requiring m itself to be authentic before allowing the inverse is an optional code check, not a cryptographic gate. Publishing one public reference permutation m0 and P_m0(K) gives K to anyone by inverse on m0. Publishing only Y=H_cap(K) supplies no equation linking Y to P_m(K). Using the source compression F_m rather than P_m does not resolve the target-state correlation and loses the stated efficient inverse.

The direct identity correction Z=p gives K'=s, which is a public source state, not Build's secret (and the state can be fabricated outside the source verifier). A nonzero correction gives a different inverse but no reason that inverse equals Build's K. A precomputed collision diamond on final digest values does not solve this equation: its tails do not depend on the full raw message, and the output of a publicly accessible tail entered at an arbitrary allowed state is not cryptographically source authenticated.

## 2. Known-state translation check, in an ideal permutation diagnostic only

Test the proposed repair of deriving Z nonlinearly from already-known source state pairs rather than assuming a shared affine translation. This is a deliberately restricted idealization, NOT a model of concrete SHA-256 round schedules. Let P_m be independent ideal permutations of N=2^256 states for each m, with classical oracle evaluation and inverse. Choose a particular qualifying source witness independently of the fresh secret/capsule coins. For a diagnostic one can fix the complete finite source-generation transcript, then sample fresh K; this does not assert that future witnesses actually exist before funding, or that all adversarial auxiliary/source transcripts are independent. Condition on all allowed source information, prestate and classical setup/target computation transcripts, including K for the conditional analysis. Suppose the selected P_m has t distinct revealed input/output pairs and its value at K has not been queried or otherwise constrained, and suppose K is not one of these t inputs. A target computation using the existing pairs, other independent hash domains/permutations and public C, without additional queries touching the hidden point, fixes a value Z.

By deferred decisions, P_m(K) is uniform over the N-t unused outputs. Hence the probability that this Z is P_m(K) is zero if Z is already a revealed output and at most 1/(N-t) otherwise. The equality is exactly the successful inverse condition P_m^{-1}(Z)=K. This does not use an affine approximation or a low-degree invariant. More generally for a fixed fresh point one may make a list of at most q target attempts under the same transcript; its probability of containing the target is at most q/(N-t). Conditional on the explicit freshness event and ideal-permutation model only. In the especially simple case in which the known-source transcript is independent of uniform K and no setup query to P_m touches K, the chance K was among the t source inputs is at most t/N. Do not apply that latter bound to arbitrary dependent setup choices.

If a repair uses new queries to the selected permutation, the deferred-decision bound must charge any query that hits K, or inverse query that discovers K, at the time of its first revelation. A full proof would have to control these under the actual joint distributions. In particular it is not justified to assume a witness-dependent algorithm cannot compute K merely because K was initially uniform; its ability to do so is exactly the desired missing operation. Nor does the result justify treating SHA working-state permutations as independent random permutations: they share public round structure, schedules, and feed-forward. No concrete SHA security or QROM theorem follows.

The useful concrete boundary is the target synthesis: an efficiently invertible fixed-message permutation gives a public transport for a *specified target* without creating a target correlated with an unknown common state. A source verifier or proof of knowledge can authenticate a source state pair but provides no such new correlation. A source-block-specific target table precomputed on a subset of raw message schedules is not every-witness completeness; if target rows are indexed by raw m, publishing the row and m allows the inverse regardless of admission. Masking a row using the raw original preimage instead requires Build to synthesize that mask before m exists. The permitted raw source evidence is not an extra issuer-controlled key.

## 3. Disposition and next precise equation

The whole-block inverse attempt was selected to avoid the digest-only tail and independent-local-label attacks. Its actual inverse is available but the target construction is not. Reject the known-state offset and reference-permutation repairs before larger fixtures. If revisiting this direction, first give a concrete nontrivial cross-message identity for the full original source domains that synthesizes P_m(K) from serialized C and qualifying raw evidence, without publicly exposing K via a reference inverse, without a public digest-only shortcut, and without assuming an ideal hidden target evaluator. A real solution needs a joint simulator/reduction for that identity; neither the ideal-permutation diagnostic nor a reduced-round experimental differential supplies it.

No executable checker, code tests, agents, native signature generation, QPT extraction, full-public joint simulation, malicious setup/capsule validation or independent hash/native forgery reduction performed. Static algebra only. No generic impossibility or actual source defect. Keep R316 coverage-only, R225 slot-global veto versus truly activation-bound native message, actual three original grounds, complete typed source verification, claim/window/LC depth, N-of-N one-honest erasure, all fixed contributions, DA before funding and timely inclusion. No private source secret, independent puzzle, added work, new opcode, or non-hash fallback. No ordinary PR comment and no qualifying notification.