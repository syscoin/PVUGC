# Whole-source oracle-query intersection release — 2026-12-03

NONQUALIFYING static construction/repair preflight. No original-source WKEM, native capability implementation, QPT theorem or ordinary PR comment.

## Selection and provenance

Actual start and pre-write metadata: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head eac8dfeea22b8f4cc1fad5507f623ed812957d57. Read recent substantive comments R176/R177/R225 and exact-head BEAVER_FINAL_GATE_PUBLIC_OPENING_PREFLIGHT_20261203.md (blob 1dfb93193f4e7a546abd9f163c85f26c13bf7977), COMMITMENT_CHALLENGE_RETARGET_RELEASE_PREFLIGHT_20261203.md, REGISTER_REKEY_CONTEXT_MERGE_PREFLIGHT_20261203.md and PAIRED_FUNCTION_KEY_DUMMY_FRONTIER_PREFLIGHT_20261203.md. Narrow commit searches for query intersection and hash puncturable found no results; not evidence of novelty. Destination absent (404). PR metadata endpoint also included a very large diff; it was not used as a research input or swept. No web, new Core claims, external agents, or executed checker. Static preflight only.

Missing operation: serialized classical-PPT Build(x,S), public Open(C,w) for EVERY qualifying ORIGINAL w returning the SAME frozen native capability S. Change from joint Beaver final-gate, public coefficient evaluators, and local garbling labels: use intersection with private setup hash-query inputs as the authorization carrier, rather than a publicly callable multiplication, or label composition. Require a whole-source query transcript (not just intermediate label matches) to derive the matching handle. The initial raw-query variant fails the already recorded source-pad test; do not implement or enlarge that variant. Examine the full-transcript repair for actual Build and full-view composition before any fixture.

## 1. Explicit finite private-query carrier, and raw-input rejection

Let D(ctx,w) be the ordered, canonically encoded transcript of all source authentication hash inputs and outputs obtained by the bounded original verifier V_x(w), with domain, exact claim context, source role, occurrence, and canonical witness bytes included. For this diagnostic grant correct complete deterministic V (all three independent OR grounds); this is not an implementation of consensus. D is classical publicly recomputable given w. Build chooses a polynomial list T of private strings t and publishes rows

    I_t = H(index,ctx,t)
    E_t = S XOR Expand(H(key,ctx,t),len(S)).

Index and key domains are disjoint. Open computes candidate handles from the evidence and uses the row with matching index to recover S. A native check can reject accidental wrong masks; this is not cryptographic source validation. S can be fixed and correlated with a native VK. The table is an ordinary hash lock, not an assumed ideal private evaluator. A matching handle directly decrypts without supplying a verifier trace.

First candidate: T contains some setup-known source hash inputs (e.g. parent/child/commitment inputs). Open scans the authentic source trace. This variant is immediately rejected: any known handle can be used outside the trace, even by an unrelated or rejected source evaluation. A successful local hash computation is not proof of a qualifying history or maturity. Adding a full-source check in Open does not change the raw decryption equation. No extra test justified. This is the previously recorded source-pad issue, not a new attack on source consensus.

## 2. Repair: require a complete original-certificate handle

Try binding the entire source certificate to one handle instead of relying on any single query. Let

    u(w) = Encode(ctx,w,D(ctx,w))
    t(w) = H(full-transcript,u(w)).

Use distinct domains for full-transcript hashing, indices and pads. Open computes t(w), after checking the complete original predicate, then locates its index. No concatenation of local labels or partial witness switching suffices to create the exact complete transcript of another witness. Grant collision-free hashing on the finite set considered in the next identity; this is an explicit conditional combinatorial statement, not a concrete hash assumption proven here.

For every accepted w, exact correctness of this proposed table requires a matching row, i.e. t(w) in T (except for accidental index collisions or accidental correct independent pads, neither a correctness mechanism). If W is any finite set of distinct qualifying canonical witnesses with distinct full-transcript handles, then

    |{w in W : t(w) in T}| <= |T|.

This counts the necessary private inputs, not hashes made during Open. It holds for a fixed setup output even when Build is adaptive, samples t directly instead of constructing u, or retains malicious source coins. No uniform distribution of actual Bitcoin/Syscoin certificates is asserted. If a diagnostic source family has M distinct valid transcript handles, uniform selection on that family gives coverage <= |T|/M; for every-witness correctness, all M must be covered. The original specification has no independently established polynomial bound on all possible future qualifying full transcripts, or algorithm enumerating them at Build. In particular the source window alone does not provide such an enumeration. Setup cannot use witness-specific hash programming as an ordinary concrete-hash operation.

A second variation omits w from u and keeps all authenticated transcript events. This only helps if distinct source witnesses share a transcript handle. It leaves the actual operation of finding a computable equivalence-class compression with both full coverage and cryptographic source enforcement. Do not assume the set of compressed handles known from baseline data; if it were known or enumerable, those raw handles would open independently of a qualifying source proof. Thus the full-transcript repair changes the splice premise but has no demonstrated witness-free PPT Build.

## 3. Attempt to compress the private dictionary by a hash tree

An explicit repair attempt replaces the finite list T by a seeded GGM tree: Build chooses root seed k, gives a polynomial set of subtree seeds/indices and common capability masks, and a complete transcript determines a root-to-leaf path p(w). The intended operation is to reach the release handle using the source-derived path, not to publish all leaf handles.

There are two separate possible meanings of this proposal. If a released subtree seed and public path bits suffice to compute the decryption handle for an entire authorized subtree, anyone can derive descendant handles, without authenticating any source evidence. If masks are attached only to the root of such a subtree, the root seed itself is a usable handle. If the masks differ by descendant leaf, the actual polynomial algorithm for those masks must still be supplied. A compact authorized-prefix list may provide a known accepting witness in an easy relation, but it is not a compiler of the original hard-TRUE relation. No proof that every original accepted path lies in an efficiently computed, all-valid subtree is available. If a subtree seed is kept private, neither a source path nor its public hash gives that seed from the GGM expansion alone.

A public salt or independent public path remapping does not generate the missing private handle. If masks can be generated at any public path without knowing the private seed, the evaluator must implement the nontrivial source-dependent correction; giving it the seed as a cleartext constant defeats the hash-lock premise. If a known attack on public raw handles applies, reject without implementation. The missing change is not tree depth, mask width, a bigger table, or another PRF seed.

Exact next equation for a genuinely different construction:
    (C,T_private) <- Build(x,S;r)
    t <- Derive(C,w)
    Recover(C,t)=S for every ORIGINAL valid w,
where Derive is public and the effective private release-handle family is compactly generated without revealing its useful handles or requiring enumeration of w. On FALSE, and hard-TRUE without a qualifying original certificate, the full public object must not enable an accepted native capability. This is a specification of the unresolved joint source/handle operation, NOT an independent assumption or a claim it exists. The finite dictionary and public-subtree repairs do not implement it.

## 4. Joint-view check and scope

Domain separation of ciphertexts is necessary but not sufficient for shared-handle composition: if two rows use the same underlying raw handle a, and t_i=H(handle,ctx_i,a), disclosure of a from a legitimate sibling can derive both t_i regardless of independent pad domains. A context-distinct ciphertext does not make evidence for one context sufficient for another, or constrain a native signature after release. With complete context-specific transcript handles the raw reuse equation need not apply, but that is the unimplemented full-coverage case above. The simulator must jointly reproduce the native key/message, source commitments, auxiliary dependence, malicious source-coin retention and sibling openings. Independent random-pad security conditional on no private-handle disclosure does not prove that condition in the original source-dependent distribution. Neither the cardinality identity nor the raw-key check extracts an original certificate from arbitrary QPT recovery or accepted native same-message forgery. No claim about concrete SHA from a programmed-oracle argument.

Preserve all three independent original OR grounds, relevance and actual LC maturity, finite authenticated burn refutation, malformed-carrier typing, R316 coverage-only correction, R225 slot-global versus activation-bound endpoint scope, useful one-honest N-of-N setup/erasure and release of every required contribution without online authority. No original predicate changed. This note rejects the explicit finite and tree carriers before further resource expenditure; no solution, restricted positive lemma, or progress notification.
