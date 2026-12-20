# Global prefix-frontier release preflight

2026-12-20. Analytic repair attempt, not a constructive advance meeting the original release gate.
Actual starting PR #1 head f629001e126e5c360885fbdcee28b5a6ec3aae56, syscoin/PVUGC, research/pq-wkem-validation-20260918, open/draft/unmerged. Read metadata, head commit filename, exact preceding note PUBLIC_ACCEPT_ENCODING_SIMULATION_PREFLIGHT_20261220_e0308fa.md (blob aa4d8880e36904593936e05e96c8cf892e7aaf14), and recent substantive comments R176/R177/R225. This new path returned NOT_FOUND/404 at starting SHA; immediately rechecked PR metadata and head unchanged. No web, external literature, new Core source claims, agents or executed checker. This is a pre-implementation analytic rejection per anti-spinning rule, not a test result.

## Selection before implementation

Missing original-source operation: construct a public, serialized source-conditioned route to the fixed independent Build pad, for arbitrary original BTC/SYS/burn challenge certificates unknown at setup. Keep the full original OR predicate R_x, not a tag comparison. Pad/encode the bounded canonical certificate as n bits; include canonicality in R_x. Build must not be given a qualifying certificate. Context includes all claim/source/native/capsule bindings.

Change relative to R289/R327 and the immediately preceding simulation failure: replace merged local-label states and additive corrections by a nonmerging binary prefix tree over the ENTIRE canonical source certificate. A leaf is a complete witness, and an accepting cylinder certifies that every completion of that prefix is qualifying. No equality of local labels across prefixes and no public simulator of accepting proof transcripts are required. Try to avoid exponentially many leaf masks by a compact frontier of rejecting prefix cylinders; form its complementary accepting frontier, then encrypt the SAME pad once per accepting cylinder. This is not a proposal to relax source verification, a fixed proof opening, or a new coefficient basis. Test the feasibility of constructing the frontier before any hash/GGM implementation.

## Candidate algorithms and the required compiler

Write [p] for the set of n-bit strings starting with p. Suppose a classical PPT compiler F(x) produces a finite prefix-free rejection frontier Q with

    union_{q in Q} [q] = {w : R_x(w)=0}.

The equality is exact: both inclusions needed. Build forms the trie of Q; every missing child edge in this trie whose ancestors are not in Q yields a maximal accepting cylinder. If Q is empty, the empty prefix is accepting; if Q contains the empty prefix, the accepting set is empty. Denote the accepting frontier P. With explicit Q, |P| <= n |Q| + 1 and construction is polynomial in n and |Q|. Each p in P implies R_x(p || arbitrary completion)=1. This complement construction uses no source witnesses as inputs.

One concrete intended serialization is fresh capsule context c, payload C0=sigma_cancel XOR Expand(K,c), and entries

    (H_tag(c, len(p), p), K XOR H_mask(c, len(p), p))

for p in P, with distinct hash domains and canonical length encoding. Open uses prefixes of the entire canonical w and the entry tags to select a matching entry and derive K, then unmasks C0. Honest correctness, conditional on exact F, collision-free tags among queried prefixes and the matching entries, follows because every qualifying w belongs to exactly one accepting cylinder and all entries mask the same K. False instances yield no entries. This is merely a candidate conditional syntax, NOT a security theorem, not an independent release primitive, and not an implemented compiler. There is no assumption that a hash of a prefix is a secret just because the prefix is long.

## Decisive preflight of F, including opaque rejection labels

If F is PPT, it gives a PPT search algorithm for the ORIGINAL relation before any actual capsule is received: compute Q, compute its complement P, and output p padded to n bits for any p in P (or report FALSE if P empty). The output is a complete original witness by exactness, not a supplied representation. This contradicts hard-TRUE original-witness search hardness on any ensemble for which the compiler is claimed to work. The same applies to a randomized compiler correct with high probability, even one using private Build coins: a searcher samples those coins itself and may run the public R_x to verify its result. If F requires fresh native key generation or a chosen secret payload, sample them as honest Build would; those independent keys do not confer original source evidence. The assumption here is hardness of the source ensemble given the allowed public statement and setup information, not an inference of hardness from the syntax of an NP relation. It would be legitimate to study an easy source ensemble separately, but that changes the target.

Try hiding the rejected prefix names in the capsule, retaining only a publicly computable exact recognizer M(p) for the frontier and a polynomial upper bound m on its number of entries. This includes hash-tag lookup with collision-free behavior. There is still a witness searcher that never inverts a hash or requests a hidden label:

    find(p):
        if M(p): return NONE
        if len(p)==n: return p
        a=find(p||0)
        if a != NONE: return a
        return find(p||1)

Call find(empty). In the visited search tree, stop at each rejected frontier node; there are at most m such terminals. If successful, there is exactly one other terminal (the found n-bit leaf). Every fully explored internal node has two visited children; internal nodes with only one visited child are confined to the final successful root-to-leaf path, at most n of them. For a finite rooted binary tree with L leaves, U unary nodes, and B binary nodes, edge counting gives B=L-1. Hence total visited nodes = 2L+U-1 <= 2m+n+1. On failure there are no unary nodes and all terminals are rejected, so at most 2m-1 nodes (for a nonempty witness domain). Therefore the opaque exact recognizer does not save a compact frontier: O(m+n) calls and ordinary classical traversal suffice. This is not an attack on actual source consensus; it is a feasibility check of the proposed compiler/representation. If the recognizer is produced by Build, a searcher can also simulate Build with its own payload and coins; no actual cancellation capability is needed. If collisions or approximation can cause false pruning, the proof no longer applies unchanged, but the candidate then needs an explicit all-original-witness correctness and unauthorized-release proof under those errors, not just a smaller approximate frontier.

The same reasoning applies to publishing an accepting-prefix cover in plaintext; concealing accepted prefix names with hashes is not a repair of F's requirement to generate their masks in the first place. A large frontier with a succinct public recognizer is not excluded by the small-m bound. In particular a recognizer that just runs R_x at complete leaves may induce an exponential search; it is not the missing compiler. The alternative would have to implement compact same-value masking for those exponentially many accepted leaves without enumerating the frontier or publishing a raw key. No such algorithm is supplied here.

This failure differs from split-mask splicing: the proposed representation does give each full trace its own path. It also differs from output-only proof simulation: no transcript simulator is assumed. Instead, the exact compact frontier required for polynomial serialized construction would already solve original certificate search. Do not execute increasingly large prefix fixtures or attempt another hash placement in this rejected design.

## Handoff

Retain global prefix separation as an anti-splicing invariant, but do not assume that exact rejected-cylinder pruning can be both publicly recognizable, polynomial-size and constructible without efficiently finding original witnesses on hard-TRUE ensembles. The still-missing equation is a compact public cryptographic transformation of a full valid source path to one independent Build pad, without an enumerable acceptance/rejection frontier, with a reduction-only joint simulator and arbitrary QPT recovery/forgery argument. A succinct recognizer alone is not the transformation. This is a scoped rejection, not an oracle separation or impossibility of source-specific hash release. No concrete SHA-to-QROM lift claimed. All three original OR branches, R316 corrected LC coverage, R225 endpoint scope, setup correctness, native acceptance and sibling-capsule requirements remain unchanged. No qualifying result or ordinary PR comment.
