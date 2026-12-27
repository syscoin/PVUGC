# Residual-state frontier — hash-only construction preflight

2026-12-27. Actual starting head f393cbb071689abcc063ff47fc7f85d12b6b141a, syscoin/PVUGC PR #1, open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Read actual PR metadata, returned recent substantive discussion (R153/R176/R177/R225), starting head changed filename, exact WHOLE_GARBLING_REFRESH_PREFLIGHT_20261227_5178391.md (blob 41e0e0a6ca8851d11c2ce4e52684f92d5693858a) and FULL_INDEX_CONSTRAINED_SHARE_PREFLIGHT_20261227_c0507fc.md. Checked this new path absent at exact starting head (404 NOT_FOUND), then rechecked PR head. No new Core source claim, external literature/search, agent or executed cryptographic test. Mathematical preflight, not an archive-wide novelty claim.

## Selection before implementation

Missing operation: compact public transport of the same hidden cancellation key across all and only genuine complete original certificates. Change relative to the whole-index refresh and split-mask splicing: use equivalence of **residual languages** rather than equality of witness indices or equality of local semantic bits. A merge at a residual state is safe for functional witness consistency because any continuation accepted from one member is accepted from every member. This is stronger than sharing a wire label when a single local bit agrees. Attempt to use this to place the hidden key only on a small terminal frontier, with an ordinary hash-only transport from the large implicit prefix space to that frontier. No independent hash puzzle, arbitrary witness normalization or canonical witness requirement.

Grant symbolically a bounded Boolean verifier V_x(t) of length n, where t is a padded canonical complete original certificate (including branch selector and necessary trace data) and accepted t projects to qualifying original evidence. This retains the entire three-ground OR and actual claim, source, maturity and relevance semantics; it is not a new implementation of those checks.

For a prefix p at layer j define its residual function f_p(u)=V_x(p||u), |u|=n-j. Define p~q at a common layer iff f_p=f_q as Boolean functions. The equivalence has the exact right-congruence property: for either b, f_{pb}(v)=f_p(b||v), so p~q implies pb~qb. At the final layer there are only accepting and rejecting classes. Thus transport across a genuine merged state followed by arbitrary continuation cannot create an accepted string whose original prefix and continuation do not satisfy V_x. This is the explicit mathematical reason to attempt this alternative rather than independent local-label corrections. It is functional, not yet cryptographic; semantic equality of states is not itself a secret.

## Candidate A: hash-locked residual transition rows

For each class r at layer j sample independent lambda-bit node key L_{j,r}, with L_{n,1}=K uniform and all other keys independent. Use exact deterministic transition delta_j(r,b)=f_{pb} for any representative prefix p of r. The root key is public. Publish authenticated rows (an explicit graph representation for now)

    C_{j,r,b} = L_{j+1,delta_j(r,b)}
                 XOR H(enc("residual-edge",ctx,j,r,b,L_{j,r}))
    A_{j,r,b} = H(enc("residual-auth",ctx,j,r,b,L_{j,r},
                        delta_j(r,b),C_{j,r,b})).

Publish D=sigma_cancel XOR Expand(H(enc("native-pad",ctx,K))). Context includes the claim/capsule/native message bindings. Open from the root, using the bits of t, follows rows, obtains terminal key and uses D only on accepting state. Authentication is domain separated; it does not make semantic state transitions valid when setup lies. Completeness for each original t follows by induction on j in the explicit correctly built graph. This is not a public compiler of the original relation: the exact residual graph may have exponentially many classes, and computing equivalent classes by truth tables also takes exponential time. No independent-label QROM result is asserted for this entire view.

Even granting a compact explicit graph, there is a separate hard-TRUE issue: the adversary can simply explore all outgoing bit transitions of each reachable node with its legitimate key, recording the prefix that reached it. A canonical state merge lets exploration discard the alternative prefixes. If reachable width is polynomial and transitions publicly executable in polynomial time, this is a classical PPT search for an original witness on every TRUE instance, independently of native signatures. Hiding row indices but providing a public deterministic next-step algorithm does not help if the state token remains canonical and polynomially many are reachable: store one prefix and token per visited state per layer, enumerate both bits. This is not a violation of a witness-recovery implication (the search actually finds the original certificate); it is a loss of the intended hard-TRUE regime for this representation. If labels are distinct for each prefix even when the semantic state agrees, deduplication no longer follows, but then a compact node-key compiler has not been supplied. Do not implement an explicit graph, even as a larger synthetic experiment.

## Candidate B: use only a terminal frontier of small residual languages

Choose suffix length k=ceil(log2 n). Given any complete prefix p of length n-k, its residual truth vector

    r(p) = ( V_x(p||u) : u in {0,1}^k in lexicographic order )

can be evaluated in classical PPT without knowing a qualifying full witness. This avoids testing equivalence of long suffixes; equality of r is now a literal comparison of polynomial-length strings. No claim that the number of distinct vectors is polynomial. For a frontier having a small number of classes, or even granting that number symbolically, attempt to create just one hidden bucket key L_r per class and a terminal subgraph of depth k using Candidate A. The remaining source-dependent step is to publicly recover L_{r(p)} from **a real prefix p**, without releasing L_r to someone who simply supplies a desired residual vector. The root prefix is not secret, and the prefix may contain future Bitcoin/Syscoin evidence not available to Build.

Attempt an ordinary hash-tree prefix seed S(p) generated from a single public root seed, and one correction W_r per frontier class. Define

    U(p) = H(enc("frontier-mask",ctx,p,S(p),r(p)))
    L_{r(p)} = W_{r(p)} XOR U(p).

This would allow Open to reach the terminal frontier without building the prefix graph. But for two distinct prefixes p,q with the same r, the single correction requires U(p)=U(q). In the ideal random oracle their distinct encoded inputs produce independent uniform outputs. Selecting W_r using one representative prefix therefore does not give correctness for the other except probability 2^-lambda for a fresh independent output. This is the random-hash-collapse regression, not a new attack or proof about concrete SHA. Reject this mask variant before implementation.

Try deleting the prefix from the mask and replacing S(p) with a per-residual seed derived from public r, so the mask is constant on each class. The intended correction now works for every prefix. But all inputs needed to compute the mask are public once r is supplied. The adversary can invoke the raw equation with an accepting residual class from the terminal representation without finding any p in its preimage. Requiring Open to first compute r(p) is an optional honest-code check. If the terminal class identities and their acceptance continuations are hidden, the builder also needs a public means to reach the correct hidden class. Public r or public hashes of r alone cannot prove reachability. In particular an arbitrarily supplied final residual r=1 (or a vector with a selected accepting suffix) is not authenticated source evidence. The attack is on the proposed construction when it publishes the terminal classes/rows, not a claim that all residual-state representations leak.

Third attempt: keep S(p) hidden but release a constrained subtree key for every prefix cylinder on which r(p) is constant. For a single class r, the needed domain is exactly

    D_r = { p : for every suffix u of length k, V_x(p||u)=r[u] }.

A GGM key for an individual prefix cylinder is easy; the partition into maximal cylinders inside D_r can be exponential. E.g. in a toy Boolean function whose residual depends on parity of the prefix, each class has only singleton maximal cylinders (any unfixed prefix bit can flip parity). This example only shows class count does not bound cylinder count; it is not an original source relation or an impossibility statement for all constrained PRFs. A general constrained key for D_r would still need to produce the **same** secret L_r for each allowed p rather than independent leaf values. Publishing L_r in the evaluation code is exactly the missing source-dependent public release, not a repair. An ordinary constrained PRF with arbitrary circuit predicates, even if granted, does not by itself transport a common hidden bucket key. No private/ideal evaluator is substituted for this step.

## Joint simulation obligation and handoff

The exact operation left by the terminal-frontier direction is:

    BuildFrontier(x,{L_r},ctx) -> public F
    EvalFrontier(F,p) = L_{r(p)} for every genuine prefix p,

with a polynomial-size representation, plus joint simulation of F, terminal row data, native verification context and related capsules that prevents use of any accepting residual key without an actual prefix and corresponding original certificate (or justified independent QPT break). It may be possible to eliminate rejecting keys entirely; that would still need to build the accepting release correlation. This specification is a gap, not an assumption to be used as a primitive. The ability to calculate residual vectors for short suffixes is only a public classifier, not a means to produce hidden keys. The independent-label simulation of the terminal graph, even if proved, would not simulate the correlated F or prove arbitrary hard-TRUE recovery and accepted native forgery.

The residual merge changes which partial states may safely share a continuation, but does not supply a compact cryptographic transport into the shared state. Do not repeat graph-width sweeps, terminal suffix table packing, public residual masks, or another prefix hash placement. A future candidate must implement the missing reachability-conditioned many-to-one transport or use a different foundation. This preflight is not an impossibility theorem, source-specific security proof, or qualifying advance.

All original OR grounds, R316 maturity/ancestry correction, R225 native scope, one-honest preauthorization, malicious capsule correctness/DA, arbitrary QPT auxiliary/sibling and selective-opening security, exact recovery versus accepted forgery, and network assumptions unchanged. No ordinary PR comment or task disablement.

Preservation: unique create-only research path; Contents API has no expected-head CAS, so actual head rechecked before write. Read back exact bytes/blob at returned commit, verify parent only if metadata supplies it.
