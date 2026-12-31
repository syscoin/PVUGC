# State coalescence through source-path keys — construction preflight

2026-12-30; syscoin/PVUGC PR #1 open/draft/unmerged; branch research/pq-wkem-validation-20260918; start 62751d30a93cd84d6195154c2253f32845ba146d. Read actual PR metadata, substantive discussion R153/R176/R177/R225, head commit filename, exact ROOT_INDEXED_ROW_RETARGET_PREFLIGHT_20261230_f4bad47.md (blob c753c79e6aa76b5fc343ce2b37d93b8394720b59), WHOLE_INSTANCE_SELECTOR_PREFLIGHT_20261230_9bb306b.md (cedb88e2842eef23f609b8f5d4f950eddb9d2b62), DUAL_MODE_CANONICAL_PROOF_PREFLIGHT_20261230_8d32e1e.md (4c1afb097694360a5e69e0b913a8504cd1c8b409). Head rechecked unchanged; destination absent (404). No external web or new Core source claims.

## Selection

Missing operation: serialized public transport from original source evidence to a fixed hidden accepting capability. Change from root-indexed retargeting: try convergence to a *single* hidden terminal state via cryptographic state coalescence, instead of generating a new accepting label and finish correction for each complete witness root. The intended change against R289 is that only a transition from the full sufficient verifier state is permitted: merging two prefixes is legitimate only when their entire future continuation language is identical, not merely when their next local Boolean bit agrees. A sequence of such merges must still lift to a complete original witness.

Grant the same bounded deterministic ORIGINAL three-ground verifier R(x,w); no changes to carrier admission, claim scope, maturity, native endpoint, or original evidence. Consider a read-once witness-bit machine (with deterministic internal steps folded into transitions), with state (position, sufficient verifier state), initial state s0, a rejecting sink, and a single accepting sink a. The literal complete-state graph has already been rejected as nonpractical: do NOT enumerate it or run another complete-state graph fixture. The question here is whether the *source path* and a compact canonical quotient allow an actual hash-only generator for the necessary edge records without enumerating states.

For comparison, the exact record a graph implementation would need is
    E(s,b) = L(t(s,b)) xor H(ctx,s,b,L(s)).
The initial label is released; the accepting label masks the fixed native capability. If graph enumeration were polynomial, traversal from s0 would itself recover any reachable accepting path in polynomial time (even if records encrypted vertex identities under the reached keys), so such a graph does not address general hard-TRUE instances. Do not assume the existence of a useful small graph or use that special case as a construction.

## Candidate: deriving edge labels from the path, not a master seed

Use a public hash KDF as a forward ratchet. Start with a uniform published L(s0). For each witness symbol b and full transition state s, define
    U' = H_step(ctx,s,b,U).
This is computable without a secret evaluator and gives a distinct path label, including when two different witnesses reach the same semantic state. One can put the entire original authenticated carrier/transition data in s (with injective encoding); this does not change the following algebra. A chosen partial execution can be continued only by following a complete prefix if the hidden key were genuinely bound to the prefix. The ratchet replaces independent wire labels, so there is no need to provide a separate input-label chooser for each gate.

Now attempt to convert these path keys into *state* keys while preserving the genuine prefix provenance. The two cases of interest are a shared intermediate state and the single accepting sink. Let P and Q be prefixes reaching the same state, with their actual ratchet labels U_P and U_Q. A common L(s) requires correction values D(P), D(Q) satisfying
    D(P) xor U_P = D(Q) xor U_Q = L(s).
At the accepting sink, L(a) must additionally be known by Build, without a source witness. The pure ratchet is an explicit public algorithm, but is not yet an opener.

Candidate repair: a compact canonical predecessor/normal-form algorithm N(s) computed from the semantic state, with a correction derived from the canonical path label U_N(s). Define L(s)=U_N(s) and a correction D(P)=U_P xor U_N(s). This avoids needing root-indexed hidden output-hash samples. If N is public and yields a genuine complete prefix, anyone can compute L(s), regardless of whether they possess another prefix. In particular a publicly computable N(a) on a true instance outputs an original qualifying witness directly. Hard-TRUE completeness cannot be assumed for such N. If N(a) instead emits an artificial or syntactic canonical path (which may not be a valid original path), the identical ratchet computation gives L(a) to everyone, including on false instances. If N is derived from the particular opening witness, it need not be invariant across all witnesses; now L(a) is not a common Build-known value. This is a correctness/security check of the actual canonicalization proposal, not a lower bound on all canonical witness maps. No claim that original source evidence admits an efficiently computable representative is made.

## Attempt to use the source predecessor relation for coalescence

A different intended repair is to exploit a source predecessor pointer, rather than a separately computed canonical path. Let enc(e) be the complete authenticated source edge bytes, with all contextual state required by R, not merely the rounded ancestor tag. Try a key regression identity
    L(v) = L(u) xor H_link(ctx,enc(e))
for every admitted edge e:u->v, so that any route from a known endpoint can obtain the same semantic key by reversing the edges.

There are two distinct issues to address before implementation. First, this exact relation is consistent on a rooted tree, by defining labels recursively. For two distinct paths P,Q from a common state to the same endpoint it requires
    XOR_{e in P} H_link(ctx,enc(e))
      = XOR_{e in Q} H_link(ctx,enc(e)).
For fixed distinct paths with different edge multisets mod 2 and a fresh independent random-oracle domain H_link, this equality has probability 2^-lambda: condition on all outputs except one edge appearing an odd number of times in the symmetric difference. The necessary equality is therefore not supplied by source authentication. Source hashes cannot be asserted to provide this extra correlation. Including the complete path in the state avoids merging but fails to identify the common accepting sink. This fixed-path argument is just a candidate algebra check; it is not a bound for adaptively chosen paths or concrete SHA.

Second, even on a tree, the regression identity with a published start label is reversible using only public hashes of the edge bytes. It cannot make the start or terminal invariant hidden. Replacing H_link with an independent secret PRF would require public evaluation on the actual source edge without revealing that PRF; its serialized key would simply make the relation public. A separately hidden PRF evaluator is not an implementation. Publishing correction records for every possible edge is the already rejected full graph. No new coefficient basis or label-width sweep is warranted.

One can force path independence by taking the coboundary
    H_link(e:u->v) := F(ctx,u) xor F(ctx,v).
This exact algebraic change telescopes on every path, even arbitrary invalid paths. If F is public, the terminal value L(a)=L(s0) xor F(ctx,s0) xor F(ctx,a) is publicly computable without a witness. If F is a secret PRF, the needed public edge-difference evaluator must be cryptographically restricted to reachable valid transitions. A literal conditional check followed by F(u) xor F(v) exposes F's implementation/secret in a serialized program, or delegates it to a private evaluator. Further, the difference oracle must not expose disjoint valid-but-unreachable edges to an adversary that can splice them. No such restricted evaluator or full public simulator follows from the source predecessor relation. This coboundary alternative is explicitly rejected before implementing a reversible/affine fixture.

## Next equation

Retain the genuine improvement sought (coalescence at a single accepting sink and legitimate merging at full future-equivalent verifier states), not the failed ratchet, normal form, or reversible difference algebra. The actual needed equation is a compact edge transport
    Transport(C,s,U,e) -> U'
with a jointly simulatable full serialization, where U is cryptographically reachable from s0 under one consistent original prefix, U' belongs to the full successor state, accepting transports reach a Build-known hidden key, and arbitrary non-prefix evaluation/accepted native forgery reduces to an original certificate or independently justified QPT primitive break. It must not require revealing the whole graph, a master label seed, a public accepting representative, or a hidden edge evaluator. Original source predecessor pointers alone do not instantiate this equation. This is not a new impossibility theorem and not an independent assumption that can be inserted to claim success.

Nonqualifying symbolic construction/repair preflight. No checker, native signature, actual source validation, agent or quantum experiment invoked; no archive-wide novelty assertion. Preserve R289/R303/R327, R316 coverage correction, R225 native scope, all original OR grounds, network/DA and malicious setup conditions. No ordinary PR comment.
