# Source-edge streaming state lift — 2026-12-10

Nonqualifying symbolic construction/repair iteration. No ordinary PR comment.

## Continuity and selection

PR #1 open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 119c468a2c272d42b2493cb586afedd564887243. Read actual PR metadata, recent substantive comments through R225, head commit metadata, exact head SOURCE_DUAL_MODE_COMMITMENT_PREFLIGHT_20261210_f29633f.md (blob fecb0dc095688df12ecb633c5787aaafe357bd2b), and the three immediately relevant canonical-proof, namespace-signature and fixed-commitment MPC preflights at that same head. This new append-only path returned NOT_FOUND/404; rechecked head unchanged. Contents create has no expected-head parameter. No web, literature, whole PR diff, historical reconstruction, or new Core claim.

Missing operation: Build before future original evidence and public Open on every qualifying ORIGINAL certificate to the same frozen native payload, with joint full-public security. Rather than try another seed recovery on an independently generated commitment image or the R289 split-mask gate carrier, test whether the actual hash-chain/Merkle authentication edges can themselves transport a secret streaming hash state. Explicit mathematical change: a single opaque chaining state is carried along the actual authenticated path, not a collection of independently selectable wire labels or a low-degree private-coefficient evaluator. The proposed state transport uses Merkle–Damgard continuation, not a new hash assumption, and does not need a public secret-bearing label per verifier occurrence. Two distinct complete witnesses are allowed to take distinct paths. This avoids the specific local label splice as a starting construction; it does NOT automatically authenticate the supplied path cryptographically. Test the actual serialized transport and same-key equation before any implementation or performance work.

## Candidate 1: portable secret-prefix hash state

Use SHA-256 as a candidate capsule hash, not a claim about every hash operation in the actual source verifier. Let MD denote its finalized digest, pad(m) its standard glue padding for a message of length m bytes, and Continue(D,m,s) the public SHA-256 continuation initialized at the eight chaining words D after m bytes of complete compression blocks, then processing s with final padding for the total length. Define canonical source-edge encodings with lengths and direction; these are derived from the complete ORIGINAL evidence, not an alternative witness relation. For a path P=(e_1,...,e_t), let enc(P) be an injective encoding. Let a be a public anchor and ctx bind the original relation, all source/claim/window/depth/binding conditions, native VK/message, and capsule identifier. Let p=encode(ctx,a) have public fixed length. Build samples uniform secret k of fixed length, lets m=|k||p| interpreted as |k|+|p|, and computes D=MD(k||p), m'=m+|pad(m)|. It can publish D,m' as a portable initial state. Define

    L(P) = Continue(D,m',enc(P))
         = MD(k||p||pad(m)||enc(P)).

The second equality is exactly the ordinary SHA-256 length extension identity, not a programmable random-oracle claim. If streaming edge-by-edge using raw compression, retain the ordinary block buffer and length count; equivalently the above one-shot formula specifies the final state unambiguously. No secret gate-label translation is needed to calculate L(P) after D is supplied.

Try Build using a fixed setup-known reference path P0 and E=sigma_cancel XOR Expand(ctx,L(P0)). Open would compute L(P) from the actual evidence path and recover E XOR Expand(ctx,L(P)). Expand is a fixed domain-separated SHA-based counter expansion with a full 256-bit first block; assume the native payload uses that full block for the stated pad-collision observation. This is a serialized polynomial procedure, with the original source-verification predicate available in Open. It is not a WKEM.

Two separate failures:
1. Raw recovery is public because P0 and D suffice, even if the proposed honest Open insists on the original verifier. If P0 is hidden and no longer public, that particular attack is not asserted; instead setup has created an additional independent hidden path that original certificates need not reveal.
2. Exact same-key correctness for all qualifying witnesses is not provided. Suppose a single capsule admits two different known complete qualifying certificates whose encoded paths differ. If L(P1)=L(P2), the honest setup party that knows k can form the two distinct full padded-prefix messages above, exhibiting a SHA-256 collision. If L values differ but the first full expansion block is equal, this instead gives a collision in the domain-separated expansion hash. This implication uses honest witness executions and known setup randomness, not an adversarial internal-state extraction. It is conditional on the two paths being different and available in the chosen instance, and on the exact pad equality (or successful correctness with both paths). It is not an assertion about existence or count of qualifying actual chain histories. It shows that simply extending one secret prefix along arbitrary different authentic paths cannot promise a common pad under its own collision assumption. Choosing a different P0 does not address either issue. Making the path encoding discard differences until the same public anchor/terminal state remains gives a different proposal requiring analysis of what actually guards release.

## Candidate 2: label the actual source node rather than the path

The natural repair is path-independent labeling, to avoid the collision requirement. Define v to be a canonical ORIGINAL authenticated node/state identifier, including the type/domain as appropriate; for an authenticated edge e let v'=Parent(v,e) be the actual public source transition. Try D_v=MD(k||encode(ctx,v)). Desired public operation:

    Lift(C,v,e,D_v) = D_{Parent(v,e)}.

This changes the semantics of the secret state: paths reaching a single identical source node now agree by definition, not by forcing a SHA collision on two path encodings. The relevant operation would also have to ensure that fake transitions and standalone fabricated terminal IDs cannot yield the secret state. No assumption that every original challenge branch ends at one common node: the three independent OR grounds still need a genuine terminal release operation, even if this edge lift succeeds.

Attempt to implement Lift using the available portable-state continuation. For canonical node encoding N(v), let m_v=|k|+|N(v)|. The proposed output Continue(D_v,m_v+|pad(m_v)|,enc(e)) is exactly

    MD(k||N(v)||pad(m_v)||enc(e)),

not MD(k||N(Parent(v,e))). For a fixed-width node encoding these are distinct messages even if the source transition uses a SHA compression or a hash of a sibling pair. Equating these outputs for the honest setup key would exhibit a collision, not a legitimate length-extension identity. Domain/direction/length handling does not turn a hash of concatenation into a secret-prefix hash of a hash. This is a failure of the explicit transport equation; it does not rule out arbitrary other public Lift algorithms.

A repair with public transition wrapper around a portable state cannot just return the parent node's public hash as the label. That makes the terminal label public. Supplying D_v' in an edge table would allow ordinary symmetric wrapping under D_v for setup-known edges, but Build does not know future original authenticated paths. Exposing a reusable secret-prefix initial state before processing N(v) makes every D_v publicly computable, including a fabricated terminal ID. Conversely an initial state that is hidden cannot be used by public Open unless genuine original evidence cryptographically yields it. Those alternatives do not require another local wire-label mix or an affine representation attack.

Try the dual orientation: use actual source node v as a public starting chaining state, and let the secret payload derive from a fixed hidden suffix b after that state, i.e. a domain-separated, length-specified compression/continuation F_b(v). Build can evaluate F_b at setup-known v without any future witness. A claimant can compute authenticated v but not the hidden suffix. Publishing b gives everyone F_b(v) for any public v, including any setup-known terminal. Leaving b hidden simply moves the original missing public evaluator to the suffix; standard hash continuation does not evaluate secret future blocks from a public prefix state. A source path is not an opening of b. No online issuer or alteration to source validity is allowed to fix this.

## Simulator and next construction obligation

For candidate 1 with public P0 the real mask is publicly known. A dummy uniformly random E is distinguishable by deriving the raw payload and applying the actual native verification (or by comparing two known challenge payloads in a corresponding confidentiality experiment). This is a classical public computation, hence also available to a QPT adversary; no oracle transcript or extraction is needed. For the hidden-P0 variant no joint simulator or correctness has been supplied. The collision arguments use a pair of honestly generated messages, not a claim that arbitrary unauthorized native forgery implies a SHA collision. For candidate 2 neither the serialized Lift nor its full-public simulator has been obtained. A simulator must preserve native key/message and source-producer correlations, sibling capsules and selective openings; a proof only about standalone secret-prefix digest pseudorandomness would not establish this.

A future source-level transport approach must implement, without revealing a reusable key seed,

    Seed(C,w_prefix) -> L(v_start)
    Lift(C,v,e,L(v)) -> L(Parent(v,e))
    Finish(C,w,L(v_end)) -> fixed hidden pad,

with the whole original qualification cryptographically required, arbitrary evidence paths (including distinct terminal IDs and the three independent OR grounds), and joint simulation/extraction for arbitrary QPT public recovery and accepted native forgery. Merely stipulating these three operations is not an independent foundation. Source-state binding can be useful for correctness of transitions but does not itself supply secret transport or cross-branch common-value release. Reject further prefix/suffix padding, state-word, or domain-string variants without a new transport mechanism.

No local checker, source fixture, subagent, native signature, actual Core verifier, or QROM proof was run. This is a symbolic construction with explicit continuation algorithms and repair equations; no full Build_inc/Open_inc, simulator, deployment recommendation, or qualifying missing advance. No changes to R225 activation scope, R316 coverage clarification, source/claim relevance, network assumptions, or setup/preauthorization obligations.
