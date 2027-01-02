# Claw target transport — construction preflight

2026-12-28 UTC. Actual start 7bb45f81e15f8f190129e74aa8b80877eaeac506, syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918. Read PR metadata, latest returned substantive issue comments including R153/R176/R177/R225, start commit's one-file patch (MPC_VIEW_COMPLETION_PREFLIGHT_20261228_0e145f2.md), and exact-version SPECIAL_SOUNDNESS_RESPONSE_BRIDGE_PREFLIGHT_20261228_c1ec967.md. Unique new path returned 404 NOT_FOUND at start; head reread unchanged. No external search, new Core source claims, invoked agents, or executed cryptographic tests. Mathematical construction preflight; not an archive-wide novelty claim.

## Selection and missing operation

Try a source-conditioned inversion route, distinct from local labels, missing MPC messages, and special-soundness response pairs. The operation is a public, witness-controlled *transport of an entire claw* to a fresh builder-selected target, where the recovered seed supplies the same native capability for every original witness. The mathematical change intended to avoid occurrence splicing is to make a complete source-dependent pair the input to a global target inversion, rather than reconstruct a secret by mixing intermediate wire labels. An arbitrary pair of local labels is not a target preimage. Test the transport algebra and its simulator before implementing any original-source verifier. A mere proof that a pair is a claw is not the desired transport.

Keep V_x(w) as the bounded full ORIGINAL relation, including all three independent grounds and original certificate projection, without assuming a new source feature or modifying the maturity policy. Let G be a public hash expansion from lambda-bit seeds to n-bit outputs with n >= 3 lambda. Use separate domain-separated H_k for pads; assume a seed-preimage hardness game for G on uniform seeds against QPT algorithms, not a theorem derived from SHA. For a first preflight, generously grant a complete deterministic source encoder E_x(w) -> (p,q) with

    G(p) XOR G(q) = c_x,

where c_x is fixed from public x and context. The actual encoder is not established. Granting it isolates whether the proposed target transport could work even if source-to-claw encoding were solved. No representation-only extraction from an attacker is assumed.

## Candidate: randomized target claw

The builder knows a native signature sigma and chooses independent uniform seeds a,b. Form

    y = G(a)
    Delta = G(a) XOR G(b) XOR c_x
    L(u) = G(u)
    R(v) = G(v) XOR c_x XOR Delta
    D = sigma XOR Expand(H_k(enc(ctx,a))).

Serialize J=(x,ctx,c_x,y,Delta,D,native public checking data). This is classical PPT without original w. The builder's pair (a,b) is a claw at y. Candidate Open derives (p,q) from any qualifying original w, transports it to a target pair (u,v) satisfying L(u)=R(v)=y, and uses u=a to recover the fixed signature. Exact seed recovery is the candidate design, not a claim that collision resistance alone enforces unique seeds. On ideal uniform G with n >= 3 lambda, a union bound over the entire seed space gives collision probability at most 2^(2 lambda-n-1); alternatively the candidate must supply a canonical key shared by any alternative target preimages. Neither is a concrete-SHA theorem.

The offset makes a target claw exist even on FALSE x. This is not inherently an attack: the sampled target seeds remain hidden. The claimed cryptographic gate must be that a real source pair, not merely the equality of two hash outputs, permits target transport. The target-pair equations explicitly eliminate c_x:

    G(u)=y,  G(v)=y XOR c_x XOR Delta=G(b).

Thus, even perfect source claw validity does not furnish either target preimage. Local recombination cannot help by algebra alone: XOR of hash outputs does not give an XOR of their seeds. A genuine pair-only transport operation might avoid the previously recorded local label splice, so examine its reduction before dismissing it.

## Preflight of the global transport

Suppose a classical PPT transport T(x,ctx,w,y,Delta) returns u with G(u)=y for every original qualifying w and with overwhelming probability over a,b. Fix a true source instance and qualifying witness available independently of a,b; for asymptotic games this must be an efficiently samplable family of instances and witnesses, or an explicitly allowed independent polynomial-size advice family. Take c_x and all setup context independent of target seed a. A QPT inverter for G receives challenge y=G(a) for uniform unknown a, samples its own uniform b, sets Delta=y XOR G(b) XOR c_x, and calls T on that known qualifying original w. This reproduces exactly the transport input distribution and returns a preimage of y with the same probability. No query log, internal state, rewind or classical extraction from an arbitrary QPT adversary is needed. This is a straight-line reduction using T's own stipulated output. It also works if T is QPT with a classical output. If a candidate only returns v to use as the key, reverse the roles and simulate the public target images with a challenge for b instead.

The reduction does NOT simulate a native ciphertext D involving the unknown seed a or correlated native checking data depending on it. It therefore rejects the specific transport whose inputs are the public target claw data and original evidence, before the native mask is attached; it is not a proof against a general capsule-dependent transport. Do not silently promote this restriction. In particular, using an arbitrary Open that returns only sigma is not automatically an inverter for G, and the argument does not extract an original witness from arbitrary native forgery.

Alternative: publish a helper enabling pair transport by an action on output values. Suppose a public action A_d on output values is transitive with publicly computable d taking any sampled value to y, and a public seed update U_d satisfies G(U_d(t))=A_d(G(t)) for arbitrary t. Then sample t, compute d, and apply U_d without any original certificate. This breaks the proposed gate even on FALSE. If the update is instead a pair-only action requiring a genuine source claw, with no arbitrary single-seed update, the preceding reduction applies whenever the action can be computed from x,w and the two target images. Thus neither a transitive public action on each seed nor a source-dependent pair action on images alone provides the required route. This is not an argument that all possible secret-dependent helpers reduce to these actions.

A candidate repair would add J_aux=Help(x,a,b,ctx) not simulatable from G(a),G(b) and independent source data. It must be sampled without w and make the target seed recoverable using every w. Giving J_aux as an unimplemented witness-controlled inverter or encrypting a using a source-claw-dependent pad known only after w exists reintroduces the missing release operation. Giving public inversion assistance that applies to arbitrary starting seeds reintroduces the FALSE attack above. No candidate Help with a concrete public evaluator and joint simulation was derived in this iteration.

## Handoff

The distinct constructive task for this route is a hash-only source-conditioned target inversion compiler:

    BuildHelp(x,ctx,a,b) -> serialized J_aux
    Transport(x,ctx,J_aux,y,Delta,w) -> u
    G(u)=y and key(u)=key(a) for every original qualifying w.

The helper must contain a concrete seed-dependent correlation outside the public target images, while jointly protecting against arbitrary QPT recovery on FALSE and hard-TRUE distributions, including native checking keys/messages, correlated capsules and malicious source coins. Source-to-claw encoding E_x must also be implemented from the original evidence, not an invented source puzzle or a common witness. Exact signature recovery and accepted native forgery need distinct analysis; malicious capsule generation/correctness before funding remains required. The compiler above is a missing equation, not an independent primitive assumption or result. Reject image-only transport before implementation; do not expand seeds, test another hash placement, or construct larger synthetic claw fixtures as progress.

No qualifying original release advance, no tests claimed, no native PQ signature construction or QPT security theorem for a capsule. Original three OR grounds, R316 LC correction, R225 activation scope, one-honest N-of-N preauthorization, network/DA assumptions, and hash-only constraint unchanged. No ordinary PR comment or disablement.

Preservation: unique create-only path; Contents API has no expected-head CAS; reread PR immediately before write. Read back exact content and blob at returned commit and parent if supplied by connector metadata.
