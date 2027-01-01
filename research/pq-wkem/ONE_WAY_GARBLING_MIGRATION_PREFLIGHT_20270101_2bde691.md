# Noninvertible whole-certificate garbling migration — 2027-01-01 UTC

Nonqualifying bounded analytical preflight. Actual syscoin/PVUGC PR #1 open, draft, unmerged; branch research/pq-wkem-validation-20260918, start 2bde69102fbb4540c6faffd4d453821b54088967. Read metadata, recent substantive comments R153/R176/R177/R225, exact latest commit, EXCEPTIONAL_OPENING_TRANSFER_PREFLIGHT_20270101_a83511c.md (blob e1b61bc1a3d76114ff9465d7bd9e7fee33070e3e), and immediately preceding WHOLE_CERT_DPF_TRANSFER_PREFLIGHT_20270101_b0ea4c2.md at a83511cc8f56e6576a0982bd9610561c15a8ba15. No archive-wide novelty claim.

## Selection before implementation

Required operation is the serialized, public, all-original-witness release of the same cancellation capability. Try migrating a *single* hidden-payload garbling to a noninvertible namespace indexed by the full original certificate, instead of changing its hidden DPF root or using a conditionally equivocable digest. Unlike a reversible frame (public XOR offsets/permutations), the proposed migration hashes the original labels with the full-certificate tag, so knowing a migrated label does not supply a public inverse or enable direct normalization to the old label. This is the proposed mathematical change to prevent the R289-style cross-witness splice. It must also allow a public evaluator to migrate ciphertext rows without exposing the old labels. Known random-hash collapse and reversible-frame regressions are immediate preflight risks; test the necessary equation before implementing any fixture. This is a proposed repair, not a construction claim.

## Candidate and necessary row equation

Let x encode the full withdrawal context. The complete original verifier V(x,w) includes all three independently sufficient original challenge predicates. Set s=H_cert(context,x,enc(w)), with canonical certificate encoding and domain separation. Build generates a conventional bitwise garbling of V with a fixed accepting output capability (or independent capsule key), using independent lambda-bit labels per wire and bit. A gate row with semantic input bits i,j and output bit f(i,j) has labels a,b,c and ciphertext

    D = c xor H_gate(g,a,b).

Use explicit wire identifiers and row identifiers in the domain encodings, avoiding any accidental identification of label addresses. For each certificate namespace migrate every label on wire v via

    L'_v = H_move(context,s,v,L_v).

This map is noninvertible in the random-oracle idealization. The intended Open would derive the selected input labels from the complete original evidence, migrate the public rows, evaluate the migrated garbling and obtain the fixed capability. Even granting a way to derive all selected migrated input labels, an actual migrated row must satisfy

    D' = H_move(context,s,v_out,c)
         xor H_new(g,s,H_move(context,s,v_a,a),H_move(context,s,v_b,b)).

No honest-code V-if-check is permitted to supply the missing secret-dependent part. No common certificate, retained source secret, independent credential or new native verifier is introduced. Test whether a public row migration can even be correct using the bare row and migrated input labels. This favorable one-row experiment is a necessary test of the specified local migration (not a necessary condition on every imaginable full garbling compiler).

## Joint sampling and exact obstruction for bare-row migration

Fix distinct input and output wire identifiers, a fixed context and tag s, independently sampled original labels a,b,c uniform in {0,1}^lambda, and independent domain-separated random oracles. Consider an evaluator receiving D and even the two correct migrated input labels A=H_move(s,v_a,a), B=H_move(s,v_b,b) for free. Suppress fixed context in notation. The evaluator may adaptively use the row, A,B, and all oracles; it must recover Y=H_move(s,v_out,c) (equivalently produce D' since the new row pad is publicly computable from A,B). This gives it more than the proposed real source interface, which has not actually derived A,B. It does not give it a,b,c.

Exact real distribution: sample a,b,c,A,B,Y,P independently uniform lambda-bit strings. Set D=c xor P. Program the four distinct addresses

    H_gate(g,a,b) = P
    H_move(s,v_a,a) = A
    H_move(s,v_b,b) = B
    H_move(s,v_out,c) = Y.

All other entries are independent uniform. H_new remains an independent oracle. Distinct domain and wire encodings guarantee the four addresses do not alias, even if label strings coincide. This is an exact sampling identity for the local real experiment, not concrete SHA programmability.

Base experiment: draw the same variables, reveal D,A,B and the same public context, but use all unprogrammed independent oracles. Because P is independent uniform, D is independent of a,b,c; A,B,Y are independent of those labels and of D. Hence the complete algorithm input and its query states in the base game are independent of hidden addresses and of Y. The base recovery probability is exactly 2^(-lambda) for a lambda-bit output (or at most that for a possibly rejecting algorithm). The base query state may be coherent and entangled with arbitrary workspace.

For the tagged oracle unitary, each of the three move addresses has expected query probability at most 2^(-lambda) on an unprogrammed-prefix query state, and the old gate address at most 2^(-2lambda). The sum bounds the expected mass on the union. In a telescoping hybrid, use the unprogrammed prefix and programmed suffix when replacing one query; the suffix is norm-preserving. The norm difference of the query unitaries applied to that prefix state is at most twice the norm of its projection on the changed addresses. Jensen's inequality and triangle inequality therefore give average final pure-state norm distance at most 2q sqrt(3*2^(-lambda)+2^(-2lambda)); averaging over random variables and applying the trace-distance bound to the same success measurement yields

    Pr[recover Y] <= 2^(-lambda)
                     + min(1,2q sqrt(3*2^(-lambda)+2^(-2lambda))).

Clamp total probability at 1. The same conclusion follows classically by the simpler union bound on queries. This bound applies to the bare-row experiment only, with the tag and any auxiliary information independent of the hidden labels and programmed oracle domains; it is not a joint simulator for real source-dependent labels, multiple rows, related capsules or native verification keys. In particular one cannot invoke it to claim arbitrary attacks on a complete real garbling are covered. Its purpose is to reject a proposed correctness mechanism even in a generous local test, not to advertise a restricted independent-label security lemma.

## Attempted migration repairs

1. Keep output label c unchanged rather than hash it. Then the required row is D'=c xor H_new(g,s,A,B); equivalently the evaluator must obtain c. In the same base game c is independent of public data, including D, since P is uniform. Use the same hybrid bound with success target c rather than Y (one need not program the output move address at all). Thus retaining the output label does not make the bare migration correct. This directly tests migration toward a fixed final native capability rather than a witness-dependent final output.

2. Publish a per-row transfer value Delta such that D'=D xor Delta. The equation for Delta is

    Delta = c xor H_move(s,v_out,c)
            xor H_gate(g,a,b) xor H_new(g,s,A,B).

A public algorithm supplying this value from the specified inputs also supplies Y by XOR with D and the new pad, so the preceding bound applies to it. Build cannot precompute the fresh-tag values for arbitrary future certificates; enumerating tags is not practical PPT. Supplying a hash-derived correction from the old public row does not enforce this equation. A joint encoding that correlates source tags, old labels and the full migration correction is precisely an additional construction requirement, not an implication of the hash.

3. Give Open the old input labels so it can decrypt D and recompute the new ciphertext directly. This is a correct row migration, but to start it for every original witness Build must already furnish selected *old* labels for arbitrary future source bits. Reusing one old garbling with both labels recoverable across runs reintroduces the original switchable-label problem: after learning both labels for the input wires, a reusable deterministic garbling can evaluate inconsistent selections at repeated occurrences if they have independently available labels. Merely applying a noninvertible namespace after obtaining the old labels does not erase the attacker's knowledge of the old labels or its ability to evaluate the old rows. The old selected-label supply itself needs the complete original source-dependent mechanism. Do not claim the row bound establishes this separate splice attack in every garbling model; it simply does not repair the old compiler.

4. Use publicly invertible wire shifts and keep D unchanged by normalizing labels before hashing. This is exactly the known reversible-frame risk and is rejected without further analysis or testing.

The missing equation is a *jointly encoded* public migration that computes the new row's hidden-label correction for every original certificate without making the original label namespace globally usable. Even successful local migration alone would not yield the original source input-label supply, fixed end output, malicious setup or full-public security. This preflight identifies why bare one-way hash relabeling cannot supply migration and why the obvious direct-decryption repair restores the previous exposure. No broader impossibility or concrete hash security claim. Do not repeat hash-placement, wire-width, tag-width or reversible offset variants, nor treat the independent-label calculation as an advance on R303.

## Scope and handoff

Keep the full original OR relation, exact competing BTC work, authenticated finite burn refutation and relevant qualified SYS history inconsistency/tag fault, original LC depth, R316 correction, R225 native activation/slot scope, and all claim and endpoint bindings. No new Core source facts, no web or outside literature, no agents, no executable fixtures, no claimed measured duration. Analytic preflight rejects the candidate before implementation, including the favorable supplied-input-label variant. No full Build/Open or joint QPT simulation or original extraction, no native cancellation signing. No qualifying notification or ordinary PR comment. Next candidate must provide a new source-dependent joint encoding rather than an ideal migration oracle or a different independent-label namespace.

Preservation: exact new path check returned NOT_FOUND/GitHub 404. Actual PR metadata head re-read unchanged before create. The single-file contents API does not accept expected head; check exact readback and returned commit relation separately. No retries after safety denial.
