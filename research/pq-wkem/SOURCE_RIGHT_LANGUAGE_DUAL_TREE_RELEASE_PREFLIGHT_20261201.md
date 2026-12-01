# Source right-language quotient and dual-tree release preflight — 2026-12-01

Nonqualifying static construction/repair attempt. No completed WKEM, no ordinary PR comment, no notification.

## Selection and provenance

Actual starting PR #1 head bb063cc0a3b2463c269c93e1d00384ae9025d09a, syscoin/PVUGC, open/draft/unmerged, branch research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, exact head commit file metadata, SOURCE_CLAUSAL_BACKDOOR_RELEASE_PREFLIGHT_20261201.md (blob 30ad7af0a6469ce3692937ef46151bc9873bf92b), and SOURCE_OR_TRANSCRIPT_FORK_RELEASE_PREFLIGHT_20261201.md. One fetch_file call used an incorrect repository argument spelling, failed schema validation, and was corrected. Narrow commit searches for decision diagram, frontier commitment, and function secret sharing returned no hits; this is not an archive-wide novelty claim. Destination absent at starting head (NOT_FOUND 404); rechecked PR head unchanged. No web, other repo reads, subagents, executable tests or elapsed-time claims. This is a static derivation, not an implementation of the source relation.

Missing original-source operation: serialized classical-PPT Build_inc(x_W,sigma_cancel) and public Open_inc(C,w) yielding the same fixed safe native capability from every qualifying ORIGINAL certificate, with full-public FALSE/hard-TRUE QPT security, including native VK/message, source context, sibling capsules and auxiliary inputs. No change to the three original grounds.

Mathematical change: use a *semantic right-language quotient of the verifier*, reading each certificate bit exactly once, rather than a circuit with reusable per-occurrence garbled labels, or a complete-state graph with an entry for every verifier machine configuration. Two prefix histories may share a state only when their entire residual acceptance languages agree. This avoids the earlier inconsistent-occurrence splice in the abstract graph: a path reads one globally consistent certificate. The proposed compression is a two-seed hash-tree normalization with shared merge corrections, not a new private polynomial evaluator or a clausal output guard. Check whether it can implement the quotient and common terminal release in a public PPT capsule before allocating any fixture. The explicit quotient below is a diagnostic scaffold, not a practical proposal to enumerate all witnesses.

## 1. Exact read-once quotient and release scaffold

Let V_x be the exact bounded original verifier, with injective canonical witness grammar (include length/type in fixed padded encoding and reject malformed padding). For each prefix p of length i of the n-bit encoded witness, define the right language

    L_i(p) = { z in {0,1}^{n-i} : V_x(p||z)=1 }.

Identify prefixes at the same layer iff their right languages are equal. Define Q_i to be the resulting states. If p,p' are equivalent, then p||b,p'||b are equivalent because each residual language after consuming b is the b-section of the old residual language. Thus transitions delta_i(q,b) are well defined; the accepting terminal has residual language {empty string} and rejecting terminal has empty residual language. Include a disconnected accepting terminal even on false instances for the release scaffold. Reading any original certificate w from the root reaches accept exactly when V_x(w)=1. Conversely any root-to-accept path spells an actual accepted certificate, rather than a collection of locally compatible but inconsistent trace fragments. This argument does not require a canonical source witness or that different witnesses use the same prefix states. It does not specify an efficient way to construct or index the quotient.

If an exact finite layered graph is supplied, take independent uniform lambda-bit pairs A_q=(a_q,b_q) for each state q, and choose the accept state pair independently of the native capability. Fix an injective context ctx including graph ID and exact native scope. Publish root pair, graph, and for each labeled edge q --b--> r publish

    C_{i,q,b,r} = A_r XOR H(ctx,"edge",i,q,b,r,A_q),

where H produces 2lambda bits, and encode ordered pairs as 2lambda-bit strings. For a length-L fixed capability sigma set

    E = sigma XOR H(ctx,"terminal",A_accept),

with independently domain-separated L-bit output. All labels other than the root are retained only during Build. Open consumes the actual witness bits, decrypts the next pair using its current pair and edge record, and uses the final pair to decrypt E. Every accepting path gets exactly the accept pair and exact sigma. Invalid paths get the reject pair instead. Edge strings and the terminal pad are actual hash calls, not inaccessible ideal evaluators. In this scaffold the graph description is itself public and exact; malicious graph construction/correctness is not solved.

For a false graph, let R be reachable states. Every outgoing edge from a reachable state ends in R. An explicit candidate QROM simulator samples all pairs, exposes the root, computes reachable-edge records honestly and replaces unreachable-source records and E by independent uniform strings. The unreachable-source edge query addresses and the terminal query address are then hidden by independent fresh pairs in the simulated view. Conditional on the retained pairs, the real distribution can be generated by programming the oracle at precisely those addresses to the values determined by the sampled records, destination pairs and sigma; context and distinct edge IDs separate all programmed inputs. The reachable-edge addresses remain distinct from those hidden inputs. This is the appropriate simulation shape for that explicit graph, subject to a quantum hidden-input reprogramming bound and the simulator's auxiliary-input freshness conditions. In particular y=VK/message may correlate with sigma, but independent fresh state pairs need not depend on y. No theorem here for maliciously correlated pairs or concrete SHA. Most importantly, this simulator requires explicitly finding R and enumerating the hidden addresses: it is NOT a simulator for a succinct original-source graph. No QROM hardness or native forgery result is being asserted.

On a true explicit polynomial-size graph, anyone can find a root-to-accept path by graph search in polynomial time and output its bits. Thus the graph is not a way to make a genuinely hard-TRUE source instance both succinct and explicit. This is a constructive completeness/extraction observation for the scaffold, not a relaxation of the original hardness target.

## 2. Exact missing compact operation

The intended repair is to quotient *before* label generation, so the number of labels is residual-language width rather than full machine state count. This could in principle be much smaller. But no bound for the original verifier or efficient equality oracle for right languages is available. A precise diagnostic is the relation V(u||v)=[u=v] for two m-bit strings read in that order. At layer m, the residual language for prefix u is the singleton {u}; distinct u have distinct residual languages. Exactly 2^m states are needed at that cut. This is only a diagnostic for a chosen order, not a lower bound for the actual BTC/SYS relation or for all orders (interleaving the two strings makes this particular example easy). Reading an input several times to gain compression removes the unique-bit-consumption guarantee. Building a quotient by exhaustive prefix substitution or equivalence testing is not a PPT original-source Build. No such enumeration was executed.

The compact operation needed is therefore an evaluator of the state transitions AND of their encrypted pair corrections, without enumerating the prefix classes and without giving an arbitrary requester the hidden pair for any nominated class. Succinct public transition computation alone does not produce succinct *cryptographic* transition corrections.

## 3. Attempted two-tree merge normalization

Try to avoid the edge dictionary by using two public root seeds and deterministic binary hash expansions G_0,G_1. At a live state, a pair of seeds is expanded on the next actual bit. Let raw child pair for an edge from q be (u_q,v_q), with two independent domain-separated hash outputs derived from A_q and b. Instead of storing one correction per edge, try a shared merge correction d_{i,r} for all edges ending at the same target residual-language state r. Use it on the second child so the normalized difference is

    D_q = u_q XOR v_q XOR d_{i,r}.

The hope is that different prefix states can converge in their difference, and in particular that the same secret terminal mask can be recovered for all accepted certificates. This weaker difference normalization is already necessary for the stronger proposed canonical pair normalization. No use is made of an independent source pad or a private syndrome key.

For two distinct incoming edges from q and q' ending at the same r, correctness of this normalization requires

    u_q XOR v_q = u_q' XOR v_q'.

The shared correction disappears. In the ideal independent-expansion case (distinct injective hash inputs with independent fresh pairs, not adaptively ground to satisfy the equality), the two differences are independently uniform, so this equality has probability 2^(-lambda), regardless of the shared correction chosen after observing them. Merely expanding two trees and applying one correction at the merge therefore does not give deterministic every-witness correctness. This is a preflight of this particular shared-correction rule, not a lower bound for correlated seed generators or arbitrary DPF/FSS constructions. Reject scaling this variant. Changing the correction to a pair rather than a single string imposes at least the same necessary equality for the differences.

Repair A: give distinct corrections d_{i,q,b,r}=D_r XOR u_q XOR v_q, where D_r is the desired hidden canonical difference. That is an exact equality and restores correctness for the differences. The pair version uses A_r XOR (u_q,v_q), which restores the actual pairs. This is exactly the explicit per-edge correction dictionary of section 1, not a compact implementation.

Repair B: generate all desired state differences from a secret seed s via D_r=H(ctx,"state",s,r). Generate the raw child values from the two public root programs, and publish a correction synthesizer

    Corr(i,p,b,r) = D_r XOR u(p,b) XOR v(p,b).

Here p denotes the full actual prefix, so the equation allows different internal histories instead of requiring identical raw outputs at a merge. If s is serialized as an ordinary public evaluator key, anyone computes D_accept directly. If the synthesizer is instead publicly callable on arbitrary r and uses a separable publicly computable raw pair, an attacker substitutes r=accept and computes D_accept by cancellation. It need not find an accepted prefix. This is a concrete attack on those interfaces; it does not cover a genuinely nonseparable synthesizer tied cryptographically to a real root-derived path. Adding an honest-code test delta(q,b)=r before returning the correction does not secure a serialized separable evaluator whose raw components are accessible. Keeping s private makes the correction synthesizer unimplemented. Publishing a constrained PRF which merely checks edge membership does not by itself synthesize this relation of hidden state pairs and actual root-derived child pairs; the full joint evaluator, rather than independent marginals, must be built and proved.

Repair C: use a point-function-style two-seed correction whose two expansions synchronize on all rejecting prefixes and remain different only on accepting prefixes. Standard single distinguished path intuition does not give this for a branching acceptance language: when both child sublanguages contain valid witnesses, neither can be discarded, and their independently expanded pairs need separate subsequent corrections; when multiple live prefixes reach an equivalent residual language, the above normalization equation reappears if one shared XOR correction is used. A proof that both public seed programs implement the requisite general synchronized difference function would be an actual construction of the missing source-dependent release, not a black-box consequence of a single-point function. No such program or joint simulator is supplied. One-party FSS key privacy does not establish security of the joint view when both keys are in the capsule.

## 4. Full-public boundary and handoff

The graph scaffold supplies a concrete source-consistent path invariant and an explicit release equation; neither provides a practical original-source graph compiler or correction synthesizer. The two-tree repairs fail at the merge equation, expose the hidden terminal value, or leave the compact evaluator unconstructed. Do not claim that the exponential scaffold, conditional QROM simulation shape, or equality diagnostic is the missing advance. No full-public arbitrary-QPT recovery/accepted-forgery reduction, no concrete hash theorem, no malicious setup or multi-capsule theorem, no native signatures or source implementation were produced.

If returning to this direction, require an explicit compact *joint* two-program correction evaluator for the original relation, with access to one consistent actual witness path and a proof for arbitrary inspection of both public programs, before building any larger state fixtures. Avoid enumerating complete-state or residual-language graphs, shared merge XOR tuning, or a public seeded state-label dictionary. A nonseparable public correction generator must be constructed, not named as a new assumption.

Original three independently sufficient grounds, source authentication and claim/maturity scope, R316 coverage correction, R225 slot-global versus activation-native scope, N-of-N erasure and pre-funding correctness, DA and inclusion assumptions, no online release authority, native exact-message binding and same-message forgery remain unchanged. No new Core assertion, deployment claim, or generic hash-only impossibility is made.
