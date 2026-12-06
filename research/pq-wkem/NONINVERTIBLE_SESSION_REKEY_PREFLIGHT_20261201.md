# Noninvertible session rekeying for source-consistent garbling — 2026-12-01

NONQUALIFYING static construction/repair preflight. No ordinary PR comment. No successful Build/Open, source-check execution, or native signing. No external research.

## Selection

Start: syscoin/PVUGC PR #1, open/draft/unmerged, branch research/pq-wkem-validation-20260918, head 78396c814c9d71a2cd54bb58105f59075452dc52. Read PR metadata and recent substantive discussion, latest commit metadata and exact SOURCE_CONDITIONAL_CLAW_TARGET_PREFLIGHT_20261201.md at that head (blob 5489338c5430644cbe31355fe146b8e6753fd630). Destination checked absent (404); head rechecked. No new Core facts asserted. No tests executed.

Missing operation: before unknown original certificates exist, serialize a public evaluator of R(x,w) that cryptographically releases the same fixed cancellation capability S on every qualifying w. The closest earlier failure is R289's cross-witness label splice, with R303's independent-label result not supplying the original-source input encoding. Rather than another coefficient or chosen-target claw variant, attempt to make local garbling labels non-transferable across entire source-witness sessions, while retaining one base table for polynomial offline setup. The specific mathematical change is one-way session rekeying rather than publicly invertible session tags. The entire original verifier (three OR branches, no weakening) is the intended circuit.

## 1. Explicit candidate and attempted repair

Build samples independent lambda-bit wire labels L[i,0], L[i,1]. Standard binary gate row for g with input wires a,b and output wire o is represented by

    E[g,u,v] = L[o,g(u,v)] XOR J(g,L[a,u],L[b,v]).

Here J is a separate domain, with normal gate/row and context separation. The output accept label protects S via an independent pad domain. These formulas are a base carrier, not a secure multiple-input garbling. Actual setup would also need correctness verification and native/claim/capsule binding.

For a canonical full certificate encoding w, use r = (public fresh salt, hash(context,w)) as the session identifier. The attempted change is

    Lr[i,b] = H(r,i,L[i,b])
    Er[g,u,v] = Lr[o,g(u,v)] XOR J'(r,g,Lr[a,u],Lr[b,v]).

Both hash domains are independent ideal random oracles for preflight, not claims about concrete SHA. A session-specific gate table gives the correct local behavior; one-way labels could prevent normalization across sessions if they never expose the base labels. Build must not know r or w in advance. An executable public Mint(C,r,w) must supply the input labels for this session and an executable public Rekey(C,r,g,u,v) must supply the corresponding table row (or a gate operation with exactly this effect), without revealing the base keys. A public untagging map at the end must also recover the single frozen accept capability. These are obligations, not implemented APIs.

First reject the reversible variant, without implementing it: Lr[i,b] = L[i,b] XOR H(r,i) with public H. Even if all rows bind r, an attacker holding a label in one session converts it to its base label and then to any other session. A full-witness hash in r does not fix this; an attacker can choose another complete syntactically admitted witness and normalize its labels. This leaves the earlier splice attack unchanged.

Next try the nonlinear refresh above. Merely rehashing the public old row E does not compute Er: the new plaintext depends on H at the hidden output label, and the new mask is independent of the old row mask. Giving a public seed for both of those hash evaluations gives both labels, unless access is itself protected by the missing source-conditioned operation. To make this assessment precise, analyze Mint at the INPUT labels, before attempting more gate-table designs. This avoids the ambiguity that a legitimate gate might already expose its base output key.

## 2. A fresh-session minting dichotomy (scoped QROM calculation)

Fix an input wire i and a bit b, and one syntactically admitted raw certificate w with w_i=b. This need NOT qualify under R. The proposed verifier-garbling architecture mints labels for raw inputs before testing R. If minting itself requires a qualifying certificate, the missing ORIGINAL-dependent cryptographic release has merely been moved into Mint and must be separately constructed. Do not assume it.

Let A denote the entire serialized setup, including the base garbled circuit, native VK/message, source commitments, auxiliary data, related independent or correlated capsules and their old-oracle dependencies. Let L=L[i,b] be the target base label. They may be correlated arbitrarily; no independent-label assumption is made here. H is a new, domain-separated ideal oracle returning lambda bits, and the fresh-salt component of r is uniform lambda bits after classical setup. Include all public fields and w in the input to the minting procedure. For this fixed w and salt space, setup with Q classical refresh-domain queries hits the future salt with probability at most Q/2^lambda, even if its queries and A are adaptive. On the complement, conditioned on the setup transcript, the new-salt slice of H is fresh. Correlated auxiliary input with future-slice queries or knowledge of the hidden target beyond the specified setup must be charged separately; this is not a full auxiliary-input security theorem.

Consider a q-query public minting algorithm M whose proposed output is t=H(r,i,L). It may be QPT (the desired honest Open is only classical PPT). Define two experiments after setup and selection of r:

* Sample a fresh-slice H0 and independent uniform t. Baseline uses H0.
* Replace H0(r,i,L) by t, giving H1, and use H1. The joint law of (A,L,r,H1,t) is the real law at this fresh address. The minting algorithm receives A,r,w and oracle access, not t.

In the baseline, M's output equals the independent t with probability exactly 2^-lambda if it outputs a lambda-bit string (at most this otherwise). Define p_j to be the expected squared query amplitude of M on the exact target address (r,i,L), immediately before its j-th BASELINE query. Expectation includes the correlated setup distribution, r and oracle. A telescoping hybrid using baseline prefixes and reprogrammed suffixes has final-state distance at most

    2 sum_j E[sqrt(amplitude_j)] <= 2 sum_j sqrt(p_j)
                               <= 2 q sqrt(p_bar),

where p_bar=(sum_j p_j)/q. Oracle changes only at that address. The factor 2 follows from the operator norm bound on the addressed subspace; suffix unitaries preserve norm. Purify the algorithm or average the classical randomness, and retain t,L as classical registers for the distinguishing event. All queries made through auxiliary public routines count toward q. With padded query schedules, a randomly chosen baseline query can be measured to return its address. This yields a recovery algorithm for L with success at least p_bar on the fresh-slice event: select one uniform query index, execute the PUBLIC minting algorithm with the baseline oracle, measure that query's address, and output its label field if its session and wire fields match. There is no need for a volunteered representation or adversary query log. For a classical algorithm it is simply monitoring a random query.

Consequently, if mint correctness is alpha conditional on the fresh-slice event and alpha>2^-lambda, the public code gives base-label recovery with probability at least

    ((alpha - 2^-lambda)/(2q))^2.

For an unconditional statement allow the setup salt-hit event Q/2^lambda as an additive error before applying the bound to conditional success. The recovery algorithm does not have to recognize that event; its unconditional probability is at least the fresh-event probability times the conditional lower bound. If q=0, success is at most 2^-lambda on the fresh event. No assumption of uniform L conditional on A is needed. This argument does not use a concrete SHA reprogramming theorem. It does not cover a structured refresh family with non-random algebraic correlations or a public helper explicitly correlated with the future slice.

This establishes the problem with *this particular noninvertible repair*: predictable fresh-salt labels imply recoverable old input labels. An arbitrary public helper computed by classical Build from old queries and stored in A does not change the calculation. If instead Build publishes a secret evaluator of H keyed by L, its concrete serialized execution is covered by the same query experiment if it really evaluates that ideal oracle; declaring it opaque is not a repair.

## 3. Composition check and why no implementation trial follows

Suppose the raw witness syntax allows both values of each free input wire, with explicit admissible raw encodings w_i^0,w_i^1; this is a property to check for each chosen circuit representation, not an assumption that both are qualifying certificates. Under the proposed Mint-for-all-raw-inputs correctness, apply the preceding recovery procedure separately to each such pair. In the intended classical implementation with fresh salt, a successful mint typically queries the original label address directly; a classical recorder can inspect all its actual H queries. For general QPT, the displayed lower bound is per-label, averaged over setups, and alone does NOT prove simultaneous recovery for all labels on one setup. The latter would need a stronger per-setup bound or a separate aggregation argument. Do not claim a complete QPT splice from this average alone.

For the classical case, if mint has overwhelming correctness for each raw input on a common setup distribution, a stronger argument is immediate. In a lazy-sampled fresh slice, unless the true address was queried, the unknown target is uniform, so the probability of a correct output without that query is at most 2^-lambda. Thus for each fixed raw input, with overwhelming probability its mint run queried the target. A recorded list contains at most q candidate labels. If the carrier also publishes normal base-label fingerprints (used to authenticate gate inputs), one can identify the right candidate except for negligible fingerprint collisions; alternatively the base labels may be directly recoverable from the public mint code. With fingerprints, union bound over polynomially many free wires and raw inputs gives the old base input label pool. Evaluate public old rows using arbitrary combinations; the original cross-witness consistency failure returns when the previous splice fixture applies. Without fingerprints/direct identification, the candidate-list reduction is not claimed to be a complete splice, but the proposed claim that base labels remain individually hard to recover is already incompatible with the fresh-label completeness calculation. Fingerprints are an optional variant, not a requirement for the per-label bound.

In particular do not fix this by adding fingerprints, increasing the salt, more session hashes, or changing the row ordering. Such alterations either preserve the fresh-domain argument or expose the original label pool. No code or larger fixtures needed. Also do not substitute an honest code check R(x,w) before minting: the raw secret computations must remain unavailable to an attacker modifying the public program.

A different route would require a concrete, non-RO refresh whose public rekey helper and source-authenticated input encoding jointly permit the new labels without recoverable old labels, AND prevent adversarial session selection and local mixing. It must publish the exact correlated distribution and its simulator. The equations above do not construct such a helper. In particular, an ideal independent per-session label generator is not a repair: Build cannot publish the exponentially many session tables, and the future source-dependent mint remains absent. The same frozen terminal release would additionally need a valid untagging construction; it is not supplied.

## 4. Next handoff

Do not implement the reversible or fresh-RO session rekey variants; these checks reject them at selection. If returning to garbling, seek a different *joint source input encoding*, not a new session salt or local table transform. Test whether the public computation can derive a single source-consistent session without exposing two raw-input label pools; if the mint secretly checks R, demand its actual serialized mechanism rather than another ideal SourceOpen. The proof must cover false and hard-TRUE arbitrary recovery plus accepted native forgery with related capsules and retained source coins. This note provides neither.

All original work/finite burn/authenticated Syscoin LC challenge grounds, exact claim and native bindings, slot-global versus activation-bound cancellation (R225), one-honest erasure and correctness before funding, and network/deadline assumptions remain unchanged. No change to maturity/tag interpretation, no source checker claim, no production changes. No qualifying advance.
