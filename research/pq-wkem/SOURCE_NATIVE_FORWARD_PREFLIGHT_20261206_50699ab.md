# Source-to-native forward derivation preflight — 2026-12-06

NONQUALIFYING static construction/repair attempt; no completed original release, native forgery claim, or executed cryptographic test.

## Continuity and selection

Actual syscoin/PVUGC PR #1 open/draft/unmerged, same head repository, branch research/pq-wkem-validation-20260918, start 50699ab1aa350836220f6d5a4846ddfe21394eed. Read exact head file SOURCE_CHAMELEON_OPENING_PREFLIGHT_20261206_2e895b8.md, blob 321a409edddad81d07a6831223fedce5dee58666, and recent substantive comments R225/R177/R176/R153. Scoped commit searches for WOTS, hash chain, native verification, one-way chain returned no hits (not exhaustive novelty evidence). No whole PR diff, external web/literature or other-repo reads. Rechecked actual PR head and new path absent (404).

Missing operation: witness-free serialized classical-PPT Build_inc(x,S) and public Open_inc(C,w)=S for EVERY qualifying ORIGINAL w, with full-public FALSE and hard-TRUE QPT security including accepted native forgery. S is a fixed safe cancel capability; V_x is the complete original relation, not a tag-only or synthetic relation.

Selection BEFORE implementation: use **forward-only derivation inside a native hash signature** rather than recover an unknown normal commitment opening (immediately previous chameleon preflight) or combine independently garbled intermediate source labels (R289). Mathematical change: one canonical forward hash chain per coordinate at a fixed native leaf/address; unlike arbitrary alternate commitment openings, a predecessor node actually gives the later signing node by public hashing. Thus different witness states might converge without requiring inversion or the splicable-label interface. Test whether ORIGINAL evidence supplies the predecessor nodes without an independent puzzle, retained source secret, or new source signers. This is not a proposal to change consensus or native signature schemes.

## 1. Exact forward derivation

Diagnostic WOTS-like coordinate: fix native address a, message digit d, chain length L. Define F_i(z)=H("native-chain",a,i,z) with injective domain separation, Z_0 uniform, Z_{i+1}=F_i(Z_i), 0<=i<L. Frozen signing component Z_d, terminal P=Z_L. Every genuine Z_j for j<=d yields exactly Z_d by F_{d-1}...F_j. Different witnesses can supply different j while recovering one value; this is not a preimage inversion or alternate-opening operation. Expose P and normal native public verification data. This is a local diagnostic, NOT a specification of full address-dependent SLH signing.

Need actual public E(C,w)=(j,u) with j<=d satisfying both:
    F_{L-1}...F_j(u)=P,
    F_{d-1}...F_j(u)=Z_d.
Second equation ensures exact recovery; first suffices for this coordinate's verification. A different u reaching P but different at d is not automatically an admissible full native signature: remaining native authentication must validate. Do not infer full forgery from a local equation.

If all required coordinates and authentication material are publicly reachable from exposed setup nodes, anyone recovers them without V_x. If a coordinate is withheld, an original witness must supply a predecessor. Publishing only the terminal does not supply that value. A wrapper that calls V_x before returning a publicly computable chain node is bypassable.

## 2. Source edge alignment

An original witness contains authenticated source edges g_i(p_i)=q_i. Try E(w)=(j,H("source-to-native",ctx,Encode(w),j)) or E(w)=(j,p_i), where j,i are determined by public parsing. Required identity:
    F_{L-1}...F_j(E_value(w))=P.

Source checks constrain g_i and q_i, not P. Neither matching a semantic tag nor satisfying a difficulty inequality entails an exact native chain endpoint. If a source edge is known at Build, placing its public value before d makes Z_d public. If future unknown, it cannot be used by Build to set Z_0 or P. Requiring a new witness to search for this endpoint adds a puzzle and fails EVERY-original-witness correctness. Matching a prefix of P is not exact native verification. No new source-consensus claim.

Independent diagnostic experiment: fix any true (x,w) before sampling uniform Z_0. If E given only P and independent aux produces Z_d for d<L, the reduction hardwires w as nonuniform advice and executes E to invert the fixed forward suffix on its honestly generated target distribution. If E instead produces any verifying predecessor, forwarding to d yields a suffix preimage. This is conditional on the corresponding QPT chain-preimage experiment, NOT a theorem reducing arbitrarily correlated native data to concrete SHA hardness. d=L is public and offers no secrecy. Domain separation alone does not prove independence of correlated native data.

## 3. Native rerooting variant

Let each w select a different native leaf address a(w) with source bytes as signing inputs, authenticated under one fixed native root. This changes frozen signature bytes; even for a relaxed same-message safe capability, all address-dependent chains and paths must validate under the SAME native verification key. Source Merkle proofs reach their own roots, not the native root. Reusing a source path as native authentication requires equality of full hash recursions including native addressing and leaf construction, not identical digest lengths.

Build might generate a finite dictionary of native leaves, signing components and paths selected by a public index of w. Public entries are accessible without w; protected entries still need actual witness-controlled retrieval. Public selectors plus public ciphertexts do not hide a key. The number of observed future network histories is not a Build-time list of their values. Even polynomial dictionary size does not solve the access gate. Choosing a source-supplied root changes the precommitted native key endpoint. Neither variant passes preflight; do not build an exponential forest or another selector table.

## 4. Correlation repair

For fixed j, an exact correction would be E_value(w)=H("source-to-native",ctx,w,j) XOR D(C,w), where
    D(C,w)=Z_j XOR H("source-to-native",ctx,w,j).

This also works for varying j chosen by w, IF D is genuinely supplied for every qualifying original witness. Public unconditional evaluation of D yields Z_j directly on combining with the public hash; a witness-independent correction fails exact correctness across different witness hashes. A public evaluator with hidden Z_j embedded without protecting its full public representation is the missing operation. Independently garbled occurrence corrections reproduce the known splicing interface and are not implemented. Forward derivation removes inversion AFTER a genuine predecessor is supplied; it does not generate that predecessor from original evidence.

A source signer retaining the native chain preimages and revealing them with certificates would provide E, but requires the forbidden retained secret/online issuer and fails independently sufficient BTC-work and missing-burn branches. Reject instead of changing the protocol.

## 5. Joint security and next selection

Even perfect coordinate correctness is not a joint full-public simulator. The simulator must generate correlated native verification data, exact message, sibling capsules, all source/setup commitments and auxiliary inputs. If the relevant view were simulatable in the independent preimage diagnostic, it would need to explain why a valid original witness derives the missing native node without contradicting that experiment. Otherwise the actual additional correlation must be specified and justified. No algorithm obtained. Ordinary native EUF does not justify earlier chain-state exposure or exact same-message component recovery. Accepted FULL native forgery remains a separate required security event.

Future native-endpoint route must supply a genuine source-controlled exact native predecessor equation or a different native signing mechanism with equivalent full public key/message binding. Do not spend another run on chain length/address changes, Merkle depth, signature size, selectors, or a hidden correction interface. This diagnostic neither rules out source-specific hash-only WE generally nor claims a new general impossibility. No candidate passed preflight; no implementation or synthetic fixture warranted. Static math only; no tests, agents or hardness measurements. Expanded local-only note was also saved (Git blob hash d91c2025e11fe44d1ac6862e92e8f5fc8224cece; not the published blob).

All original requirements unchanged: three independent OR branches with genuine relevant authenticated source evidence and actual LC maturity; R316 coverage-only; R225 explicit slot-global veto or truly activation-bound native message; one-honest offline N-of-N distinct from notary/watchers; every valid challenge opens all fixed contributions without online cooperation; malicious setup/abort/availability, accepted native same-message forgery, selective openings, source-coin retention and arbitrary QPT full-public correlations. No new Core claim, so no new Core read. No production code. No qualifying notification or ordinary PR comment.
