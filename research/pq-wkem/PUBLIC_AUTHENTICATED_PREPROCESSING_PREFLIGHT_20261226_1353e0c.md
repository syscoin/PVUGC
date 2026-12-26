# Public authenticated preprocessing for whole-source computation — 2026-12-26 UTC

Nonqualifying analytical construction/repair iteration. No ordinary PR comment.

## Selection and provenance

Actual syscoin/PVUGC PR #1, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 1353e0c04910c52539bb1623b3b56dcfbed218fe. Read PR metadata, substantive discussion tail R153/R176/R177/R225, exact head MONOTONE_EXACT_COVER_RATCHET_PREFLIGHT_20261226_44b5cd2.md (blob 0d6d6bd5ef0b6df13ffa60ca4326194261447225), HC_FIXED_COMMITMENT_SWITCH_PREFLIGHT_20261226_fba09e6.md and ROOT_BOUND_GARBLING_TRANSPORT_PREFLIGHT_20261223_737400b.md (relevant excerpt) at the exact start SHA. Re-read unchanged head and confirmed destination absent (NOT_FOUND/404). No web/literature, new Core reads or source claims, native signing, agents or executable tests. This is an algebraic construction preflight. Single-file contents-create has no expected-head CAS; content and commit readback are separate.

Missing operation: a public serialized evaluator that transports one precommitted native capability through the full original source verifier without trusting independent intermediate label selection. Mathematical change: instead of a private polynomial coefficient function or a collection of occurrence locks, attempt authenticated arithmetic preprocessing with a single hidden global authentication key and authenticated shared values. Public computation should preserve an invariant across all gates, with the same secret accepting tag for every valid original certificate. The intended improvement over R289 is a common authentication key for the entire computation, rather than independent substitutable labels. The nearest monotone-ratchet failure is public access to coordinate projections. Check specifically whether public input injection and multiplication can preserve hidden authentication without private evaluator state. This is not a change of degree, basis or hash position in R327.

## 1. Explicit preprocessing and correctness attempt

Grant a fixed deterministic bounded circuit over a prime field F_p for the complete original verifier R_x, including the three independently sufficient challenge grounds, actual source authentication, maturity and relevance. A Boolean verifier can be arithmetized using AND as multiplication and NOT as 1-b; XOR of bits is a+b-2ab. Input bytes are canonical bits; a gate input must refer to the same original input wire on every use. This is an abstract premise, not a new implemented source circuit. Use a field with p>2 and bit length at least lambda.

For each wire, represent a value v by an authenticated value (v,t) where t=alpha*v, alpha uniformly sampled from F_p excluding zero. An ideal dealer can add authenticated pairs and multiply them by public scalars without knowing alpha. For each multiplication gate, independent masks a,b are sampled, c=ab, and its preprocessing record is (a,b,c,T_a,T_b,T_c), with T_a=alpha*a, T_b=alpha*b, T_c=alpha*c. In the usual secret-sharing use of such records the clear masks and authentication key are not all available to an adversary.

Given two authenticated pairs (u,T_u),(v,T_v), let d=u-a and e=v-b. The formula for the product and its tag is

    z = c + d*b + e*a + d*e = uv
    T_z = T_c + d*T_b + e*T_a + d*e*alpha = alpha*uv.

The equality holds exactly over F_p, even for d or e equal to zero. Addition and subtraction are componentwise. Input injection using an authenticated random mask (r,T_r) is

    Encode_i(b) = (b,T_r+(b-r)*alpha).

For honest input b, this gives exactly alpha*b. The output pair is (R_x(w),alpha*R_x(w)). Thus all accepting original w reach the same hidden alpha, without finding a common witness, whereas every rejecting w reaches tag zero. Define

    ctx = canonical protocol, statement, claim, capsule ID, native VK/message
    D = sigma_cancel XOR Expand(H("auth-computation-release",ctx,encode(alpha))).

Build knows alpha without knowing an accepting source certificate. Grant canonical encodings, domain separation and the required fixed message/claim binding. The goal is to publish arithmetic preprocessing and a hash-only implementation of Encode_i and the public-constant correction without exposing alpha, so that Open runs the entire fixed circuit, obtains the tag, and unmasks D. The algebra establishes completeness only; authentication must remain unforgeable in the serialized full view. No source evidence is replaced with a puzzle.

## 2. Public constant injection exposes the release key

First instantiate the public evaluator with clear masks and the corresponding authenticated mask tags; publish the gate formulas and D. Any nonzero public a in a multiplication record gives alpha=T_a/a. One multiplication record supplies such a in probability 1-1/p, without any relation evaluation. This is the exact public-view failure, not a collision or a claim that authenticated sharing is insecure in its usual private-party model.

A more plausible repair would conceal the clear masks while providing public input injection and the correction for public constants. Examine the stronger granted interface in which the preprocessing records themselves reveal nothing about alpha, but an arbitrary raw caller can run the specified Encode_i on either binary value. Since the verifier must accept arbitrary future source certificate bytes, the local input injector cannot be limited to one fixed bit per capsule unless such limitation is separately instantiated using the original source relation. The two raw outputs are T_i(0)=0 and T_i(1)=alpha. Even adding a private per-input-wire offset beta_i, so that T_i(b)=alpha*b+beta_i, does not help:

    alpha = T_i(1)-T_i(0).

For a wire that can have either value, two legitimate input injections expose alpha. This does not rely on constructing incompatible intermediate traces, on supplying a representation to an extractor, or on interpolating a hidden function of invalid full traces. It is a direct chosen-public-correction exposure specific to this authenticated-preprocessing proposal. The same issue arises in the multiplication correction: an interface that returns the field tag alpha*d*e on arbitrary public offsets reveals alpha at d=e=1. A software verifier check around these interfaces does not constrain raw computation.

Once alpha is known, the exact D is unmasked for any statement, including FALSE. In this candidate the full public distribution cannot have the required hiding, regardless of the hash used for Expand or how strong native signature verification is. No native signature was actually generated. If there are multiple capsules or correlated source coins, the attack still needs only one capsule and its input corrections. There is no independent hash/native break.

The usual way that arithmetic preprocessing avoids such attacks is that the MAC key and mask shares remain distributed among parties; no single malicious evaluator receives all those states or outputs. That is not a legitimate repair here, because release is public/offline and every qualified observer must be able to open from the same capsule after setup secrets have been erased. Invoking an online honest party to calculate alpha*d*e changes the premises.

## 3. Attempt to move authentication outside the scalar field

Try to give only one-way hashed tags rather than field elements. Let

    L_i(v) = H("auth-wire",ctx,i,encode(alpha*v+beta_i))

for fresh private offsets beta_i. The final accepting tag should be a fixed secret L_out(1), from which D's pad can be derived; Build knows it without a witness. Public field subtraction of the two input hashes no longer gives alpha. The exact missing public arithmetic operation is then, for all correct input values u,v,

    Combine_g(L_i(u),L_j(v),public_g)
       = H("auth-wire",ctx,k,encode(alpha*uv+beta_k)).

For an addition gate replace uv with u+v. Ordinary arithmetic on the revealed hash strings does not implement the relation on their hidden arguments. Public disclosure of the field arguments restores the input-difference attack. There is no claimed homomorphic identity of SHA or a random oracle that evaluates the above from independent digests.

A finite Boolean gate table is an actual hash-only implementation of Combine for the arithmetized Boolean verifier: for each local truth row (u,v), publish

    E_g(u,v) = L_k(g(u,v)) XOR H("auth-gate-pad",ctx,g,L_i(u),L_j(v)).

Encode_i returns L_i(b) via its two public entries; Open selects the row matching its current labels (can try each row with explicit row checks). This recovers the correct label on every honest evaluation, and polynomial Build is now defined without alpha or beta disclosure. But once all input choices are public, the global arithmetic MAC invariant is no longer represented in field elements accessible to the gate; each hashed label functions as an ordinary local garbled token. Arbitrary callers can combine alternative available labels at different occurrences of a reused wire. In particular the ordinary local closure includes both labels at any independently reachable choice, even when those choices are mutually inconsistent as full source assignments. This is exactly the already-recorded occurrence-switching premise. Reject the gate-table variant without another fixture or parameter sweep; no claim that every arbitrary hashed-MAC construction shares this premise. The field-level authentication equation does not survive the replacement by opaque independent row lookup.

Another possible approach would expose only a final aggregate tag and keep all per-gate values hidden. Under the raw public view, a classical evaluator's intermediate field operations are replicable; not returning them from the API does not hide them. Hiding those intermediates cryptographically while still providing the above arithmetic operations needs a genuinely different encoded arithmetic mechanism. Assuming such a mechanism would be assuming the missing operation, not constructing it. A public aggregate hash of unverified source bits is insufficient; merely validating a purported full certificate before running an otherwise public decryption is also insufficient.

## 4. Joint simulation and handoff

The actual dealer-preprocessed candidate offers all-witness correctness at the mathematical level and polynomial setup, but every clear public implementation of its specified input-correction interface exposes the common hidden tag directly. The hashed gate-table repair avoids that direct arithmetic extraction only by falling back to the known spliceable occurrence-label model. No joint FALSE simulator or hard-TRUE recovery/accepted-native-forgery implication exists for these specific rejected candidates. No QROM or concrete SHA theorem is asserted. These are exact algebraic preflight checks, not executable test results, a general impossibility or a new secure source construction.

Do not repeat with larger fields, more Beaver triples, additional additive MAC keys, different scalar masks, or more hashed truth-table rows. A different candidate would need public computation on a cryptographic authentication state that is not equivalent to returning raw field corrections or independently selectable local labels, with a joint simulation of all public correction material and actual original input correlations. It cannot assume a private party or simply postulate that encoded arithmetic. The missing original-source Build/Open remains uninstantiated.

Preserve all original policy constraints: one qualified challenger and three independent OR grounds, no stronger Syscoin work for inconsistency, R316 only a coverage regression, actual source authentication and relevance, one-honest N-of-N setup separate from challenge authority, R225 slot-global veto versus activation-specific native message, correctness and DA before funding, and timely enforceable inclusion. Bitcoin sees ordinary native signatures only. No production or schedule change. Preservation is not research progress.
