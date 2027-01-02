# Witness-session forward refresh of garbled release rows — 2026-11-29 UTC

Nonqualifying static construction/repair iteration. No completed ORIGINAL-source release.

## Selection and provenance

Actual starting syscoin/PVUGC PR #1 open, draft, unmerged; head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, SHA d92b1c04751203adc2b59581562f7650951e9d5b. Read PR metadata, recent substantive discussion through R225, exact head commit metadata and SOURCE_PUBLIC_DPF_PREFLIGHT_20261129.md (blob 24a5bf8796de54a6972f252cf871b34e1affc474), and SOURCE_SEPARATOR_RECTANGLE_PREFLIGHT_20261128.md at that same head. Rechecked unchanged head and this new path absent (404). No web/literature, other repository access, subagents, new Core claims, native signature generation or executed code tests. This is a static algebra/algorithm iteration, not an experimental pass.

Missing operation: before future witnesses exist, classical-PPT Build must serialize a public release evaluator which yields the same frozen native cancellation capability for every qualifying ORIGINAL certificate. It must not give the capability to an attacker merely selecting syntactically acceptable local transitions across incompatible certificates. Keep all three original OR grounds, actual relevance and depth, claim/activation binding, and original source authentication unchanged.

Mathematical change versus R289's independent intermediate-label splicing: make every occurrence of every wire label a ONE-WAY derivation specific to the entire canonical original witness, not merely a gate, prefix, local state or semantic bit. Labels from different witnesses would then be computationally untranslatable, rather than relying on a public reversible session mask. Attempt to serialize the row correction once and refresh it for any future session. Unlike exact-separator tables or the prior two-public-key DPF tree, this does not expose a reachability predicate and does not require local state pairs to coalesce. The decisive question is whether the one-way refresh commutes with a garbled transition while keeping the underlying seeds hidden, including at the terminal common-capability gate.

## 1. Target algorithm and a specific forward-only row refresh

Let V(x,w) be the unchanged bounded deterministic ORIGINAL verifier, compiled to Boolean gates. Let rho = H("session",ctx,canonical(w)) with all lengths/padding checked and ctx binding the complete claim, source policy, native cancellation message and capsule. This is not a substitute for source verification. Different original witnesses need not have the same rho; an actual collision is not an intended route to opening.

Build samples independent lambda-bit seeds S[i,b] for each wire i and bit b, and K for the payload wrap of sigma_cancel. For session rho the candidate opaque label is

    L[i,b](rho) = H("label",ctx,i,b,S[i,b],rho).

The mathematical intent is that learning L[i,b](rho0) does not give either S[i,b] or L[i,b](rho1) for a fresh distinct rho1. Ideal independent random-oracle domain outputs with hidden random seeds have this property in isolation, not yet in the joint public capsule.

For gate g with input wires i,j, output k and Boolean function f_g, row r=(g,a,b) needs the following public row refresh function:

    P_r(rho) = H("row-pad",ctx,r,rho,L[i,a](rho),L[j,b](rho))
    E_r(rho) = L[k,f_g(a,b)](rho) XOR P_r(rho).

Once such E is available, Open uses just the two session labels to decrypt the selected row by XORing the row pad. All rows with the same output bit must land on EXACTLY the same session label. Without that normalization, a later gate cannot use its fixed input label family. Every gate row must be refreshed without exporting the stable S seeds.

Try one public PRG seed T_r per row and one correction Z_r:

    E_r(rho) = H("row-stream",ctx,r,T_r,rho) XOR Z_r.

This is an actual serialized constant-per-row public evaluator. Build can calibrate at a public rho0 by setting Z_r to the required E_r(rho0) XOR H("row-stream",ctx,r,T_r,rho0). It can compute that using its private S seeds, no witness. It does not know future witnesses. Open needs no retained setup state for the attempted refresh. The intended row equations and seed-hiding requirement are considered jointly below.

Important independent interface check: a digest rho alone is not an input credential. Publicly deriving both input labels from rho lets an attacker choose either bit within the same session, which does not repair R289. The intended input encoder would deliver only L[i,w_i](rho) from the actual canonical w. In this candidate it has NOT been constructed. Computing L with the above secret S is not an available public operation. For the row-refresh diagnostic below, grant ideal correct one-label-per-input delivery; this is only a stronger diagnostic premise to isolate downstream algebra, not an assumed available primitive or a completed Build/Open.

## 2. Repair test: calibrated public stream does not refresh hidden labels

Even considering one fixed gate row, the row stream must satisfy

    Z_r = L[k,f_g(a,b)](rho) XOR P_r(rho)
          XOR H("row-stream",ctx,r,T_r,rho)

for every session where that row is used by an accepted trace. Take two distinct such session identifiers rho0,rho1, fixed independently of the fresh label/row domains, and sample the label seeds and T independently of the oracle. For this diagnostic no adaptive chosen-session distribution is assumed. Condition on the label and row-pad domains and on the row-stream output at rho0. Then the remaining row-stream output at rho1 is uniform and independent, because its full domain-encoded input differs. Calibration at rho0 succeeds identically; the second equation holds with probability exactly 2^(-lambda). With m fixed distinct required sessions the probability is 2^(-(m-1)*lambda). The calibration word can be selected arbitrarily after seeing the values: the equations require that all m differences coincide.

For classical search of q distinct candidate T seeds evaluated at those fixed m sessions, the same bound times q applies in the restricted experiment where the target row values are fixed before row-stream sampling and candidates are selected without unseen row-stream values. Repeated probes of an already tested seed supply no new candidate. This is not a lower bound for arbitrary adaptive correlated label construction or a general QROM theorem. In particular do not claim those sessions are selected independently of the oracle in the actual source system. It is an exact diagnostic of the proposed independent hash-stream correction, not a SHA heuristic offered as a proof.

Thus the constant row record genuinely produces a public value at arbitrary rho but is not a correct all-session garbling. Neither longer streams nor another row PRG changes this equation. A hash chain for the row stream with fixed public initial seed has the same problem at its independently sampled new outputs unless the target label/pad domains have deliberate correlation; ordinary independent domains do not implement that correlation.

## 3. Repair test: generate the required stream by exporting stable seeds

Instead of hoping independent hash streams coincide, try to make the required pad correlation exact using the standard stable-label row record

    A_r = S[k,f_g(a,b)] XOR H("base-row",ctx,r,S[i,a],S[j,b]).

If an evaluator can get the two input seeds, this row releases the output seed exactly, after which it computes its session label by hashing. This gives a compact row record and exact refresh for ALL sessions. It requires a label-to-seed conversion, and allowing that conversion or exporting stable output seeds violates the specific security change that motivated the construction. In particular, this is not cured by exporting seeds only for completed intermediate gates rather than for initial input wires.

Explicit diagnostic with an ideal session-specific input encoder: let a Boolean verifier include two separate completed unary gates y=a and z=NOT a, feeding the final gate y AND z. On every input the correct final output is zero. Suppose the evaluator in the session of a=1 can recover the stable seed S[y,1] while evaluating the first unary gate, and in the distinct session of a=0 can recover S[z,1] while evaluating the second. These are individually honest local evaluations on invalid whole traces; they need not be accepted traces. The same attacker now holds BOTH seeds. It can select any one rho and compute the two allegedly session-bound true labels, and can directly use the seeds in the stable final row A_(AND,1,1) to recover S[out,1]. No hash collision, source witness, oracle programming or source-coin compromise is needed. This survives perfect initial one-label-per-input binding. It is a small diagnostic of the proposed stable-seed export; it is not a claim that the actual bridge verifier is this false circuit or that every conceivable refreshed garbling has this vulnerability.

If the final wrap is a stable record under S[out,1], the attacker opens K. If the final wrap uses H("label",...,S[out,1],rho), the attacker can generate it for any rho as well; a final ordinary if-check on V does not cryptographically prevent recovery. This is the old cross-witness splice returning precisely at the new seed-export interface. Do not implement public reversible refresh masks, public inverse maps, or seed-returning transitions as alternate repairs.

## 4. Attempt to keep stable seeds opaque by nesting refresh

Try changing the row decoding to output only

    H("label",ctx,k,c,
      A_r XOR H("base-row",ctx,r,S[i,a],S[j,b]),rho).

On paper this is exactly the desired L[k,c](rho) and never explicitly returns S[k,c]. However the public algorithm still needs both base seeds for the inner hash. If those seeds are provided as inputs, they are already in the attacker's public computation and the attacker can simply omit the outer hash. If only the two session labels are provided, the inner hash is not computable from them by any operation specified here. In particular publishing a hash of the entire nested expression at one rho does not permit evaluating it at a new rho, and calling an opaque private evaluator is not a serialized public algorithm.

One could choose the output label recursively as H("row",rho,input labels,A_r), with no stable output seed. This gives an honest public operation without input seed recovery. But two rows with the same output bit then normally give different output labels; a subsequent row would have to accept the full predecessor-dependent family of values. To normalize it back to the fixed label family requires the very E_r(rho) operation in section 1. Expanding all predecessor traces is not PPT in the original circuit/witness length. Do not count this as successful refresh, nor invoke a private normalization routine.

At the endpoint there is a second necessary correlation even if all session row refreshes were provided. The common K has to be recovered from L[out,1](rho) at every accepting rho. A single public wrap

    B(rho) = K XOR H("final",ctx,rho,L[out,1](rho))

must be available without knowing rho at Build, while arbitrary public eval at rejecting rho must not reveal K. A fixed independent stream calibrated once again has the all-session correctness problem; a stable output seed export has the preceding splice risk. Granting a public B evaluator with this conditional-release property is itself an unconstructed original-source operation, not an independent hash-based primitive.

## 5. Joint simulation and exact next handoff

For a session-only label hybrid with independent secret S, ordinary QROM search bounds may hide labels at new rho. Such a hybrid does NOT cover the public correction programs unless it jointly generates all deterministic row equations and the terminal common K correlation. For example, an observer holding two correctly delivered input label tuples at two fixed sessions can check the equality of the refreshed outputs with subsequent legitimate labels; the independent calibrated stream does not maintain these equalities. Conversely the stable-seed record makes them hold while exposing the cross-session transfer capability. Neither variant has a simulator for the required full public view or an arbitrary hard-TRUE recovery/native forgery reduction. No extraction from adversary representation is being claimed.

Disposition: reject independent stream calibration and stable-seed export as row-refresh implementations. The useful exact target for a different approach would be a serialized seed-hiding transition that consumes two one-way derived labels at the same original-witness commitment and returns the correctly normalized next label, without exposing a stable seed, an inverse refresh map, a reachability oracle, or a hidden online service. It must jointly solve original-witness input delivery and the terminal common K gate. Do not repeat this attempt with another stream, salt length, Feistel/reversible masking layer or independent-label security theorem. A general-purpose obfuscated evaluator or assumed homomorphic refresh would merely assume the missing operation. No such hash-only transition obtained.

All original source grounds and maturity constraints remain unchanged; no new Core conclusions. R316 remains coverage-only and R225 remains an endpoint binding constraint. No practical original Build/Open, complete QPT proof, malicious setup, sibling-capsule composition, native recovery/forgery theorem, qualifying missing advance, ordinary PR comment or completion.
