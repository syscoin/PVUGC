# Whole-certificate session rekeying of a hash garbling — 2026-11-30

Nonqualifying analytic construction/repair iteration. No completed WKEM, native signing operation, source consensus claim, or deployment recommendation.

## Selection and provenance

Actual start f8631ea93f24ddcbce11f441522da42cf69f5131, syscoin/PVUGC PR #1, open/draft/unmerged, research/pq-wkem-validation-20260918. Read PR metadata, recent substantive comments including R225, exact head commit file metadata, SOURCE_PUNCTURE_ALIAS_PREFLIGHT_20261130.md (blob 5147a90440a6c1d7d6375cd61ba60e9489048782), SOURCE_DPF_TERMINAL_RECONCILIATION_PREFLIGHT_20261130.md and SOURCE_COMMUTING_ACTION_RELEASE_PREFLIGHT_20261130.md at that head. Rechecked unchanged head and destination absent (404 NOT_FOUND). No web, external literature, other repositories, agents, executed local checker, or measured duration.

Missing operation remains a classical-PPT Build_inc(x_W,sigma_cancel) before future evidence and public Open_inc(C,w) giving the same frozen safe native capability for EVERY qualifying ORIGINAL certificate, with arbitrary QPT full-public FALSE/hard-TRUE recovery and forgery security. V_x denotes the actual full original verifier, including all three independently sufficient grounds, source admission, claim/maturity/window bindings; no substitution of a weaker relation.

Mathematical change from the known R289/R303 splice problem: do not reuse a transferable wire label in different evaluations. Use a distinct one-way, whole-certificate-indexed wire-label namespace for each possible source certificate and attempt to transform a single opaque base garbling into that namespace using a public session rekey algorithm. A label exposed in one namespace should not permit translation to any other; the actual source needs to control initial label admission. This is not ordinary public XOR relabeling (which is reversibly transferable and rejected immediately). The precise new problem is a hash-only public transformation of encrypted gate rows, NOT another low-degree private coefficient, syndrome, DPF correction tree or packing variant. Test the transformation before investing in the input-admission mechanism or source circuit.

## 1. Candidate distribution and honest equations

Represent V_x by a bounded Boolean circuit; labels L_{i,b} are independent uniform lambda-bit strings per wire i and bit b. A base row for a binary gate g with input wires i,j, output k, truth function f_g, is

    A=L_{i,a}, B=L_{j,b}, D=L_{k,f_g(a,b)}
    R_g,a,b = D XOR H_0(ctx,g,A,B).

Use injective tuple encodings, domain-separated hashes and nondegenerate distinct wire occurrences for this local diagnostic. Let s=H_session(ctx,canonical_w) be a public salt associated with the complete ORIGINAL witness, with the same full-context binding and canonical rejecting parser as V_x. Define one-way translated labels

    T_s(i,L) = H_1(ctx,s,i,L).

The desired rekeyed row is

    R^s_g,a,b = T_s(k,D) XOR H_2(ctx,s,g,T_s(i,A),T_s(j,B)).

The candidate publishes the opaque base tables, a polynomial helper Q, and a public classical-PPT transformation Rekey(R,Q,s). The gate evaluator uses only the salted labels, not the raw base labels; XOR with the new pad returns the salted output label. It must work for all future original certificates without a table per certificate. No key can be taken from a different salt by a public inverse translation; this is the precise change intended to avoid the earlier unchanged transferable-label attack. Merely hashing whole evidence into an optional verifier check is insufficient. The actual initial label admission for w is still a separate unconstructed step: even if rekeying succeeded, it must be impossible to obtain inconsistent input labels within a salt. A hash of w alone is NOT an input admission credential.

Further terminal condition: do not choose a different native cancellation signature for every salt. The salted accepting output would need to release the same frozen capability. One could attempt to encrypt that capability separately under the accepting salted label, but then this encryption also requires a pre-evidence polynomial generator of the entire salt-dependent ciphertext family. Do not count this as solved by the row construction.

## 2. Independent-hash rekey test with a concrete simulated row view

First attempt Q generated only from opaque base rows, context, salt-independent public data and fresh coins, with no private labels. This excludes auxiliary data that already leaks label information, and grants the adversary the row index (it is not a hidden permutation-bit argument). Diagnose even a single isolated row with independent A,B,D, fixed s and H_0,H_1,H_2 as independently domain-separated classical random functions. No programming of concrete SHA or quantum theorem is assumed.

There is an exact alternative sampling procedure for the base row: choose independent A,B,D,R uniformly, then assign H_0(ctx,g,A,B)=R XOR D and sample the remaining random function entries normally. The base row R is uniform independently of the private labels. Let A'=T_s(i,A), B'=T_s(j,B), D'=T_s(k,D). In a lazy sampling experiment that does not access any planted H_1 inputs, these three outputs are independent uniform and independent of the base row. The transformed row is R'=D' XOR H_2(ctx,s,g,A',B').

Consider a classical q-query public Rekey algorithm on R and independent public auxiliary data, including its helper-generation queries in q. Compare to an experiment which samples all oracle answers without those special assignments, and never exposes the private labels or translated labels. A query first hitting the H_0 planted pair, one of the three H_1 private label inputs, or the H_2 hidden translated pair changes this simulation; each hidden individual label is uniform until such a hit. A conservative union bound in the independent experiment is 5q/2^lambda, counting the two pairs by just one component each and the three individual labels separately. Outside these events the algorithm's view gives no information about the independent D' and its corresponding terminal pad, so a prediction of R' succeeds with probability at most 2^-lambda plus the bad-event probability. Equivalently, sample R' uniformly and use its XOR with D' to assign the hidden H_2 cell; this preserves the real distribution since that cell is otherwise uniform. This is an isolated-row classical lazy-sampling test under the stated independence conditions; other garbled rows sharing labels, malicious auxiliary data, and source-dependent helpers require separate joint simulation. It is NOT a bound on arbitrary public rekey mechanisms or a QROM lifting.

Thus replacing opaque rows by opaque rows with public salt and no extra label-dependent setup information cannot even generate the new rows under this natural independent-hash translation. The required private-correlated helper cannot be supplied by a public PRG expanding the already-opaque row alone. This failure is different from the original splice: the intended one-way isolation holds at the level of independent translated labels but its public evaluator is missing.

## 3. Attempted private-correlated helper: row-pad seed translation

Now allow Build to use private labels, not merely an independently simulatable row view. Try compressing all salt-dependent row corrections into a single per-row seed p=H_0(ctx,g,A,B). Then D=R XOR p. The exact correction required to transform an opaque base row is

    Delta_s = D XOR T_s(k,D)
              XOR p XOR H_2(ctx,s,g,T_s(i,A),T_s(j,B))
    R^s = R XOR Delta_s.

This is an identity, not a construction. If Build publishes p in clear, the adversary learns D directly, and can derive every salted output label for that row. With these helpers for all rows, it learns both possible base output labels of every nonconstant gate, so the original cross-input splice regression applies unchanged. Reject this variant without further fixtures. Publishing the raw base labels or public reversible label translation likewise reintroduces the original attack.

Repair: give the evaluator p only under a salt-specific pad:

    W_s = p XOR H_3(ctx,s,g,T_s(i,A),T_s(j,B)).

If W_s is generated and given for the actual selected row, the evaluator learns p by XOR. Hence it also learns raw D, which is a transferable base output label even though it initially held only salted inputs. Any prior extraction attack using reusable output labels survives at this interface. One-way salt translation of the inputs does NOT protect an output after the raw base label has been recovered. This is why a proxy row helper must return only T_s(k,D) and never p or D. Do not spend a run implementing the unchanged attack.

Try replacing p in W_s by the already-salted output T_s(k,D). This now gives exactly the desired rekeyed row with H_3 replacing H_2. It does avoid giving a base output label to a salted evaluator. But for a new salt s, Build has to produce

    W_s = H_1(ctx,s,k,R XOR p)
          XOR H_3(ctx,s,g,H_1(ctx,s,i,A),H_1(ctx,s,j,B))

without publishing the private correlated labels or p. A public key for evaluating the first term on arbitrary salts already supplies salted output labels independently of the row's input labels; a public key for evaluating the entire masked expression might avoid that, but needs a new hash-only construction and joint proof, not a private evaluator. Independent PRF outputs keyed by p do not give the term keyed by the unknown input labels; using the same row key for all salts exposes a reusable base row capability. Materializing W_s for each possible witness salt is not polynomial in the original witness length in general, and revealing the accepted witness list is not hard-TRUE security. No assumption that the full original witness set is exponentially large in every instance is needed to identify the missing generic pre-evidence representation.

The same issue at the terminal: if one publishes an unsalted decryption key to translate its ciphertext, the adversary can decrypt the common native capability without an original witness. If only a salted accepting label is ever exposed, a dealer can define each per-salt encrypted signature but has not implemented a public family generator independent of future witnesses. Do not substitute a new fixed preimage or a second notary to make this easy.

## 4. Joint simulator and next selection

The intended real view is (x,ctx,native VK/message,base garbling,Q,all sibling capsule data,aux), with honest source-indexed label admission and public Rekey, and the same frozen payload. The simulator must produce the complete view jointly without exposing the secret target, or reduce arbitrary QPT target recovery/native forgery to a real original certificate or an independent hash/native break. A row-pad PRG proof or an independent-label QROM hybrid does not supply simulation of Q, its source-dependent correlations, or multi-salt openings. Section 2 is only a preflight test of the opaque-row-only idea. No adversary is required to volunteer a representation or internal state. No general impossibility of hash-only source-specific WKEM is claimed.

No qualifying advance. The one-way whole-certificate namespace was a concrete change to eliminate simple label translation. The two attempted helper forms either disclose raw transferable output labels or leave the new masked row-family equation unimplemented. A different next candidate must actually construct a polynomial source-correlated public operation, rather than more salt/hash-placement variants, a public raw-row-key translator, an ideal rekey oracle, or a simulator for independently hidden labels alone. The exact original input-admission and common terminal-capability operations also remain. Preserve all three grounds, R316 coverage correction, R225 slot-global versus activation-bound endpoint, N-of-N malicious setup/capsule correctness, full auxiliary/sibling/related-capsule and arbitrary hard-TRUE recovery/forgery obligations. No ordinary PR comment or notification.
