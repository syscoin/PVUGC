# Noninvertible witness-indexed garbled row delegation — construction preflight

2026-12-28 UTC. PR #1, syscoin/PVUGC, actual start head 2f23291860cb51d5297084fd4fce2985459a499f, branch research/pq-wkem-validation-20260918, open/draft/unmerged. Read metadata, returned substantive discussion (R176/R177/R225), exact start commit changed filename and AUTHENTICATED_CUT_COVER_PREFLIGHT_20261228_3aff102.md at start SHA (blob 7673e67395cbd17cc93703e9a2752ad4676b55d6). No external research or new Core source claims. New path absent at start (contents API NOT_FOUND HTTP 404). Rechecked PR same head before preservation. Symbolic construction preflight, no executed code tests or agents. Not a WKEM.

## Selection

The missing operation is derivation of a public evaluation instance whose labels are bound to a single *complete* canonical original-source certificate, including all history and claim constraints, without Build knowing that certificate. The previous cut-cover attempt cannot enumerate the future objects. A different approach is to delegate a common garbling into a distinct one-way label namespace indexed by the original certificate. This addresses the known intermediate-label splice differently from additive trace evaluation and from reversible frame changes: a label in one namespace must not translate back into a master label or into a sibling namespace. It is not sufficient to attach a witness ID to a public reversible encoding.

Let V_x be the bounded deterministic ORIGINAL relation, with all three independent OR grounds and their unchanged scope. For a canonical complete source encoding w set t=H_T(ctx,x,w). The full native context is fixed separately. This is only a candidate namespace index; *any* invalid witness can also generate its own t. Verification must still be cryptographically enforced by the garbling. No claim that H_T itself authenticates w, or that finding t is hard.

Consider a conventional secret-label gate row. For the moment use one input label a and output label b, both independent uniform lambda-bit words. Actual multi-input rows require the corresponding tuple of labels; this subproblem arises even at a unary row. A master table entry is E=b XOR H_0(a), with domain separation for gate, row and capsule. The proposed one-way delegation is

    a_t = H_1(a,t)
    b_t = H_2(b,t)
    E_t = b_t XOR H_3(a_t,t).

Each output wire uses the same H_2 domain for all rows that compute the same output bit. Its result must be the input label for every downstream consumer (wire domains matched; row-specific pad domains separate). An independent namespace would provide ordinary gate correctness and protect against the simple inverse-translation attack *if* the tables and input delivery were constructed, and if joint simulation with source-derived labels were proved. The required public algorithm Delegate(E, auxiliary public tables,t) must return E_t without receiving a,b or any prior source-specific secret. Build cannot enumerate t. It must not expose all master input labels as a route to E_t; that would restore multi-evaluation of the underlying master garbling.

## Exact isolated-row attempt and simulator check

Test direct hash delegation first, before designing a circuit or generating fixtures. Let H_0,H_1,H_2,H_3 be independent ideal classical random functions (domains separated in a single oracle), and t fixed independent of the secret labels. Ignore other rows and auxiliary tables in this first attempt. Let q be the number of classical oracle queries made by a proposed public Delegate on E,t. E is uniform independent of a because b is uniform independent of a,H_0. Conditional on E, sample a uniformly, sample p uniformly, set b=E XOR p, set H_0(a)=p. Draw a_t,b_t as independent uniform words and program H_1(a,t)=a_t, H_2(b,t)=b_t. Finally draw z uniformly and program H_3(a_t,t)=z. The target row is b_t XOR z.

Compare against a dummy experiment where the public oracle is independent of all these hidden addresses. With E,t sampled as above, all hidden addresses (a,b,a_t) have uniform marginals independent of the dummy oracle and Delegate's dummy transcript, including adaptive queries. By coupling the two experiments until the first query to one of the four programmed points, a union bound gives hit probability at most 4q/2^lambda. The dummy output is independent of b_t XOR z, so exact row success is at most 2^-lambda + 4q/2^lambda. This is a deliberately narrow classical ideal-oracle calculation for an independently hidden row with no additional correlated auxiliary tokens. It is not a QROM theorem, nor a lower bound for all correlated Build outputs, nor a new impossibility claim about hash-only encryption. It shows that simply replacing reversible row translations by independently hashed child labels does not implement Delegate, even before the original-source and joint simulation obligations.

## Attempted algebraic repair: preserve the pad relation by carrying its effective capability

Try to avoid independent-oracle re-encryption by carrying a hidden master pad p=H_0(a) in a_t, alongside the fresh one-way digest. Define a public mask u(t) and make the child row pad p XOR u(t). Then E_t=E XOR u(t) yields b, not b_t. If one also masks b by public v(t), E_t=E XOR u(t) XOR v(t) gives b XOR v(t). The recipient can recover b with public v(t). Likewise, any holder of the child pad can recover p with u(t), independently of the one-way digest. Thus the *effective decryption capability* has an inverse even if the serialized label includes an irreversible hash. It can be used in the master namespace without recovering the literal a. This does not repair the earlier reversible-frame or mixed-label attack. Reject public-mask variants without another fixture. A genuinely one-way transformation must act on effective row decryption capabilities, not merely on label names.

## Attempted repair: derive each output from a public row token instead of re-encrypting

Allow Build to issue a public row seed R_r. Define E_{r,t}=H_R(R_r,t), and define the child output label implicitly by row decryption:

    B_{r,t} = H_R(R_r,t) XOR H_3(A_{r,t},t,r).

Now public delegation is real, and the resulting output is not a public invertible translation of the master output. But for two rows r,s producing the same semantic output bit, correctness requires

    H_R(R_r,t) XOR H_R(R_s,t)
      = H_3(A_{r,t},t,r) XOR H_3(A_{s,t},t,s).

For independently derived seeds/labels, with distinct domain-separated pad inputs and no correlated programming, the four outputs are independent uniform words for a fresh fixed t; equality holds with probability 2^-lambda. Neither collision resistance nor domain separation implies this relation. To enforce equality using public row seeds chosen at Build, one must construct the *correlated family for all t*, not solve an equation at a few sampled t or give the evaluator the hidden outputs. This is a different, explicit constraint than low-degree trace interpolation: fan-in confluence in a family of noninvertibly delegated garblings.

Alternative: do not merge these output labels. Preserve row provenance and give downstream gates distinct input labels for every possible provenance. This avoids the equality but requires downstream ciphertexts for the distinct incoming label tuples. In the naive expansion a wire after m binary row choices may carry up to 2^m histories; the proposed construction gives no polynomial representation of the necessary downstream decryptions. A digest of provenance changes the name, not the number of needed ciphertexts. Moreover the final accepting outputs must still yield the same fixed native capability; simply hashing the last label cannot make distinct labels yield that value. This variant is not a practical Build and is not an original-witness release.

## Handoff

The next useful filter is a concrete hash-only correlated family of public row tokens satisfying the confluence equation identically for future witness namespaces, whose effective child decryption capabilities cannot be transported between namespaces, with a jointly simulated source-dependent input-delivery mechanism. It cannot be assumed as a primitive or solved only in an ideal private evaluator. Even that would still need a proof that a QPT adversary with all public tables, arbitrary invalid t, auxiliary/native data and sibling capsules cannot splice, derive the master capability, or forge an accepted native signature without qualifying original evidence. This preflight does not supply such a family. Do not repeat the isolated-row bound as a general theorem, repeat public XOR repairs, or test larger row trees without the correlation. Keep all three original grounds, activation binding/slot-global distinction, finite maturity/coverage and malicious setup unchanged. No R316 source claim. No ordinary PR comment or notification.
