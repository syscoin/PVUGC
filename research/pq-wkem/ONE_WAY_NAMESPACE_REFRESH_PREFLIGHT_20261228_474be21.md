# Source-wide namespaces and one-way refresh of garbled rows — construction preflight

2026-12-28. PR #1 start 474be219989f423fc48033eb68f3e25ee74cc8bc, open/draft/unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918. Read actual PR metadata, last substantive issue comments R176/R177/R225, head commit's changed-file name, and exact STREAMING_STATE_RELEASE_PREFLIGHT_20261228_5c1296b.md at this head (blob 52f995ba6c2686dba8ea1c8fd1f2eac3b7b179c3). Rechecked head and new path (404 NOT_FOUND). No web, external literature, new Core source claims, agents, or executed tests. Symbolic construction preflight. The head is newer than the R327 recovery pointer.

## Selection: fresh source-wide garbling rather than reusable state labels

Missing original operation: an unknown future original certificate must activate a consistent complete computation of the exact claim-bound three-ground verifier, with the same hidden final native cancellation capability, without supplying transferable active labels from unrelated certificates. The R289 split-mask splice and public state reachability in the preceding note motivate an attempt to namespace every label and gate row by the complete source certificate, not a per-occurrence mask or an enumerated small verifier state. Specifically try noninvertible hash refresh of one fixed garbling into a separate garbling for each entire certificate. Different certificates would then inhabit different label spaces. The intended security change is one-way derivation, not a publicly invertible affine frame; do not implement another reversible frame or additive coefficient variant.

Let d = H_ns(ctx, canonical original certificate, claimed verifier trace), where ctx binds the full original statement, claim, native message/VK, capsule identity and all admission parameters. The intended Open builds the full trace, derives d, obtains only the labels for this trace in namespace d, evaluates, and obtains a common terminal secret. Build must not know d in advance. Collision resistance would make it hard to find distinct canonical traces with the same d. That alone says nothing about arbitrary public manipulation of the encoder/garbling: an encoder that takes an unchecked d as a parameter and returns a selected bit label does not require a preimage with that bit. The proposed fix to the old label-mixing regression is to use forward-only refresh of hidden labels, not to assume honest execution of this encoder.

## Explicit single-row calculation before building a circuit

Consider one already masked unary transition (multi-input gates would require analogous refresh). Work in a domain-separated QROM, lambda-bit outputs and independent uniform A,B in {0,1}^lambda. Fix ctx, gate ID, and a single d independent of the hidden labels. All domains below include ctx and gate/occurrence ID; abbreviate them by distinct H0,H1,H2,H3. Serialize the old row

    C = B xor H0(A).

The obvious refreshed labels and corresponding row are

    a = H1(d,A),   b = H2(d,B),
    C_d = b xor H3(d,a).

An evaluator with only a decrypts C_d to b. Forward labels differ by namespace. No inverse maps or low-degree interpolation are used. The necessary setup-side operation is public Refresh(C,d)->C_d, not access to A or B. If this operation exists for a fixed row, it would at least address the serialization issue for a later namespace. It would still need a complete source-input encoder, joint multi-row proof, shared terminal label and full native setup; this preflight does not assume those are solved.

There is a clean obstruction to the proposed *local* public refresh with no extra secret-correlated auxiliary data. Sample C,A,t,a,b,r independently uniformly. Put B=C xor t. In the real distribution program the independent random-oracle domains at

    H0(A)=t, H1(d,A)=a, H2(d,B)=b, H3(d,a)=r.

This generates the same joint distribution as sampling A,B and the oracles normally, then computing the rows. There is one programmed point per distinct domain and no within-domain collision issue. C_d=b xor r. In the comparison distribution leave all four domains unprogrammed; retain the sampled hidden variables for the success experiment, not as public data. The desired C_d is now independent uniform conditional on C,d and the entire comparison oracle, so even arbitrary quantum output guesses succeed with probability 2^-lambda.

For a q-query quantum algorithm with input C,d and advice independent of the sampled hidden variables/oracles, use a query-by-query hybrid replacing the unprogrammed oracle by the programmed oracle. Conditional on C,d, each of A,B,a is uniform and independent of the comparison oracle, and B=C xor t. Before any comparison-oracle query the expected squared query amplitude on the union of the four programmed addresses is at most 4*2^-lambda (loose union bound; repeated A occurs in distinct domains). Replacing a query unitary changes the state norm by at most twice the square root of that mass. Telescope using the comparison-state prefixes and real-state suffixes, and average using Jensen. The average norm bound is at most 4q*2^(-lambda/2); joint output success, measured also with the sampled classical b,r, changes by no more than this bound. Thus a local public transformer has success at most

    min(1, 2^-lambda + 4q*2^(-lambda/2)).

This is a narrow, random-oracle calculation, not a reduction for SHA or a global WKEM lower bound. It deliberately fixes d and excludes extra correlated garbled rows, secret-dependent helper strings, adaptive namespace choices and source-derived advice. In particular it does NOT rule out a different serializer with additional helper material; that is what the next attempt must actually construct. The point of the calculation is to check the selected public-refresh formula before implementing another garbling fixture. The claimed row operation already fails at one fixed namespace with only C as helper.

## Repair attempts against the closest splice regression

(1) Give Open A as well as a. Then it can compute B from C, refresh B itself and does not need C_d. But this preserves access to the original base label and its transition row, which has no source-wide namespace restriction. In a multi-wire construction that made both base input values obtainable across different candidate traces (the old reusable-label premise), arbitrary cross-trace mixing can take place entirely in the base layer before refresh. Requiring d to match the final trace in ordinary code does not constrain the raw base capability. This is the old attack unchanged, rejected before a fixture.

(2) Keep A hidden and let the evaluator derive only a. To perform the transition now requires either C_d above or another helper. An honestly computed per-namespace C_d can be published when d is known to Build; there are exponentially many candidate certificate namespaces and the qualifying future certificates are unknown. Publishing a finite list of observed namespaces loses every-witness completeness. Publishing all possible rows is not classical PPT. A per-namespace encrypted copy of A gives the same setup problem and, if it decrypts to raw A, reintroduces (1).

(3) Try a compact generator for C_d based on a helper seeded by A,B. The necessary equation is a public evaluator of

    d -> H2(d,B) xor H3(d,H1(d,A))

without exposing A, B or a separately evaluable factor that lets an unauthorized party combine rows/labels. The local bound above does not cover a specially constructed helper. Revealing A,B as its seeds trivially evaluates the equation but exposes base capability and permits label mixing. Merely calling the generator a constrained PRF or a programmable hash is not an implementation. Also, if any arbitrary d can be used to request input labels for either bit, the fresh namespace still permits a complete incompatible trace inside a single d. Hence even an actual compact generator would need a separately constructed source-locked input operation: the public inputs must cryptographically force consistency with the original certificate preimage, not just share a string d. The two properties must hold jointly with all helper strings visible.

(4) A final refreshed accepting label b=H2(d,B_A) varies with d. Publishing a terminal correction from b to a fixed K requires the same unknown-namespace problem; deriving a common K directly from a disclosed base B_A returns to the unrefreshed layer. Changing to separate cancellation messages for each d would violate the precommitted native capability premise. Even assuming the row refresh alone, terminal convergence is not automatic.

No surviving explicit Build/Open for the original relation. The calculation evaluates a distinct proposed one-way namespace repair, not another additive degree/basis experiment. Do not continue by larger row fixtures, altering the oracle domain placement, or more per-namespace sample tests. A viable candidate must implement the compact secret-correlated helper and a source-locked input interface jointly (or choose a truly different carrier), then show every-source same terminal capability, FALSE and hard-TRUE public recovery, native accepted forgery, coherent/auxiliary and selective-opening security. Independent-row hiding or an ordinary collision-resistant commitment to the trace is insufficient. Preserve original BTC exact-work, finite burn and qualified Syscoin inconsistency/tag-fault grounds, source maturity, malicious setup, availability, all fixed contributions and R225 endpoint binding. No ordinary PR comment; no qualifying advance.
