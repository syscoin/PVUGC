# Missing MPC view completion — construction preflight

2026-12-28 UTC. Actual start 0e145f265ed05ab3936c6171ded25cc40ee79b42, syscoin/PVUGC PR #1, open/draft/unmerged, same head repo and research/pq-wkem-validation-20260918 branch. Read actual PR metadata, three latest returned substantive comments (R176/R177/R225), start commit's changed filename, SPECIAL_SOUNDNESS_RESPONSE_BRIDGE_PREFLIGHT_20261228_c1ec967.md (blob 0ad1fcd8df28559c6fe2f08ac02f5ae27de61ce1), RESIDUAL_STATE_FRONTIER_PREFLIGHT_20261227_f393cbb.md and WHOLE_GARBLING_REFRESH_PREFLIGHT_20261227_5178391.md. Unique new path checked absent at exact start (404 NOT_FOUND); PR head reread. No external search, new Core claims, agents or executed cryptographic tests. This is a mathematical preflight, not a novelty claim against the entire archive.

## Selection before implementation

The missing operation is generating the SAME secret from every complete original certificate using a polynomial serialized public capsule. Try a noninteractive missing-view completion of a secret-shared computation rather than refreshing occurrence labels or transporting a special-soundness response. The intended mathematical change is to require consistency of a single whole MPC transcript, including its output shares, rather than local label consistency. If this works, completing a transcript with original evidence would supply a genuinely missing output share, and a simulator for the other views would have to simulate the actual public capsule. In particular no independent verifier acceptance bit is to be trusted as an honest-code guard. Test the terminal multiplication first, before constructing any source circuit or view commitments.

Grant the exact bounded original relation V_x(w) symbolically (all three grounds, full claim/source/maturity semantics and original certificate projection). The target computation over F_2^lambda is F_K(w)=K*b where b=V_x(w) in {0,1}; one common independent K, with D=sigma_cancel XOR Expand(H(enc("native-pad",ctx,K))). Field addition is XOR, subtraction equals addition; write subtraction below to expose the usual sharing equations. No assertion of source implementation. The native checking key/message, commitment, source context, sibling capsules and auxiliary state remain public correlated data. The only purportedly private parties in this direction are conceptual views, not online authorities.

## Candidate A: precompute the sender view of the final product

For multiplication, use the usual algebraic preprocessing relation c=a*r with fresh field elements a,r. Let a be hidden in the builder's view; d=K-a is published. Give the receiver r and let the completed source view supply e=b-r. Reconstruction algebra is

    c + d*r + e*a + d*e = (a+d)*(r+e) = K*b.

This is exact for arbitrary b, and if the missing c+e*a term can be obtained only by a genuinely consistent source view it would be a cryptographic gate, not just a conditional branch. The builder can create c for an independently chosen r and knows K, but does not know b or a future witness. Try to serialize the sender's missing message as a two-entry table indexed by possible e, since the actual final wire is Boolean. Its two values must be

    T_0 = c + (-r)*a = 0,
    T_1 = c + (1-r)*a = a.

Thus publishing the table leaks a, and d+a=K, even on FALSE x. Giving only r and a function T evaluated at e does not help if the latter can be called at 1-r independently of the completed view. Hiding table row indices with a hash keyed by r likewise fails because the receiver needs r; at most two legitimate possible inputs exist. This is not a new generic attack on low-degree encodings: the known free-choice/splicing issue applies at the proposed public terminal correction unchanged, so reject before implementation. Do not expand the table or field or add a larger MPC circuit.

A second split attempts to keep r secret in the builder view and to issue e only from the completed source computation. If the receiver has neither r nor a source-dependent way to form e, completeness already fails. More precisely, suppose it can compute e for arbitrary w using only the public representation and its source computation. It can evaluate on any candidate w for which it knows b=V_x(w), including a publicly constructible malformed certificate with b=0. Then r=b-e is recovered from that evaluation. The same free-choice attack applies if the sender correction remains publicly callable at a freely chosen e. This argument is specific to an evaluator returning e itself and such a callable correction; it is not a claim about MPC hiding internal openings in an actually secure interactive protocol.

## Candidate B: bind the correction to a complete view rather than e

To eliminate that free choice, have the receiver calculate a canonical transcript v(w), including source input, intermediate messages, exact gate positions, r-dependent e, and the output share; use a complete-view handle

    u(w)=H(enc("complete-view",ctx,v(w))).

The sender correction should now be returned only to a complete, consistent view. There are two possibilities to test.

1. Commit to one expected v before publishing. Even granting perfectly binding and hiding commitments, a single fixed committed complete view does not admit arbitrary future original witnesses: v includes the source input and its messages, so two distinct canonical source inputs need not open the same commitment. Binding makes this a completeness problem, not a security proof. Allowing arbitrary commitments created by the receiver no longer binds the sender correction to an honest committed transcript. The receiver can commit to a false final share and e=1-r. A proof that its commitment is consistent can reject that view, but a public proof checker does not itself hide T_1. Giving T_1 behind an honest-code proof check returns to the free-choice case above.

2. Use one public correction row E_1=T_1 XOR H(enc("view-lock",ctx,u(w))) for each accepted complete view. The sender cannot generate these pads without those views; the full view contains the unknown future evidence. Using one fixed E_1 for arbitrary accepted views would require identical pads. In the ideal random-oracle model, for distinct view handles and distinct domain-separated inputs, their fresh hash values are independent uniform absent prior correlations; a single row fixed using one handle decrypts to the intended T_1 at another only with probability 2^-lambda. A public correction for that difference needs actual hidden correlation with T_1. A separate row for every view is not polynomial in general. The random-hash-collapse regression applies unchanged to the direct view-lock variant; no hash-placement or larger fixture work is warranted. This conditional calculation is not a concrete-SHA theorem.

MPC-in-the-head simulators typically generate a subset of views, and the receiver may verify opened commitments. Even granting such a simulator in a classical model, it need not complete a fixed simulator-produced transcript at an arbitrary future input. The missing view here would have to both correlate with the prepublished sender messages and carry the correct original evidence. The simulator for a subset of views does not generate the correction for every possible future view. If all sender messages are included, in candidate A they reveal the missing a. If not, the actual release operation for the missing message remains unimplemented. Classical view simulation or proof extraction is not automatically a QPT reduction of arbitrary native signature recovery.

## Exact handoff

An MPC route would need a compiler for noninteractive correlated views where the sender's complete serialized messages are independent of the unknown source witness at Build time, yet source-consistent receiver view completion supplies the missing output share without a callable arbitrary final-wire correction. It must implement, not assume,

    BuildViews(x,K,ctx) -> J
    CompleteViews(J,w) -> receiver data
    Reconstruct(J,receiver data) = K for every original qualifying w.

The necessary simulation is of J jointly with all related capsule data and the native checking key/message, under arbitrary QPT auxiliary and selective-opening correlations. Reconstruction cannot assume an adversary supplies its view or internal state. Even a full proof of correctness of an interactive MPC protocol does not instantiate this compiler: its missing adaptive sender messages cannot be emitted by an online party. The preflight isolates the sender's secret-dependent correction at the last multiplication and rejects the public-table and fixed-view-lock variants before implementation. Do not continue by another Beaver-triple field, mask basis, selective-view test or commitment placement unless a real source-dependent sender-message mechanism is specified first. No qualifying release advance, no test claims, no original-source/security theorem.

All original OR grounds, R316 maturity/ancestry correction, R225 native scope, one-honest preauthorization, malicious capsule correctness and DA, arbitrary QPT correlated auxiliary/sibling security, exact recovery versus accepted native forgery, and network limitations unchanged. No ordinary PR comment or task disablement.

Preservation: unique create-only path; Contents API does not offer expected-head CAS; start reread immediately before write. Read back exact content/blob at returned commit and parent if supplied by connector metadata.
