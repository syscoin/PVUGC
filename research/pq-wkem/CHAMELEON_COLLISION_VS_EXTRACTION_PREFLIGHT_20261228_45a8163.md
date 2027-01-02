# Chameleon collision versus extraction — construction preflight

2026-12-28 UTC. Start 45a8163fdb990bb56cd5980352b21b07dd75815d, syscoin/PVUGC PR #1, open/draft/unmerged, same head repo, branch research/pq-wkem-validation-20260918. Read PR metadata, returned substantive discussion including R153/R176/R177/R225, start commit's changed filename and exact-version CLAW_TARGET_TRANSPORT_PREFLIGHT_20261228_7bb45f8.md (blob f94784e950394674cd0ce22966627f72049a16c8). New note path checked 404 NOT_FOUND at start; head reread unchanged. No external research, no new Core source assertions. Mathematical preflight, not an archive-wide novelty claim.

## Selection before implementation

Try an explicit source-conditioned trapdoor collision rather than transporting a source claw between hash images or mixing local wire labels. Missing operation: turn an alternate opening of a builder-selected commitment into recovery of the original builder-selected opening randomness, so all ORIGINAL source witnesses release one fixed native capability. The intended mathematical change is a disjoint, whole-certificate trapdoor opening mode with a *single* public commitment target. No independently selectable input labels, additive coefficient evaluator, or per-clause release is used. Test whether collision capability supplies extraction before implementing a source verifier. This is distinct from assuming collision transport for independent random hash seeds: the collision algorithm below is concrete and does not invert a hash.

Keep V_x(w) equal to the complete bounded ORIGINAL challenge predicate, including the three independent grounds and exact certificate projection; this preflight neither implements nor modifies it. Assume it is deterministic classical PPT. Fix injective typed encodings and claim/capsule context ctx. Let H0 and H1 be independently domain-separated hash functions, with H0 returning n bits, H1 returning L bits (expand with distinct counters if needed). For the ideal-model calculation below take these to be independent random oracles with those output lengths; no claim about concrete SHA follows.

## Actual trapdoor collision operation

Define a public function on a message m and typed opening:

    CH_x(m, normal(r)) = H0(enc(ctx, x, m, r))
    CH_x(m, alternate(w,y)) = y, if V_x(w)=1 and len(y)=n
    CH_x(m, alternate(w,y)) = REJECT otherwise.

The mode and encoding must be canonical. REJECT is not a commitment value. The same x and ctx apply to both openings of a collision; cross-context reuse is not a collision in this game.

A valid original w gives a collision from any normal opening: compute y=CH_x(m,normal(r)); for any m' distinct from m, output (m',alternate(w,y)). In fact it works using public y alone, even without the normal opening. This is classical PPT for every w and requires neither source secrets at Build nor a common original witness. On a false x, two distinct accepted normal openings to the same y constitute a hash collision by injectivity; no alternate opening is accepted. On any x, a supplied accepted collision with an alternate opening contains a qualifying original witness literally, while one with two distinct normal openings is a hash collision. This statement concerns an algorithm outputting accepted collision openings, not an arbitrary key-recovery adversary. It follows by parsing its output and works for QPT algorithms with classical outputs, without rewind, internal state, or query logs.

This is a deliberately permissive chameleon-style commitment, not an IND hiding encryption, a full native binding mechanism, or a claim that a normal verifier of a native signature accepts alternate openings. Collision freedom is not expected after any valid witness is public.

## Attempted encapsulation and exact missing step

Given the fixed native cancellation signature sigma (L bits), sample r uniformly in {0,1}^lambda independently of the original source and publish

    c = CH_x(sigma,normal(r))
    D = sigma XOR H1(enc(ctx,x,r))
    C = (x,ctx,c,D,native checking data).

The complete serialized Build above is classical PPT and uses no original witness. Candidate Open uses any original w to generate an alternate opening of c, then attempts to obtain r or the H1 pad from the collision. The first part works. In particular (m',alternate(w,c)) verifies for *every* m', including an independently chosen all-zero m'. But the alternate opening contains no original r, m, or pad. Any transcript of adaptively chosen alternate openings generated using w can be simulated exactly from public c and w alone by the same deterministic function, even for a coherently implemented public evaluation. No new information about r follows from the collision equality.

A natural repair is to require that the alternate opening carry the same H1 value as the original. Making the H1 value public immediately unmasks D without a witness. Supplying only a public digest of the H1 value and insisting an alternate opening match it turns generation back into a target-preimage task: the actual alternate operation above cannot produce it. Merely embedding a claimed pad in the alternate opening leaves it freely chosen by the opener, not tied to the original pad. Adding an honest-code check of the recovered signature does not cause correct recovery. Thus reject this repair before any larger fixtures or source-verifier work. No attack against a deployed protocol is claimed.

## Joint-view ideal-model check of this particular Build

There is a stronger obstruction to the proposed Open, even if a genuine qualifying witness is given to it. Consider a restricted experiment in which x, ctx, sigma, auxiliary data A, and w are jointly generated independently of r and the H0/H1 oracles. A may include arbitrary information about sigma, including an idealized native checking key and message generated with disjoint independent primitives. Permit a QPT algorithm arbitrary coherent access to H0/H1 and the public CH operation; count the total q queries to the H0/H1 oracle interfaces, including any made by CH. All original verification operations used here must be independent of these two capsule-pad domains, or their accesses must be included in q. Treat V as fixed and independent of r; no new theorem about its source oracle dependence is asserted.

Couple two games:
* Dummy: sample c uniformly in {0,1}^n and D uniformly in {0,1}^L independently of the source, sigma and the oracles; sample unused r uniformly; run the algorithm on that view with w available.
* Real: using the same sample, overwrite H0 at enc(ctx,x,sigma,r) with c and H1 at enc(ctx,x,r) with sigma XOR D. The programmed oracle pair, with c,D as outputs of the specified Build, has precisely the real joint distribution under the independence premise: for fixed source, sigma and r, the replacement outputs are fresh independent uniform values.

For a fixed dummy oracle pair, source data and c,D, the dummy query state before each oracle call is independent of r. Within each domain there is at most one candidate r for each basis query string, by injectivity. The sum of squared amplitudes on the two programmed addresses of the disjoint-domain interface, averaged over r, is at most 2^(-lambda) (a loose bound 2*2^(-lambda) also suffices). For separate interfaces the same bound applies to each call. An oracle replacement changes a unit query state's vector by norm at most twice the square root of that query weight, since the two oracle unitaries agree elsewhere and each has norm one. Hybridize the q calls using a dummy prefix and real suffix; later unitaries preserve the norm bound. Average over r and dummy randomness, and apply Jensen to each square root. The difference of output event probabilities is at most 2 q 2^(-lambda/2), capped at one, by the pure-state trace-distance bound (purify auxiliary mixed states and measurements where needed). This also bounds success events involving sigma, by conditioning on sigma in the coupling and averaging. No assumption that the algorithm reveals which address was queried is used.

Consequently, in this restricted ideal experiment, even access to a valid w cannot improve exact recovery of sigma from C beyond recovery from the source/auxiliary view with independent dummy strings and oracles, except by the above bound. If sigma is independent uniform and hidden in that view, dummy exact recovery probability is 2^(-L); for a correlated native VK/message it is instead the actual baseline guessing probability. This is not an EUF or SUF theorem for native signatures; the concrete native auxiliary distribution and same-message accepted-signature alternatives have not been analyzed. The lemma does not assert hiding under malicious source coins correlated with the capsule oracle domains or related selectively opened capsules sharing r. Those extensions are not needed to reject this candidate's correctness under independent honest randomness.

## Handoff

The source-conditioned collision operation is explicit but insufficient. It permits equivocation, not extraction; the tested Build protects its mask even from the intended opener in the restricted ideal model. A new candidate needs a builder-sampled correlation that makes the ORIGINAL-certificate-controlled alternate operation produce the *same original pad*, not merely the same public commitment. In particular, it cannot treat collision production or extraction of a witness from a supplied collision as extraction from an arbitrary native signature recovery. No proposed extraction helper with a concrete serialized evaluator and a joint simulator was obtained. Do not spend another run varying CH hash placement or running collision counts.

No tests or agents invoked; symbolic preflight only. No qualifying release advance, no native PQ signature construction, no concrete SHA reduction, no new Core claims. Full three-ground ORIGINAL relation, R316 LC correction, R225 native scope choice, N-of-N setup/correctness, source/auxiliary/multi-capsule composition, and network/DA obligations unchanged. No ordinary PR comment or disablement. Preserve as nonqualifying intermediate work.

Preservation: create-only unique path on actual branch, with immediate preceding head reread; Contents API exposes no expected-head CAS. Verify returned commit and exact file readback separately; no publication receipt constitutes a research result.
