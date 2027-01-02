# Source-conditioned claw trapdoor versus same-capability extraction
2026-12-19 — nonqualifying construction/repair iteration.

Continuity: syscoin/PVUGC PR #1 open/draft/unmerged, research/pq-wkem-validation-20260918, start 60d298a3bb7dd07866e8df35e07c412c6346afde. Read PR metadata, recent substantive discussion through R225, exact PLANTED_TRANSCRIPT_EXTRACTION_20261217_d0354d9.md (blob 9a0073ca4ae7e5ecacf0b50241aaeaa685d72c15) and SHIFTED_RANGE_TRAPDOOR_20261217_35825bc.md (blob 09cf64ffa97977cba0aa1e9a44b4025f07dafd4a). New note path absent (contents 404); head rechecked immediately before preservation. Connector's normalized commit response did not expose parent/tree IDs; use a unique-path, non-force contents create rather than guessing tree IDs. No external literature or new Core claims.

## Selection before implementation

Missing ORIGINAL operation: given any qualifying original certificate w for the complete claim relation R_x, produce an extractable claw between two public hash-defined maps, with the extractor returning the same setup-selected secret t for all witnesses. Try a witness-conditioned change in range intersection, with a fixed *public* first opening and an injective hidden second-opening component. This is a different mechanism from accepting multiple transferable local labels (R289), additive private coefficients (R327), or reconstructing a simulated first proof message. No new polynomial degree, basis, source-pad sweep, or intermediate labels. The proposed change would eliminate mixing of local verifier labels because the second opening is a single full certificate plus one complete auxiliary string; that alone does NOT prove arbitrary public recovery security. R_x retains the three original OR grounds and all context/maturity/relevance checks.

## Explicit starting construction and its missing extraction

For a context-bound original statement x, define the public functions (unambiguous typed strings and domains):
    F0(a) = (0,H_left(ctx,a))
    F1_x(w,y) = (0,y) if R_x(w)=1 and y has the proper length,
                (1,H_bad(ctx,w,y)) otherwise.

For FALSE x there is no claw at all: the first coordinates are disjoint. For TRUE x, any original w gives a right opening of any left image, without knowing its left preimage. This is an actual classical-PPT source-conditioned claw construction, using the public original verifier as a branch of the map. It is NOT a release gate. A claw is a pair of input strings, not merely two equal output strings. In particular, Build can sample t uniformly and publish Y=H_left(ctx,t), D=S XOR H_pad(ctx,t), but w only yields the right input (w,Y), not the left input t. If Build publishes the left input t to make claw-finding trivial given w, D is unmasked without w. A right-opening generator using only w and Y is perfectly simulatable from w and Y; its output contains no extra correlated preimage information. No generic claw-to-key implication follows even from perfect FALSE disjointness.

## Repair attempt: fixed public first opening, extractable second opening

Instead of requiring the witness holder to obtain both inputs, publish a random lambda-bit a as the left input and try to put the secret in the XOR difference of the two openings. For clarity, use a seed t of lambda bits, a key hash K with 3 lambda output bits, and an independently domain-separated payload hash P expanded to the length of the frozen native capability S. The actual serialized candidate is:

    Build(x,S):
      sample a,t independently uniformly from {0,1}^lambda
      Y=H_left(ctx,a)
      Z=K(ctx,t)
      D=S XOR P(ctx,t)
      return (x,ctx,a,Y,Z,D, native VK/message and binding fields)

    F0(a')=(0,H_left(ctx,a'))
    F1_x(w,r)=(0,Y) if R_x(w)=1 and len(r)=lambda
                       and K(ctx,a XOR r)=Z,
              (1,H_bad(ctx,w,r)) otherwise.

For every qualifying w the right input (w,a XOR t) exists and gives the fixed left output. From that right opening the straight-line extractor obtains t'=a XOR r, checks K(ctx,t')=Z and unmasks D. The intended Open must COMPUTE r from the actual w and serialized capsule; merely verifying or demonstrating existence of r is not Open. The checking function F1 is fully public, including its failure branch. Neither a private evaluator nor a query log is being assumed. Notice that the exact same frozen capability is obtained when t'=t, not a per-witness signature.

This attempt has a new obstacle compared with the first map: adding a preimage constraint makes the right input extractable but removes the ability to construct it from the original witness. The right opening computation in this candidate is literally independent key-hash inversion, even when the left input and the entire original witness are known. The original verifier contributes one Boolean condition; it supplies no correlation with t. Test the required operation in the following QROM model before any source compilation or implementation.

## Quantum preflight for the repair (scoped completeness obstruction)

Fix a qualifying w and x, with any original-source preprocessing and auxiliary information independent of the fresh seed t and the fresh key/payload hash domains. This includes a genuine certificate available before Build, or one generated using an independently modeled source domain without access to the new seed. It is sufficient to check such a witness for the proposed EVERY-witness completeness. It does not model all maliciously correlated source data. In this experiment H_left, K, P and the source domains are independent random functions (domain-separated QROM idealization, NOT a concrete SHA theorem). Fix the native capability and give S itself to the attempted right-opening algorithm for this preflight; assume that VK, message and other public fields do not encode t independently. The task is still to output r passing the repair's check, not simply to know S.

Let N=2^lambda. Sample Z and D independently uniformly of their respective lengths, sample t uniformly, and start with independent random functions K0,P0. Program the functions at (ctx,t) so K1(ctx,t)=Z and P1(ctx,t)=D XOR S. For the specified distribution, this produces exactly the real (t,Z,D,K,P) law. The unprogrammed experiment uses K0,P0 and the same public data, and is independent of t. The left hash and source verification are unchanged. For expanded P, group all payload-domain counter inputs at this seed together.

For any q-query quantum algorithm with arbitrary additional computation and advice independent of t and the fresh hash domains, take a purification and couple the two oracle experiments. In the unprogrammed execution let p_{j,t} be the query probability mass on the modified key/payload addresses at query j. For fixed unprogrammed functions and public data, the query state is independent of t and the address sets for different t are disjoint. Consequently E_t p_{j,t} <= 1/N. The difference between the two query unitaries on this state has norm at most 2 sqrt(p_{j,t}). Telescoping the q-query circuits (unprogrammed prefix, programmed suffix) and applying the triangle inequality in the root-mean-square norm over the coupled experiments yields
    (E ||psi_1-psi_0||^2)^(1/2) <= 2q/sqrt(N).
For the output event r=a XOR t, the unprogrammed success probability is at most 1/N by independence, even allowing quantum side computations involving the original w. Projection onto this event followed by the same root-mean-square triangle inequality gives
    Pr_1[r=a XOR t] <= (2q+1)^2/N.
For an alternative right opening with K1(ctx,a XOR r)=Z but a XOR r != t, the probability that *any* other lambda-bit seed maps to Z is at most (N-1)/2^(3 lambda), by the union bound over the nonprogrammed key values. Thus
    Pr[any accepting right opening for the repair]
      <= (2q+1)^2/2^lambda + (2^lambda-1)/2^(3 lambda).
This bound is on the explicit candidate's completeness in the independent-domain experiment; it does not assert arbitrary extractability, imply a concrete SHA lower bound, or exclude a different source-dependent sampler that correlates the key and original evidence. Giving S is appropriate for this opening-computation test; it is NOT a confidentiality game.

## Re-evaluate joint simulation and possible escape

The first construction supplies genuine witness-conditioned range intersection but no key-extractable right preimage. Its right input distribution can be generated from public Y and w without the hidden seed. The repaired construction supplies an exact extractor if an accepting right input is already available, but its actual serialized Build samples t independently of source evidence. As the above experiment demonstrates, it has no PPT right-opening algorithm for even the stipulated independent genuine witness. The same ideal hash hiding that might help simulate a capsule on FALSE instances also hides its seed from a legitimate witness holder here. No hybrid is allowed to program K/P at future witness-derived inputs in real Build.

A deterministic right-input rule r=phi_x(w,ctx,a,Z,public_data) would fix this only if it computes the fresh planted preimage. Using an ordinary public point-obfuscation hash check, or defining a right input by its image, does not generate this correlation. Allowing two different accepted source certificates to select different left inputs does not solve the equation either: to extract the same seed from their paired inputs, their XOR differences must still equal t (except a key-hash collision). Making those paired inputs independent of the capsule yields no correlation with the fresh seed; constructing a public correlated generator is precisely the missing operation. A proof that two original histories share an ancestor or conflict at a relevant segment does not imply a new collision/preimage of K. Do not silently replace the original source predicate by the auxiliary claw equation or require two independently submitted challenge witnesses.

Next genuine construction would need a source-dependent sampler of the public maps and a secret t such that a *single* original witness gives an extractable right opening against the fixed public left input, and a joint full-public simulator/extractor for arbitrary unauthorized recovery including native forgery. Unlike the explicit repair, such a sampler cannot make the right-input relation an unrelated hash inversion. The primitive cannot simply assume all-witness extractable claws with the desired payload security: that is the missing work. No actual such sampler, full original compiler, malicious setup, native signature, or joint QPT proof was obtained. The preflight rejects both concrete variants; no local checker, agents, source test reruns or parameter sweep invoked. This is algebraic work only, not a general impossibility or a release milestone. R225 endpoint binding, R316 maturity correction, every original OR ground, source-correlated auxiliaries, siblings/selective openings, and network obligations remain unchanged. No ordinary PR comment.
