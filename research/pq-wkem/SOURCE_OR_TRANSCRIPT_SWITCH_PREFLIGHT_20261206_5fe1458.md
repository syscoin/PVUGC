# OR-transcript switching as a source-dependent release — preflight, 2026-12-06

NONQUALIFYING. Static construction/repair iteration. No completed WKEM, no native forgery experiment, no claim of a QPT proof.

## Selection and provenance

Actual syscoin/PVUGC#1 open/draft/unmerged, head repository syscoin/PVUGC, research/pq-wkem-validation-20260918, start 5fe14582b07ab5641d3d4cf4e1189c43b7565be5. Read exact latest SOURCE_CONTINUATION_COALESCENCE_PREFLIGHT_20261206_d293b5b.md, blob b420788ebe7d6adb73c952ec87041e675a9e57f5, and recent substantive comments R153/R176/R177/R225. Narrow commit search for MPC-in-head returned no matches (not a novelty guarantee). R289 splice, R303 independent labels and R327 failure are carried from the task handoff. No new Core claims, no web/external literature, no entire PR diff. Re-read unchanged PR head; unique destination returned 404.

Missing operation: classical-PPT serialized Build_inc(x,S) that does not know the future original certificate, plus public Open_inc(C,w)=S for every qualifying original w; security must cover arbitrary recovery/accepted native forgery with all public correlations. S denotes the same frozen exact cancellation capability (or a fixed independent secret wrapping it, subject to the native-key correlations). Closest attack is R289's mixture of locally valid labels from incompatible witnesses. Mathematical change: instead of composing any local labels, use binding commitments to a single globally shared witness for an OR proof and attempt to convert its *entire* challenge transcript from the setup-known branch to the ORIGINAL-witness branch. Use whole-view commitments and alternate challenge openings as the release mechanism, not a public accept bit or a guard on an otherwise available key. This is distinct from the latest continuation-state edge problem and does not use a polynomial evaluator or another per-wire mask. Inspect whether transcript switching can be implemented from the original witness without providing the same opening freedom to invalid inputs. Reject before coding if the exact opening equations cannot be solved.

## 1. Candidate: a frozen OR transcript whose completion exposes the cancellation capability

Let R_x(w) be the full ORIGINAL verifier, including all three independently sufficient grounds, actual authenticated-history checks and claim relevance. Let K_x(S) check the exact frozen capability against its native message and verification key (or a commitment to an independently sampled wrapper key, in which case native release requires an additional reduction). The proposed proof relation is

    Q_x(z) := [b=0 AND K_x(S)=1 AND w=0] OR
              [b=1 AND R_x(w)=1 AND S=0],
    z=(b,w,S),

with disjoint canonical padded encodings. The branch bit is part of the secret-shared input. The builder has z0=(0,0,S); an opener with any qualifying ORIGINAL certificate has z1(w)=(1,w,0). This OR relation alone does NOT give the opener the setup secret. It is merely the circuit we would try to exploit.

For a hash-committed MPC-in-head realization, choose t>=3 simulated parties, additive XOR shares a_1,...,a_t with XOR_i a_i = enc(z0), and simulate a correct evaluation of Q_x. Each committed view V_i includes a_i, its randomness, its message transcript and the context needed for consistent interpretation. Commit

    d_i = H("view",ctx,round,i,enc(V_i),rho_i).

For a commitment-opening challenge e that hides party j, reveal (V_i,rho_i) for i != j and verify the specified consistency and output checks. Consider a family of challenge patterns with the union of two or more openings covering all parties. This is an abstract full-view commitment design; not a claim about the exact extraction threshold of any particular MPC-in-head scheme. Build would include a first opening and all d_i, then erase S and the other openings. The hoped-for Open with w is to generate a different challenge response for these SAME d_i, letting the union of openings expose the original a_i and hence z0 and S. A global witness, not locally independent wires, is then fixed by commitments, so straightforward cross-witness local splicing cannot be accepted without changing an opening. The setup size per round is polynomial in the actual verifier circuit and security parameter. Crucially, no algorithm for the second response has yet been given; this is a candidate direction, not an implemented Build/Open.

## 2. Derive the missing switch equation

Fix the public first opening hiding j. Let A = XOR_{i != j} a_i, which is public. In any re-sharing that keeps the opened input shares unchanged and changes the witness to z1(w), the hidden input share MUST be

    a'_j = A XOR enc(z1(w)),
    a_j  = A XOR enc(z0),
    a'_j XOR a_j = enc(z1(w)) XOR enc(z0).

The difference is nonzero for every w, even if S is the all-zero string, because the branch tag differs. This remains true without considering the additional cross-party messages and randomness that would also have to be consistent. In particular there is no freedom in the missing input share to adjust its value while keeping the other shares and the new global witness fixed.

For a new challenge that reveals j, the attempted switched response must open d_j with a view V'_j containing a'_j. Its hash input is necessarily distinct from the setup input, so a successful switched opening produces a collision with the setup opening. If the new challenge does not reveal j, it does not supply the missing input share for extraction. Even with many challenges, once their union reveals j, this dichotomy applies. If a new response modifies a previously revealed party instead, it must open that party's already public commitment differently, giving a directly visible collision. More generally, for the union of openings to be consistent with the commitments and the old setup witness, no witness share may change. For it to be consistent with a distinct OR-branch witness, at least one share must change. These are exact algebraic conditions on this candidate.

This is a correctness obstruction for the intended *switch* construction under binding, not a proof of impossibility for arbitrary hash-based WE. It does not show that a w holder cannot somehow compute the actual old view (that would be the very missing capability recovery). If the setup knows and retains both opening strings, the collision comparison is explicit; the proof does not claim a QPT extractor can recover those strings from an erased real-world setup or from an arbitrary recovery adversary. No classical rewinding or quantum extraction is used.

## 3. Attempted repair: rotate the unopened share without changing the opened commitments

One may instead leave the input-share portion of the unopened view out of d_j, binding only a projection P(V_j) that is intended to be invariant under changing from z0 to z1. Then the hidden share rotation is computable from the public A and original w, with no hash collision for the share field itself. This does not yield S: the union of responses now reconstructs z1(w), whose S field is explicitly zero. The old hidden share a_j is not in the first opening, and there is no unique recovery of it from the new share.

To recover the old one by rotation requires exactly

    a_j = a'_j XOR Delta(w),
    Delta(w) = enc(z0) XOR enc(z1(w)).

For the specified encodings, the S component of Delta(w) is S. Publishing a public rotation vector that allows every w to compute Delta only after authenticating the ORIGINAL predicate is therefore not an independent primitive; it is precisely a public source-dependent release of S. Publishing a rotation for an arbitrary w instead discloses S immediately. The public relation that verifies a candidate S does not supply Delta.

Consider retaining S inside both witness branches, using enc(z1')=(1,w,S), to make Delta independent of S. Then the unknown share a'_j itself contains the unexposed S component (masked by the public A). It is no longer computable from w and public A. The same unknown simply moves from the rotation to the share. If a projection P or public MPC transcript actually gives that S component to every valid w while hiding it from all other algorithms, that would be a real new release mechanism, requiring its own algorithm and joint simulation. It cannot be asserted from ordinary hash-binding, hiding or soundness of the OR proof.

Dropping only the share commitment might still leave other message commitments that determine the hidden share. In that case either switched openings cannot satisfy those checks, or one must construct a mechanism that permits the change and simultaneously recovers the original S. The argument above deliberately does not assume all such projections are unsound; it establishes why share rotation alone does not recover S and identifies the exact unimplemented operation for a projection-based repair.

## 4. Joint security boundary and next operation

Even an ordinary sound or ZK proof for Q_x cannot supply the needed implication: every instance constructed with a valid setup S already has a witness via b=0, including instances with no qualifying ORIGINAL w. Extraction of an arbitrary OR witness therefore does not imply an ORIGINAL certificate. The desired proof must rule out recovery of the b=0 secret by an adversary that cannot exhibit b=1, not just rule out proving a false OR statement. Likewise, an honest-verifier simulator for a challenge transcript is not a simulator of a serialized switcher with access to the old hidden share; independently simulating different challenges would remove precisely the correlations being used to extract S. No full-public QPT hybrid follows from those proof properties.

The exact next candidate equation is a compact public function of original w and a frozen commitment/opening transcript that recovers the OLD hidden share (or another representation of the identical S) while preserving binding of the old view, without requiring a new commitment opening to a different value. A switch implemented by equivocal hash commitments, a retained simulator trapdoor, a secret share evaluator or an independent-label source does not satisfy the hash-only/offline requirement. If a different technique establishes this equation, prove arbitrary recovery and accepted native forgery with auxiliary input and related capsules, rather than treating the transcript construction as such a proof. Do not implement larger MPC fixtures, alternate challenge counts or view-hash placement variants of this rejected share-rotation scheme.

All ORIGINAL endpoint/source constraints remain unchanged: explicit activation binding or slot-global veto, exact fixed safe native capability for all challenges and contributors, both FALSE and hard-TRUE security, native same-message alternatives, malicious source-coin retention and setup, correctness/DA before funding, context and sibling capsules, no online issuer. R316 remains a coverage regression, not an LC defect. No new source/version assertion or deployment claim. This run used the listed GitHub reads and static algebra only; no checker, QROM experiment, agent or test was run. No qualifying notification or ordinary PR comment.
