# Joint-function-sharing zero-cover preflight — 2026-12-07 UTC

NONQUALIFYING. No original release construction, no QPT proof, no ordinary PR comment or notification.

## Selection

Read actual open/draft/unmerged syscoin/PVUGC PR #1 at b4a4183e5c073279205786c4a037d2f5ff523c7b, branch research/pq-wkem-validation-20260918; recent substantive comments through R225 and exact head note OR_TRANSCRIPT_CHALLENGE_TRANSPORT_20261207_bb5da0a.md, blob 3475287b807d4bd3040acc94298cfcca904c9d54. Narrow searches for FSS and punctur returned no commits; that does not establish novelty. No external research or fresh source-code claims.

Missing operation: serialized hash-only Build(x,S) before future original evidence, public Open(C,w) returns the same exact safe signature S for every qualifying ORIGINAL certificate. x includes the full original three-branch OR and the admission, context and endpoint bindings. Try using two function-sharing evaluation keys generated jointly, with an atomic complete-witness domain rather than per-wire labels. The mathematical change relative to R289 is that no intermediate label from one source witness is used by another; the target is a pair of public full-input evaluators, whose *combined* value is S exactly on valid original witnesses. In this representation the closest split-mask splice is not an inherent correctness operation. Joint inspection of both keys is instead the primary threat. Do not assume standard one-key FSS security gives this joint-key property.

## 1. Exact candidate equations

Use fixed-length canonical padded witness encodings w in {0,1}^n (length and canonicality checked inside R_x). Let S have L bits. To distinguish a valid zero-valued S from rejection, encode M=(1,S) in G=F_2^(L+1). Seek a pair of serialized keys k0,k1 with

    Eval(k0,w) XOR Eval(k1,w) = M * R_x(w).

If a key generator for this function exists, Build uses it and publishes both keys and the bound public claim/native context; Open evaluates both keys and returns S when the leading bit is 1. This is an interface to analyze, not a construction: calling a general function-sharing generator for this secret-bearing function is exactly the unresolved operation. Public honest-code R_x checking is not a release gate; recovery from arbitrary inspection of the two keys matters. Even privacy of either key against a QPT adversary does not imply joint privacy.

Consider whether the hash/PRG tree correction representation of a point function can yield such keys without knowing any accepting w. A state q_i(p) for prefix p contains the seed and control state for key i, plus whatever depth-dependent public correction suffix is needed. Expand_i(q_i(p),b) is a deterministic PPT hash-based transition for b in {0,1}; at depth n output g_i(q_i(w)). All states can be evaluated by anyone possessing both keys. A usual pruning invariant is that a jointly equal effective state pair under common remaining corrections yields equal outputs for every suffix.

Try a stronger exact-zero-cover invariant in order to compile the verifier using compressed cancelled subtrees:

    Z(q0(p),q1(p),p)=1 iff for all suffix u of length n-|p|,
                              R_x(p||u)=0.

Here Z is efficiently decidable by inspection of the paired states, e.g. equality after removing publicly specified control masks. The intended gain was a compact hash-only representation for all accepting leaves, with no one table entry per accepting witness. It differs from an independently randomized per-wire garbling, and has no need for the secret response transport of the preceding OR-transcript note.

## 2. Solve the key-generation preflight

This exact-zero-cover version cannot meet the hard-TRUE setup requirement. The following deterministic public walker suffices:

    p = empty
    if Z(q0(p),q1(p),p): return NONE
    while len(p) < n:
        compute both joint child states of p
        if not Z(q0(p||0),q1(p||0),p||0): p = p||0
        else: p = p||1
    return p

Induction: a nonzero parent subtree contains an accepting leaf, and its two child subtrees partition its leaves; hence the selected child is nonzero. The final one-leaf subtree satisfies R_x. Runtime at most 4n transition computations and 2n+1 Z calls, with public state size polynomial. The root test also distinguishes false from true when Z is exact and correctness holds, regardless of whether the public adversary supplies a representation. This is not an attack that produces S without an original witness: it produces the witness itself. Rather, Build followed by the walker would find the hard-TRUE ORIGINAL witness even without any source evidence as input. On a hard-TRUE distribution where that search is independently hard given x and honestly generated native material, such a generator cannot be PPT with the stated invariant and overwhelming correctness. The assertion is conditional on that search hardness; it is not a proof that every actual source distribution is hard, nor a general impossibility of WE. For point functions the known point is part of the generator input, so this is no attack on ordinary DPF security.

The weak invariant (joint equality implies zero, not conversely) does not justify the walker; it can choose a dead unequal subtree. This is where the candidate can actually change mathematically, rather than simply increasing seed length or changing a basis.

## 3. Repair attempt: deliberately noncanonical zero-cover states

Replace exact equality by a large class of unequal joint states for which every suffix cancels, so an adversary inspecting the root cannot greedily descend into accepting subtrees. The new obligation is a compact generator for these zero-cover pairs, with cancellation but no public canonicalization that makes Z exact again. Try the following concrete alternatives.

A. Same hidden PRG seed, two public random masks. For random a,r0,r1, each state has (a XOR r_i,r_i) and computes g_i(u)=G((a XOR r_i) XOR r_i,u). Outputs cancel for all u. But joint inspection canonicalizes each state by XOR, so this repair does not remove Z. Changing the control mask to a publicly computable nonlinear permutation has the same problem if the evaluator obtains a itself. This is an explicit failed zero-cover gadget, not a candidate to benchmark.

B. Different seeds with a common correction per leaf. For independent a0,a1 let g0(u)=G(a0,u) and g1(u)=G(a1,u) XOR d(u). To cancel all leaves, d(u)=G(a0,u) XOR G(a1,u). A hash-only program for d that contains both seeds gives a public expression for the identical functions; it does not conceal the presence of the dead subtree. A literal independent random-oracle leaf correction table has 2^remaining_depth entries. In the restricted oracle model where the independent per-leaf masks are independently uniform G-valued strings and the table is the only correction, a table entry at an unqueried independent leaf is guessed with probability 2^(-dim G); correctness over all leaves cannot be obtained from polynomially many independent sampled entries. This does NOT exclude correlated PRG programs or prove a concrete SHA lower bound. It rejects only that implementation of the zero-cover gadget.

C. Function-sharing NAND closure to avoid encoding all accepting leaves. For each source-verifier gate, XOR shares a=a0 XOR a1, b=b0 XOR b1 would require the product

    ab = a0 b0 XOR a0 b1 XOR a1 b0 XOR a1 b1.

Thus merely local same-key evaluation omits the two cross terms. Public circuit composition can include the raw keys of both inputs and explicitly evaluate the cross terms, but this is not a secure opaque compiler. In particular, if the payload constant has separately evaluable keys K_S0,K_S1 and the final gate multiplies it by R_x, inspection of the constant keys alone gives M for any w, valid or invalid. This is an actual FALSE-instance failure, independent of splicing. Erasing those input keys during Build would solve that specific leakage only if a new serialized key pair for the product were generated without containing the old keys or another accessible representation of the constant. Plain public XOR composition provides no such multiplication compiler. The precise target becomes

    ProductKeys(K_a0,K_a1,K_b0,K_b1;fresh coins)
        -> (K_ab0,K_ab1)

with efficient hash-only construction, exact pointwise multiplication on the ENTIRE original witness domain, compact size across the verifier, and a joint simulation of the final keys in the FALSE/hard-TRUE games even when input functions carry secret payload. A function-key compiler that only provides one-key privacy, or a final evaluator that invokes the original secret-bearing child keys, is insufficient.

The product operation is the attempted route to a noncanonical zero-cover construction: false subtrees need not have identical visible states if their difference is a function identically zero for semantic reasons rather than syntactic seed equality. But the explicit repair attempts above do not construct it. Do not assume opaque ProductKeys as an independent hardness assumption. For arbitrary circuits a simulator capable of jointly hiding the secret multiplier in this way would already solve the central release problem; source-specific restrictions could be explored only with an explicit distinct algebraic/key-generation mechanism.

A comparison-function sharing key for PoW output h<T is not a shortcut. Publicly composing its two evaluation keys with H(header) does not remove the original direct chosen-h attack: the attacker can evaluate both keys at a fabricated h in range without supplying an authenticated header, ancestry, cumulative work or claim relevance. Therefore no DCF fixtures or parameter sweep were implemented.

## 4. Handoff

No classical-PPT original Build, no secure serialized Open, no simulator, no native signature construction. No code execution, tests, agents or native verification were invoked; the iteration was an algebraic preflight of a different representation and its repair. The mathematical next step is an actual hash-only function-key multiplication or equivalent source-specific joint key construction that neither exposes secret-bearing child keys nor has an efficiently exact zero-cover test on hard-TRUE original instances. Do not repeat point/range-function sharing, public canonicalizing masks or direct evaluation of secret-bearing child functions. Do not present the exact-zero-cover search consequence as a new general impossibility or a positive release result. Any future proof must handle arbitrary QPT joint inspection, not only well-formed evaluator calls, and native-key correlations, malicious auxiliary/source coins, related capsules and selective openings.

Keep the full original three OR grounds, claim relevance, applicable LC coverage/depth and genuine source authentication. R316 remains coverage-only. N-of-N one-honest setup, useful capsule completeness and erasure before funding, and R225 slot-global veto or truly activation-bound native message remain separate requirements. No extra source issuer, invented PoW, on-chain source checker or new source claims. No deployment or continuous-work claim.
