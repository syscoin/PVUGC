# Noncommutative occurrence-checksum preflight — 2026-12-05

NONQUALIFYING. Serialized candidate algebra and explicit FALSE regression, not a secure bridge release.

## Selection and continuity

PR #1 open/draft/unmerged, actual syscoin/PVUGC branch research/pq-wkem-validation-20260918, start 2246ada54973cdd1717650fc1e2ee4e2ba1c559d. Read PR metadata, recent substantive comments through R225, and exact-head JOINT_FSS_COMPOSITION_PREFLIGHT_20261205_8d44934.md (blob 7539d93c4368c6eab19b22f375d61180304f7ebe), plus the exact linked Merkle-session and transcript-fork preflights. Scoped commit searches for "branching program" and "noncommutative" returned no entries; not a comprehensive historical novelty check. No new Core source facts claimed or Core reads needed. No web, other repos, or agents. New path returned 404 at start; head rechecked unchanged before write.

Missing operation: serialized Build(x_W,S) before arbitrary future qualifying ORIGINAL witnesses, then public Open(C,w)=S for all of them, with full-public FALSE/hard-TRUE QPT recovery and accepted native forgery security. S is the same frozen safe cancellation capability. The three independent OR grounds, actual contextual source admission, scope/depth, R225 endpoint issue, malicious setup and network premises remain unchanged.

Mathematical change: move from independently selectable gate labels and additive private coefficients to one ordered NONCOMMUTATIVE product with an explicit occurrence-consistency checksum. Unlike R289, even an arbitrary inconsistent choice of publicly visible rows cannot reach the target through the specified ordered evaluator. The checksum enforces equality, rather than relying on an honest-code trace check after recovery. Use finite permutations with explicit multiplication/inversion, NOT a discrete-log assumption or group-based hardness foundation. Hash is the only proposed cryptographic assumption. Preflight checks whether public inspection and operations outside the evaluator defeat this improvement before any real compiler implementation.

## Candidate

Compile the entire bounded original verifier into deterministic trace constraints, including required public inputs and accepting output. Conjunction of bounded-local constraints admits a Boolean formula with logarithmic depth in trace size (given fixed bounded arity); one can consider the usual width-five permutation branching-program representation of such a formula. No theorem about a specific Core compilation or security is assumed here. A sequence P_i,b of permutations, selected by bit b of trace variable j(i), should give identity on reject and fixed g on accept (g != identity). The attack below is on an explicit four-row instance of this proposed general architecture and does not require implementing the formula compiler.

For each trace variable with r occurrences allocate r-1 checksum bits. Row 1 for that variable contributes b times the all-ones vector; row k>1 contributes b at coordinate k-1. XOR across all selected rows is zero iff all its occurrence bits agree. Use product group G = finite permutation group times the XOR checksum group. Let Q_i,b contain the original permutation and that row's checksum contribution. Build chooses random invertible frames R_0,...,R_m in G and serializes BOTH rows

    M_i,b = R_(i-1)^(-1) Q_i,b R_i.
    T = R_0^(-1) (g,0) R_m.
    Z = S XOR HashExpand("release",ctx,canonical(T),len(S)).

Only M and Z, plus the public verification statement, native binding context and required metadata are intended public; no frames or T. Domain separation and length expansion do not affect the attack. Honest Open computes the full deterministic trace of w, chooses one bit per occurrence consistently, forms product of M rows, and unmasks Z. Telescoping yields T for every accepting trace independent of the witness. On reject, the ordered product cannot be T; on inconsistent choices, the checksum is nonzero. Setup and ordered evaluation are polynomial in branching-program length and checksum size, using finite permutations and bit vectors. No witness needed at Build. This is a concrete reconstruction identity, not an assumption of hidden source evaluation. It is not secure.

## Full-public attack

In a public row table the attacker is not required to multiply exactly one row from each layer in order. Define the publicly computable base prefixes B_(i-1) = product of all zero rows up to i-1, and B = product of all zero rows. The public normalized row difference is

    D_i = B_(i-1) M_i,1 M_i,0^(-1) B_(i-1)^(-1)
        = R_0^(-1) [Q_1,0 ... Q_(i-1),0
                     Q_i,1 Q_i,0^(-1)
                     (Q_1,0 ... Q_(i-1),0)^(-1)] R_0.

This cancels the interior frames. A commutator of two such normalized differences cancels their abelian checksum components regardless of their bits. Multiplying it by B returns to the intended start/end frames.

Explicit globally FALSE source-formula fixture F(x)=x AND NOT x, with four occurrences of the same Boolean variable. Permutation product (using ordinary group multiplication):
    
    P_1,b = u^b
    P_2,b = v^(1-b)
    P_3,b = u^(-b)
    P_4,b = v^(-(1-b))
    g = [u,v] = u v u^(-1) v^(-1).

Take u=(2 3 4) and v=(0 2)(1 3) on five symbols 0..4. Their commutator is a nonidentity five-cycle, so belongs to the intended permutation-program target class. The four weights are binary 111,001,010,100, with bitwise XOR. Every consistent selection has permutation identity; every inconsistent selection has nonzero checksum. Thus there is NO ordered selection yielding target T. Nevertheless baseline product before framing is identity with zero checksum. Normalized D_1 has unframed permutation u, D_2 has unframed permutation v^(-1), each with its checksum. The explicit public word

    T' = [D_1, D_2^(-1)] B

equals T for EVERY choice of invertible frames. Checksum cancellation takes place inside the commutator. Hashing the exact canonical T' unmasks S, even though the relation is false. This is an ordinary classical attack, hence available to QPT, requiring no hash collision/preimage break or native forgery. It is not the R289 ordered label splice, nor a low-degree interpolation: every ordered splice is blocked by the checksum, but public group words outside the ordered evaluation domain are not. This counterexample rules out using this universal architecture with this admissible program; it does not prove that every possible representation of the full source has this exact attack.

## Attempted repair: nonabelian equality coordinates

Replace the abelian checksum by a product of arbitrary finite nonabelian groups, one coordinate per equality check between two occurrences, potentially with fixed intervening factors. Suppose each coordinate is active at exactly its two occurrence rows; other row values are independent of selection in that coordinate. Require both equal assignments 00 and 11 to give the same intended check target. Relative to the all-zero baseline, the two prefix-transported row differences a,b in this coordinate satisfy ab=1: flipping both rows changes the whole product by left multiplication by ab, while equal assignments are required to have identical output. Hence b=a^(-1), so the two differences commute. Other normalized row differences are identity in that coordinate. The subgroup generated by all differences is therefore cyclic in each pairwise coordinate, regardless of how nonabelian the ambient coordinate group is. In a direct product of such pair checks, all differences still commute in the checksum projection, so the same commutator attack survives unchanged. Reject this repair without testing larger groups, longer programs, or random masks.

A globally coupled nonabelian check whose ordered consistent traces all share one target but whose public arbitrary words cannot reach it is not ruled out by that two-active-row argument. However the proof would have to exploit more than pairwise equality; it must specify an efficient group/representation, actual Build/Open, and independent justified hash-only hardness for arbitrary public recovery (not a promise that group words reaching target must come from valid traces). Making multiplication/inversion unavailable while leaving the serialized rows public would itself require a constructed public cryptographic evaluator. No such repair found. Do not infer impossibility of arbitrary hash-only WKEM, or assume the group word problem is independently hard.

## Exact executed finite checker

V8 JavaScript, deterministic framing, no randomness or security sampling. Two preceding V8 selection computations evaluated [u,v] and enumerated the even permutations of five symbols to find the displayed five-cycle commutator. Their outputs respectively were u=[1,2,0,3,4],v=[0,1,3,4,2],g=[3,1,0,2,4] (not five-cycle); and u=[0,1,3,4,2],v=[2,3,0,1,4],g=[2,0,3,4,1]. Main executed code below uses the latter. Identity of target bytes suffices regardless of hash; no hash or native signature was executed.

```js
const I=[0,1,2,3,4],u=[0,1,3,4,2],v=[2,3,0,1,4];
const pm=(a,b)=>b.map(i=>a[i]),pi=a=>I.map(i=>a.indexOf(i));
const e=[I,0],mul=(a,b)=>[pm(a[0],b[0]),a[1]^b[1]],inv=a=>[pi(a[0]),a[1]],eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const prod=xs=>xs.reduce(mul,e),comm=(a,b)=>prod([a,b,inv(a),inv(b)]);
const g=comm([u,0],[v,0]),weights=[7,1,2,4];
const P=[[I,u],[v,I],[I,pi(u)],[pi(v),I]].map((r,i)=>r.map((p,b)=>[p,b?weights[i]:0]));
const R=[[u,5],[v,2],[pm(u,v),7],[pi(u),1],[pm(v,u),3]];
const M=P.map((r,i)=>r.map(p=>prod([inv(R[i]),p,R[i+1]])));
const T=prod([inv(R[0]),g,R[4]]);
const ordered=[];
for(let k=0;k<16;k++){const bits=Array.from({length:4},(_,i)=>(k>>i)&1);const out=prod(bits.map((b,i)=>M[i][b]));if(eq(out,T))ordered.push(bits)}
const base=prod(M.map(r=>r[0]));
const D=i=>{const prefix=prod(M.slice(0,i).map(r=>r[0]));return prod([prefix,M[i][1],inv(M[i][0]),inv(prefix)])};
const recovered=prod([comm(D(0),inv(D(1))),base]);
if(ordered.length!==0||!eq(recovered,T))throw Error("unexpected result");
text({g,orderedTargetMatches:ordered,recovered,T,publicWordEqualsTarget:eq(recovered,T)})
```

Captured output:
```json
{"g":[[2,0,3,4,1],0],"orderedTargetMatches":[],"recovered":[[2,3,0,1,4],6],"T":[[2,3,0,1,4],6],"publicWordEqualsTarget":true}
```

## Handoff

The next construction must prevent arbitrary public algebraic closure, not merely make every honest ordered trace or splice semantically sound. In particular, reject a repeat using reversible group frames with independent two-occurrence equality coordinates. The actual original source-dependent same-capability release and full-public security simulator remain unconstructed. This is a restricted negative regression for one candidate, not a source-consensus claim, a proof of generic impossibility, an independent QPT reduction, or endpoint/malicious setup/network closure. No ordinary PR comment or notification-qualifying result.
