# Lazy full-prefix delta transport for ORIGINAL release
2026-12-17 — analytical construction/repair preflight; not a qualifying advance.

## Continuity and candidate selection

Actual PVUGC #1 start 5c4dc6294e48caaaf3beef53b7f3f228514f58ef, research/pq-wkem-validation-20260918, open/draft/unmerged. Read PR metadata, substantive discussion through R225, and latest exact-version CDS_PUBLIC_DELEGATION_20261217_7960a08.md (blob 80858f94e53633006fdd1c3218fb8318689bfd89). That note's explicit true/false prefix cover requires setup to solve original witness search. Do not repeat its static-cover construction. No new Core source claim; no altered original relation.

Missing operation addressed here: generate a mask correction at an accepting ORIGINAL transcript from a compact serialized continuation, while the initial mask remains hidden even with full access to every prefix continuation. Mathematical change: replace explicit accepting-prefix enumeration by on-demand generation of **prefix-indexed edge differences**, carrying a masked capability along the path. Unlike reusable wire labels, every prefix has its own domain and no local labels are meant to be combined between unrelated states; unlike an explicit cover, the generator need not decide whether any partial assignment has a satisfying completion. No assumption that a valid certificate has a unique encoding or a common hash preimage. This is a different repair of the latest whole-witness CDS construction, not a different coefficient basis or a larger test fixture.

## 1. Exact target distribution

Let c bind the original context, x the entire unchanged source statement, R(x,w) the full deterministic original verifier for a bounded canonical n-bit encoding, including a branch discriminator, and S the fixed L-bit native cancellation signature. Malformed witness encodings reject. The following uses no assumed source entropy or secret source coins. All masks sampled independently of S and (x,c,VK,M) and auxiliary data, except for the stated relations. Let p range over all binary prefixes, including the empty root r. Pick P(p) independently uniformly in {0,1}^L except that P(w)=0 for every accepting length-n w. Define

    B = S XOR P(r)
    D(p,b) = P(p) XOR P(pb).

Build publishes B and the complete edge table D. Open(w) follows the edges and returns

    B XOR XOR_{i=1..n} D(w[0:i-1],w[i]) = S XOR P(w).

Thus every qualifying original certificate gives exactly S. An invalid leaf yields a masked value, not necessarily a native rejection. A native checking step is not a substitute for security.

For a false instance all node masks are independent uniform. On this finite rooted tree the linear transform from node masks to (B, edge differences) is bijective for each fixed S: recover P(r)=B XOR S, then propagate P(pb)=P(p) XOR D(p,b). Therefore the entire public (B,D) is uniform independently of S, even when evaluated adaptively or in coherent superposition. This is a conditional exact equality of distributions, not an efficient simulator for an exponential-size table and not a claim that native verification data hides S. With multiple independently sampled tables the equality holds jointly conditional on fixed messages and checking data; correlated masks or secret-dependent setup transcripts require another argument. On true instances the full table fixes the appropriate accepting-leaf constraints; this does not prove extractability from arbitrary recovery. This baseline is exponential and deliberately not implemented.

## 2. First lazy repair: generate edge differences, rather than node masks

Sample a public seed j and define E(p,b)=Expand(j,c,p,b), where Expand is a deterministic domain-separated hash expansion to L bits. Define A(p)=XOR of E on the unique root-to-p path, A(r)=0. Sample independent uniform root pad K. The formal node potential is P(p)=K XOR A(p), root capsule B=S XOR K. An ordinary, publicly evaluable serialized continuation can now transport B along all proper prefixes without learning K:

    Y(r)=B
    Y(pb)=Y(p) XOR E(p,b)
    Y(p)=S XOR K XOR A(p).

Neither a seed-cover generator nor a state-secret evaluator is needed for this part. With no terminal correction, even the full public hash seed, B, and all these evaluations admit an exact efficient simulator conditional on the public context and checking data: sample j and uniform B. This equality is not a secret PRF argument, because j is public. It also holds on true instances, and consequently does not supply the required useful release.

For an accepting w the terminal correction must instead be

    T(w) = K XOR A(w), so Y(w) XOR T(w) = S.

A proper-prefix generator cannot derive T merely from the public seed. A separate terminal edge could incorporate it; that requires a public serialized evaluator to compute T for every accepted ORIGINAL transcript. Since A is publicly computable, T(w) gives K on those inputs. Thus the remaining operation is not ordinary local hash generation but original-dependent disclosure of K.

## 3. Attempted repair: recursive symmetric encapsulation with prefix-bound state

Try moving the correction into a lazy recursive child generator rather than storing it at an accepting leaf. A node record contains public prefix p, transported masked value Y(p), and a seed r_p for creating its two child records. Use distinct domains for child seeds, edge encryption keys, and authenticity tags; for instance r_pb=H(seed-domain,c,p,b,r_p). A child record can be authenticated and symmetrically encrypted under a key derived from r_p and b, or under a locally solvable finite-query puzzle. Assume even ideal correctness and authenticity of the record encryption.

The issue is which data is present at the root and in the plaintext of each opened child:

* If the seed or opened root state contains a method to compute K independently of a qualifying ORIGINAL certificate, the public reader can compute K before receiving evidence. Publishing ordinary executable code with K embedded in its plaintext constants is not concealment.
* If records carry only r_p and Y(p), their correct generation from the visible parent is possible but produces the same invariant as Section 2, with no K-dependent terminal correction. Child randomness does not remove the invariant. Encrypting that child's record under a publicly derivable key changes neither the invariant nor the information available to the reader.
* Try carrying K split as U XOR V, and using a public prefix mask L(p) to re-randomize the shares as U XOR L(p), V XOR L(p). If both transformed shares are in the opened state then their XOR is K. If one share remains inaccessible, updating the visible share and carrying a commitment/ciphertext for the other does not supply the missing transition that releases the hidden share upon R(x,w)=1. The accepting record needs that transition, or a separately prebuilt secret-bearing accepting record. A hash commitment allows checking the opening after it is known, not evaluating the opening. This is not a proof about all nonlinear secret-sharing schemes, only a check of this concrete attempted repair.
* A finite-query puzzle for each child can delay accessing an already constructed record. It does not create the missing accepting record. For explicitly stored polynomially many locally solvable puzzles with known polynomial-time solvers, composing those solvers costs polynomial time; a fixed polynomial work gap is not security against arbitrary QPT. A lazy graph can have exponentially many branches, so this observation does NOT imply every lazy graph is polynomially searchable. The obstacle for this proposed lazy graph is constructing secret-bearing descendants from the visible state without a source-gated secret generator. Merely making the local puzzle parameter larger leaves that equation unchanged.

Prefix binding and authenticated encryption address replacement of a *known* node record; they do not establish the secret-generation property of a not-yet-built node. The attack in this preflight is not the old splicing of labels from two witness paths. The changed representation avoids that specific local-label interface but stalls before constructing the final source-dependent correction. If a subsequent variant adds independently exposed wire corrections, it must again handle R289/R303.

A natural next attempt is to arrange for the terminal condition P(w)=0 through a nonlinear source-specific transport invariant, rather than having a literal secret-dependent terminal write. It must exhibit a concrete prefix state transition and a relation-preserving initial state sampler, and show that any public evaluation that reaches the release state implies an actual qualifying ORIGINAL certificate (or independent hash/native break), not merely that honest evaluation follows a valid transcript. The serialized initial state and transition code must be jointly simulatable with arbitrary auxiliary data under the intended assumptions. No unexplained encrypted state, ideal hidden evaluator, or independently generated proof token may be used as that transition. This is the next missing equation, not an independent assumption.

## 4. Scope and provenance

No implementation or toy checker was appropriate after the lazy generator stalled at the terminal secret write; no tests or agents were run. The equations above are direct algebra on a specified candidate, not a new impossibility theorem for the original problem. A mandatory fresh public lookup was performed, but no external result is used as a foundation or as evidence for the derivation. No source-consensus reinspection was necessary because no source claim changed. The full original three OR grounds, native fixed capability, R225 endpoint scope choice, R316 maturity correction, malicious setup, auxiliary and sibling-capsule requirements, finite network assumptions and QPT extraction obligation remain unchanged. No full-public hard-TRUE or native-forgery theorem, practical Build/Open pair, or malicious setup was obtained. Preserve as a nonqualifying research note only; no ordinary PR comment.
