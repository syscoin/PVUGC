# Witness-equivocable commitment transport — 2026-11-29 UTC

Nonqualifying construction/repair attempt; no original-source release or security theorem.

## Selection and provenance

Actual syscoin/PVUGC PR #1: open, draft, unmerged, head repository syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start SHA 19f502386bcab5674a9f25847cbaa339b4e11484. Read head metadata, recent substantive comments through R225, and exact-version SOURCE_SAMPLER_TRANSPORT_PREFLIGHT_20261129.md (blob 61708a06d10a999fe22766240b1f1968e7df7e6d), SOURCE_OR_TRANSCRIPT_PREFLIGHT_20261129.md and SOURCE_PUBLIC_DPF_PREFLIGHT_20261129.md. Rechecked same head and absence of this new path (404). No external literature/web, other repository, agents, tests, native signature generation, or new Core source claims. Static algorithm and algebra review.

Missing operation: construct a target-specific transport of a hidden payload key, using every qualifying ORIGINAL source witness, to a fixed capsule generated before that witness exists. The preceding sampler attempt failed because independent matching, including bucket-conditioned matching, made public resampling effective. Here use a genuinely target-dependent transformation: a witness-equivocable commitment with **different opening randomness**, whose alternate openings lie in the same fixed commitment fiber. This is not a random proposal sampler, a local garbled-label splice, or two proof transcripts with separate commitments. The relevant change is explicit algebraic equivocation of a single target, using a witness-dependent reversible hash permutation. Examine whether it supplies the missing *hidden-key* transport rather than merely alternate opening transport. Keep the full ORIGINAL predicate V(x,w), all three OR grounds, actual claim relevance, depth/window and authentic source checks. No common source secret or retained authority is introduced.

## 1. Concrete hash-only target commitment

Let x be the complete bound original statement and native/capsule context. Define an opening mode a=0 with no witness, and a=1 with a canonically encoded w such that V(x,w)=1. Define P_0 as the identity on 2l-bit seeds, and P_w as a four-round Feistel permutation on 2l-bit seeds for mode 1. For a round on l-bit halves,

    (L,R) -> (R, L XOR Trunc_l H("round",x,w,j,R)).

Its inverse is explicit: from (L',R') recover (R' XOR Trunc_l H("round",x,w,j,L'),L'). Round count is immaterial to the identities; no PRP security is assumed for the public, known-w permutation. The domains have canonical tuple encodings. Pick a nonzero public l-bit string D as a commitment displacement. Let H_c be a domain-separated l-bit hash. Define an opening of bit m in mode a with randomness t to have target

    Y = H_c(x,P_a^{-1}(t)) XOR ((m XOR a) * D),

where P_a is P_0 or P_w as appropriate. An opening verifies the mode and the full original relation for mode 1 and verifies the exact hash equality. The hash equality, not just the external verifier, changes with the mode. In the no-witness mode, a change in m requires a shifted hash collision between seeds (or a forbidden mode-1 witness); no concrete SHA or QROM binding theorem is being claimed here.

There is a deterministic polynomial algorithm for target-specific equivocation. Given any cover opening (a=0,m=b,t=s) to target Y, and ANY qualifying original w, return

    a'=1, m'=1 XOR b, t'=P_w(s).

Indeed H_c(x,P_w^{-1}(P_w(s)))=H_c(x,s) and m' XOR a'=b. The target is identical. Different witnesses generally yield different t'. This works without a known future witness at Build, without a common source preimage, and without matching or searching independently generated sampler outputs. This is an actual opening-transport operation for a supplied *known* cover opening. It is not the required payload-release operation. We explicitly examine two complete attempts at the latter.

## 2. Build/Open attempt with public cover opening

Let sigma be the exact safe cancellation capability. Build samples a uniform 2l-bit s, sets the cover bit b=0, and publishes

    Y = H_c(x,s)
    K = H_k("payload",x,Y,s)
    E = sigma XOR ExpandHash("wrap",x,Y,K,len(sigma))
    C = (x,D,Y,s,E).

Open on w first computes and verifies the target-dependent alternate opening (1,1,t'=P_w(s),w), then normalizes it to s'=P_w^{-1}(t') and computes K and the exact sigma. Thus every qualifying original witness has a correct polynomial Open and distinct opening representations. The closest sampler collision attack does not apply as written: no independent proposal distribution exists here.

However the entire capsule already gives s to an unauthorized adversary. It computes K and unwraps E exactly, on FALSE as well as hard-TRUE instances. It does not need to produce an accepted alternate opening. The precise problem is the common invariant of the two opening modes is public on the initial cover opening. The legal alternate opening condition is genuinely source-dependent, but the payload recovery is not cryptographically contingent on it. No honest-code V check, native verifier, signature hash commitment or proof that an alternate opening exists removes this straight-line attack. This is not a break of the hash or native signature.

One might instead define K as a function of the transformed seed t'. This fails as a specified Build algorithm because Build has no future w or t'. Any proposed function J(x,Y,t',w) must satisfy, for ALL qualifying original w,

    J(x,Y,P_w(s),w) = K_build(x,Y,s;private setup coins).

For the exhibited P_w, the obvious common normalization is s, already public. An arbitrary new J with this equality, hidden from the full view but known to Build, is precisely the unconstructed source-dependent common-key correlation. No Feistel security property supplies this equality; the permutations here are deliberately invertible given the original witness. Do not infer that every possible J is insecure; only the explicit normalization-based implementation is attacked.

## 3. Repair by withholding the cover opening

Make one mathematical change: omit s from C, so the obvious common normalization is no longer public. Build is unchanged otherwise. Open now receives the actual target Y and original w, not a seed that can be independently resampled. To produce a valid alternate opening (mode 1, m'=1, t') to this particular target it must satisfy

    H_c(x,P_w^{-1}(t')) = Y.

Given any such t', the algorithm P_w^{-1}(t') yields an ordinary preimage of Y under H_c(x,·). Conversely any such preimage s* yields the alternate opening P_w(s*). These transformations are deterministic PPT and preserve the SAME fixed target Y; they require no hash programming or adversary representation. Hence this concrete repair makes target-dependent alternate opening exactly equivalent to ordinary preimage inversion with the available original w as auxiliary input. The source witness was fixed independently of the freshly chosen s in the diagnostic: it gives no inversion information about the new hash target. Even perfect knowledge of the entire original source verifier and all its authentic inputs is not a method for producing this preimage. Under the ordinary auxiliary-input preimage assumption in that independence model the repaired Open cannot reliably produce such an opening. This is a conditional correctness obstruction, not a security theorem about arbitrary source-dependent auxiliary inputs.

Moreover merely finding some preimage is not necessarily enough for exact payload recovery, because K depends on the actual Build seed, and collision fibers may have multiple seeds. The desired Open must recover the actual seed or an independently constructed shared key projection across the entire fiber. Native verification of trial outputs does not create a polynomial algorithm for either task.

The explicit Feistel-based transport is thus unable to bridge from known to hidden openings. Changing its round count, width, hash family or bit displacement cannot repair the two exhibited failures: the public-cover attack uses the published seed, and the hidden-cover equivalence uses only the exact inverse identity. The target is an ordinary fresh hash, not a qualifying original source certificate; treating inversion of it as the bridge witness would change the required relation.

## 4. Joint simulator and next constructive requirement

The public-cover distribution cannot be simulated as hiding sigma while preserving the publicly computable exact decryption relation. The hidden-cover distribution removes that attack, but has no complete every-witness Open; a simulator that simply gives an opener the hidden cover seed changes the experiment. No claim of a generic impossibility of commitments, equivocal commitments, hash-only WE, or original-source-specific release follows. Nor does ordinary commitment binding or hiding address same-message accepted native forgery, auxiliary correlated setup and related capsules.

A genuinely different continuation of this specific route would need a commitment generator whose fixed target admits an efficient alternate opening *from target and original evidence alone*, without revealing the Build opening or reducing alternate-opening generation to inversion of an independently sampled hash. The alternate opening must carry the SAME Build-known hidden-key projection for every original witness, and the entire public joint distribution must admit an independently justified QPT argument. Providing a witness-equivocation trapdoor that requires an initial known opening is not that operation. Avoid repeating this known-opening normalization or its hidden-cover preimage-equivalent variant.

No endpoint changes: R225 slot-global veto versus native activation binding still must be chosen explicitly, R316 is coverage-only, and malicious setup/capsule validation, ordinary native cancellation and all three original evidence grounds remain unresolved in this carrier. No qualifying notification or ordinary PR comment.
