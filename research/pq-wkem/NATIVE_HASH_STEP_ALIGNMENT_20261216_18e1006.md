# Native hash-step alignment as a source-to-capability transport
Date: 2026-12-16. Base: 18e1006b79ca8914a7af3078db81ed967f345544. Research only; rejected candidate, not a construction claim.

## Candidate and changed mathematical premise

Rather than attach independent labels or pads to verifier branches, try sharing the *same concrete hash evaluation* between an original authenticated source-history witness and the missing element of a precommitted native cancellation capability. This would avoid an independence argument about unrelated hash outputs if the byte strings really aligned. It does not change the original evidence predicate R, require the verifier to accept additional witness forms, or ask the destination to execute R.

Start with a deliberately favorable native one-way chain F(v)=SHA256(v) for 32-byte v. This is a model, NOT an assertion about a deployed SLH/SHRINCS implementation. Assume an exact cancellation signature S is created during honest setup and can be reconstructed from a public portion S_pub and one missing 32-byte value v. Let y=F(v). Grant that the verification key and S_pub are correctly generated and bound to the exact cancellation transaction. No security theorem for publishing S_pub is assumed.

For a source double-SHA256 evaluation on an original header m, let u=SHA256(m), d=SHA256(u). If d=y, then u is a preimage of the missing native chain endpoint. Except for a hash collision, u=v. Thus a genuine shared hash evaluation could recover the exact missing bytes, not merely establish a successful verification predicate.

Hypothetical Build: generate and freeze the exact native capability, withhold v, and publish S_pub, y, the statement/context and the normal verification data. Hypothetical Open: extract original authenticated header bytes from a qualifying R-witness, compute their inner and outer digests, and recover v when an outer digest equals y. Check the exact native capability. This is an explicit algorithm, but it is NOT correct for the original relation.

## Exact obstruction to completeness

The necessary condition is

    for every w with R(x,w)=1:
        there exists an actual source hash input m in w with SHA256(SHA256(m)) = y.

The original relation does not impose this equality to an independently chosen native chain endpoint. Authenticated histories can have different future digests. Comparing work, proving an invalid burn, or demonstrating qualified Syscoin inconsistency does not itself establish a fixed preimage equality. Merely admitting an extra nonce search would change the original witness requirement and introduce a separate puzzle.

Choosing y from a known public shared anchor does not help: anyone with the public anchor header computes the corresponding inner digest without presenting the challenge. Choosing y from a secret retained source header instead introduces precisely the source-secret dependency that the original construction must avoid. Choosing y after a new history arrives fails precommitment and the frozen native capability requirement. Selecting a favorable history and showing recovery on that one witness would not establish the required universal quantifier.

Furthermore, native verification of a candidate reconstructed signature does not establish that it came from a qualifying history. If v is obtainable by another route, an adversary need not execute the honest Open check.

## Attempted repair: compression-state alignment

A possible repair would be to arrange the native chain hash's input encoding so an original source evaluation supplies a missing native preimage without needing an independently selected digest to match. Examine the actual input-equality requirement, rather than assume the common name SHA256 gives a shared evaluation.

In the favorable direct-chain model, the outer source hash really is SHA256 of a 32-byte inner digest. Its single padded 64-byte block consists of the digest, byte 0x80, 23 zero bytes, and the big-endian 64-bit bit length 256.

As an example of a domain-separated native chain, take

    F_{p,a}(v) = SHA256(p || a || v)

where p is a 64-byte public prefix, a is a 22-byte address, and v is 32 bytes. This illustrative format is not a claim about a particular Core version or parameter set. The total unpadded length is 118 bytes. The second compression block consists of a || v || 0x80 || 0x00 || BE64(944), processed from the state after p, not the standard initial state. Neither its padded input nor its bit length equals the source's outer SHA256 block. Choosing address bytes cannot repair the fixed message-length difference. In particular a hash implementation sharing the same compression primitive does not make the full calls identical.

Merkle-Damgard length extension, when applicable, extends a hash into an evaluation of a message with its original padding followed by an appended suffix. It neither removes the native prefix/address nor converts an authenticated original source header into a native chain preimage. Even if a redesigned native chain used exactly the favorable direct hash, the fixed-endpoint completeness obstruction above remains.

One could make a verifier absorb the varying source fields and follow the original authenticated history, but that would put the source relation in the destination's verification semantics, which is not the requested native-signature-only cancellation endpoint. One could also accept a different signature chosen after the challenge; that would abandon the precommitted exact capability and require a separate native authorization/security argument. Neither is a repair under the current constraints.

## Result and next requirement

The shared-hash-call route can remove independent-domain reasoning only where actual input equality holds. It does not manufacture the required source-dependent transport. To continue this route, exhibit a setup-computable native commitment and an original-witness-dependent transformation that maps *every* qualifying original witness to the missing preimage, while public setup data and arbitrary nonqualifying source strings do not provide it. That transformation must be justified without treating the original relation's output bit as a cryptographic key.

Rejected before implementing a checker: a single favorable source/header test or a parameter sweep would not repair the missing universal condition. No new source-version claims, native scheme changes, or attack on SHA are made. No positive missing-advance notification is warranted.
