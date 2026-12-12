# Public-key size, P2MR and the Yukon security target

## Correction

The user's intended at-rest claim is valid: an unopened, fixed 256-bit commitment with adequate hidden entropy has a nominal 2^128 generic quantum preimage-search benchmark. The earlier explanation focused too narrowly on exposed signature keys. Calling PK.seed public does not mean it is already disclosed while the complete key remains hidden behind P2MR.

Keep three assessments distinct: the unchanged Yukon classical qualification contract; the user's intended approximately 128-bit generic quantum search resistance of hidden Syscoin commitments; and signature/proof security during and after disclosure. SLH-DSA-128 is NIST Category 1, referenced to AES-128 attack resources, and is not by itself a theorem of literal 2^128 quantum-query security. That fact does not negate the separate hidden-commitment barrier.

## Four different objects

| Object | Size |
|---|---:|
| SLH-DSA-128 public root | 16 bytes |
| SLH-DSA-128 public seed | 16 bytes |
| Complete SLH-DSA-128 verification key, seed plus root | 32 bytes |
| Yukon entire public-key input | 16 bytes |
| Syscoin P2MR script-tree commitment | 32 bytes |

FIPS 205 describes PK.seed as providing domain separation between key pairs. Once disclosed, it is not additional secret signing entropy. Before opening, however, P2MR can hide it together with PK.root. The role name "public seed" does not establish prior disclosure, and the entropy and commitment must be analyzed for that phase.

## Current Syscoin code

Source inspected: Syscoin Core PR #609 at `c6ce4a163b8e5631f80709c2001833a25c4bd4ff`.

- `src/crypto/slhdsa/slhdsa.h` selects SLH-DSA-SHAKE-128s and PUBLIC_KEY_SIZE=32.
- `src/script/p2mr.cpp::KeyCommitment` hashes the complete public key, network genesis and a role-specific tagged-hash domain to a 256-bit commitment.
- `SpendLeaf` includes that key commitment; `SpendRoot` commits the leaf in the script tree.
- `SignSpend` supplies the signature, full public key, leaf and control data in the witness.
- `AuthenticateSpendOpening` checks the full public-key size and recomputes the commitment.

Thus the public seed is bound by P2MR together with the public root. The output is not merely a bare 16-byte root. The seed meant here is PK.seed, not the private signing seed.

The separate draft SHRINCS payment implementation has a 48-byte public key: public seed, stateless root and stateful root. Its P2MR path commits the complete key too. This is a separate profile from FIPS SLH-DSA.

## What the commitment changes

For a fixed honest commitment C = H256(context || opening), with sufficient hidden entropy and idealized hash behavior, generic quantum target search is approximately 2^128 candidate evaluations. This is a fixed-target preimage statement, not the complexity of finding an arbitrary colliding pair. It is not an end-to-end security proof or a guarantee excluding structure, leakage, multi-target effects, or other authorization paths.

The Core payment path supports the necessary entropy premise: EnsurePQPaymentSeed generates 32 bytes using GetStrongRandBytes. PQPaymentChildSeed derives the complete 48-byte SLH key-generation input through HMAC-SHA512(master, domain || genesis || branch || index)[0:48]. PK.seed is derived privately with the other key material; it is not a known global constant. The derived 48-byte buffer does not create more than the master’s 256 bits of entropy.

An ordinary P2MR spend explicitly reveals the full public key in its witness. After that opening is visible, a same-key signature forgery need not invert the outer commitment. Fresh successor outputs can retain hidden-key protection, while reusing a key across live outputs exposes those outputs when one is spent. Fresh wallet key issuance should not be described as a consensus ban on address reuse.

## zkSYS blinded commitment and rotation

Source checked: syscoin/zksync-os-server PR #429 at `38dcd78c1b9c6a8374f1b55ed74c214581a73295`, and syscoin/zksync-os PR #18 at `2b7a82e741f85c31ea46587174d046cddf0b326c`. These observations concern the development path, not a claim of public-network deployment.

PaliFrameAccount.yul verifies the full 32-byte owner commitment:

`C_r = SHA256(tag || tag || chainid32 || rotation8 || blind32 || PK48)`

The native claim key `SHA256(PK48)` is a separate intermediate identifier. The current owner commitment explicitly includes chain, rotation, blind and full public key. Do not silently substitute the richer design document’s proposed field list for the exact code.

The VERIFY authorization contains the old 32-byte blind, old 48-byte public key and signed 32-byte successor commitment. The PROOF witness also contains the public key and signature. Thus the old opening is visible to the transaction recipient/sequencer; FrameEnvelope serialization and ordinary raw-transaction RPC methods can expose it to permitted readers. ZK settlement alone does not establish end-to-end witness privacy. This does not show that every raw transaction is included in PoDA or that every live RPC enables these methods.

The account requires an isolated rollover frame installing the signed successor before the application action. The reference execution documentation reports that both a normal action and a reverting application action retain the signed successor. Once that transition is accepted, the consumed old opening does not authorize the newly committed state.

With a fresh independently derived successor key and fresh unpredictable 32-byte blind, the next live opening remains hidden. Merely changing the commitment is not proof of independent key/blind generation; that is a wallet requirement. A still-secret blind can also retain an opening-search barrier if the public key alone is disclosed elsewhere. The ordinary spend described above reveals both.

Therefore the intended lifecycle is: hidden current commitment; current opening exposed while authorization is pending; fresh hidden successor after acceptance. The installed full 256-bit commitment must be assessed separately from the acknowledged 160-bit counterfactual address phase. The proof system's quantum security, alternative account policies, transaction binding and exposure-window security require their own assessment.

## What differs in Yukon

The challenge fixes the complete public-key input at 16 bytes and provides verify with message, public key and signature. Adding a separately trusted public seed outside that interface changes the deployment profile. Data placed in the signature must be included in its complete byte count and authenticated by the scheme.

The official certificate covers classical, single-user strong unforgeability in a shared random-oracle model. It explicitly does not prove quantum, multi-user or concrete-hash security. This absence of a quantum certificate is not itself proof that every compliant design is quantum-broken.

A Syscoin deployment variant may bind a fuller verification key through P2MR, but needs its own accounting and security argument. Do not reject a useful construction merely because it uses 16-byte roots, and do not assume a classical-only certificate matches the entire SLH-DSA security claim.

## Consequence for the 2,490-byte repair

Its reported two-disclosure coverage problem occurs under the same signing key. A fixed per-key public seed is shared by both disclosures; merely committing that seed or wrapping the same key in P2MR does not create independent route diversity for each disclosure.

Continue to repair the actual few-time construction and prove the required bounds. Preserve the distinction between the conditional model contribution, whole-game security, contest qualification and deployment claims.

## Primary sources

- [NIST FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), public-key structure and parameter/security categories.
- [NIST security evaluation criteria](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-%28Evaluation-Criteria%29), Category 1 and quantum resource treatment.
- [Yukon rules](https://github.com/Layr-Labs/shrincs.golf/blob/master/RULES.md), fixed inputs and scope.
- [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), script-tree commitments and exposure model.
- [SLH constants](https://github.com/syscoin/syscoin/blob/c6ce4a163b8e5631f80709c2001833a25c4bd4ff/src/crypto/slhdsa/slhdsa.h).
- [Syscoin P2MR implementation](https://github.com/syscoin/syscoin/blob/c6ce4a163b8e5631f80709c2001833a25c4bd4ff/src/script/p2mr.cpp).
- [Core payment master and derivation](https://github.com/syscoin/syscoin/blob/c6ce4a163b8e5631f80709c2001833a25c4bd4ff/src/wallet/wallet.cpp).
- [Current zkSYS owner commitment and rollover](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/contracts/yul/pali/PaliFrameAccount.yul).
- [Reference normal/reverting-action rotation evidence](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/contracts/test/eels/README.md).
- [Frame serialization](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/lib/types/src/transaction/frame.rs).
- [Raw-transaction RPC](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/lib/rpc/src/eth_impl.rs).
- [Native SHRINCS claim verifier](https://github.com/syscoin/zksync-os/blob/2b7a82e741f85c31ea46587174d046cddf0b326c/system_hooks/src/call_hooks/dev_shrincs_claim.rs).
- [NIST hash-function security properties](https://csrc.nist.gov/Projects/Hash-Functions).
- [RFC 9958, quantum search and hash preimages](https://www.rfc-editor.org/rfc/rfc9958.html).
- [Draft SHRINCS public-key type](https://github.com/syscoin/syscoin/blob/c6ce4a163b8e5631f80709c2001833a25c4bd4ff/src/crypto/shrincs_dev.h).

This note records source inspection and security-model clarification. No cryptographic experiments or new security proof were performed for this clarification.
