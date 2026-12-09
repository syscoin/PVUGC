# Public-key size, P2MR and the Yukon security target

## Correction

The research task must not silently turn “same security as the current SLH-DSA-128 path” into a requirement for literal 2^128 quantum-query work. SLH-DSA-128 is NIST Category 1, defined relative to AES-128 attack resources. The unchanged Yukon contest contract remains the qualification target; deployment security requires its own assessment.

The earlier task wording that assumed a separate “Syscoin stricter 128-bit quantum goal” was not justified by this task's request. It has been corrected without changing the hourly schedule, the sub-2,500-byte objective, or the security-repair priority.

## Four different objects

| Object | Size |
|---|---:|
| SLH-DSA-128 public root | 16 bytes |
| SLH-DSA-128 public seed | 16 bytes |
| Complete SLH-DSA-128 verification key, seed plus root | 32 bytes |
| Yukon entire public-key input | 16 bytes |
| Syscoin P2MR script-tree commitment | 32 bytes |

FIPS 205 describes PK.seed as providing domain separation between key pairs. It is public; its length cannot simply be added to the root length as additional secret search strength.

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

A hidden leaf/key can prevent pre-exposure work that requires knowing the public verification key. The commitment also authenticates which key the leaf authorizes.

After that key is exposed, verification still depends on the signature scheme's security for the exposed key. A forgery under that same key would satisfy the existing outer key commitment. A longer outer commitment does not automatically widen internal hash outputs or establish a stronger signature-security theorem.

Public-key length alone does not determine the full security level. In particular, neither the concatenated seed/root size nor the P2MR output length proves literal 128-bit quantum security. NIST Category 1 includes a quantum resource comparison, not a promise of 2^128 quantum queries; a bare Grover exponent also omits circuit cost and serial depth.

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
- [Draft SHRINCS public-key type](https://github.com/syscoin/syscoin/blob/c6ce4a163b8e5631f80709c2001833a25c4bd4ff/src/crypto/shrincs_dev.h).

This note records source inspection and security-model clarification. No cryptographic experiments or new security proof were performed for this clarification.
