# zkSYS signature choice: frames, rotation, wallets and work

> **Follow-up:** The [Pali #1647 and V33 SHA review](pali1647-and-v33-sha-review-20261209.md) supersedes this note's current-wallet policy and performance discussion for the newer #1646/#1647 branch. The original PR #1637 source pins and arithmetic below remain a historical baseline; current native frame slots are tracked per key, and the WASM now reuses its public-seed SHA prefix.

Reviewed 2026-12-09 (America/Vancouver). This is a source and arithmetic comparison of development revisions, not a production rollout, executed cryptographic benchmark or new security proof.

## Recommendation

Keep Ethereum-compatible frame semantics and the current SHRINCS hybrid as the working zkSYS baseline. Retain a verifier boundary that can also support the canonical upstream leanSPHINCS profile once that profile, its proof, and its wallet support are qualified. Actual support in a widely used wallet is a substantial benefit; changing the primitive before that support exists does not deliver the benefit by itself.

Do not replace the current signer with the low-query 32/64/256 research candidates on the basis of their size calculations. Those remain a separate, incompletely qualified deployment study. The original Yukon research contract remains unchanged.

## Source pins

| Component | Revision / source |
| --- | --- |
| Pali development wallet, PR 1637 | [7729da0e20db1a70fe9a11f2881d6376b4d1e990](https://github.com/syscoin/pali-wallet/pull/1637) |
| Pali retained signer and rotation policy | [privateFreshWorker.ts](https://github.com/syscoin/pali-wallet/blob/7729da0e20db1a70fe9a11f2881d6376b4d1e990/source/wallet/privateFreshWorker.ts) |
| Pali Rust wrapper | [signer.rs](https://github.com/syscoin/pali-wallet/blob/7729da0e20db1a70fe9a11f2881d6376b4d1e990/scripts/shrincs-dev/signer.rs) |
| Rust SHRINCS hash implementation | [AppliedPQC/shrincs-rs 0ba917d9f0a9989d033d9fc2a31b97de9e1de35f](https://github.com/AppliedPQC/shrincs-rs/blob/0ba917d9f0a9989d033d9fc2a31b97de9e1de35f/src/hash.rs), with Pali's grind-padding patch |
| SHRINCS specification / cost model | [bb0ed46019c936b6e8cecf79eb11321330a3daac](https://github.com/SHRINCS/shrincs-bip/blob/bb0ed46019c936b6e8cecf79eb11321330a3daac/SHRINCS.md), [stateful_params.py](https://github.com/SHRINCS/shrincs-bip/blob/bb0ed46019c936b6e8cecf79eb11321330a3daac/impl/meta/stateful_params.py) |
| zkSYS server development PR 437 | [706592b1027aaa3fd2d05746b0f66f3de130ecb7](https://github.com/syscoin/zksync-os-server/pull/437) |
| Account commitment / opening | [PaliFrameAccount.yul](https://github.com/syscoin/zksync-os-server/blob/706592b1027aaa3fd2d05746b0f66f3de130ecb7/contracts/yul/pali/PaliFrameAccount.yul) |
| Ethereum reference execution fixture | [README](https://github.com/syscoin/zksync-os-server/blob/706592b1027aaa3fd2d05746b0f66f3de130ecb7/contracts/test/eels/README.md), [run.py](https://github.com/syscoin/zksync-os-server/blob/706592b1027aaa3fd2d05746b0f66f3de130ecb7/contracts/test/eels/run.py) |
| New leanSPHINCS, leanVM PR 1076 | [751354deb12091a1e27628498f81e16cba4af4f7](https://github.com/leanEthereum/leanVM/pull/1076), [specification](https://github.com/leanEthereum/leanVM/blob/751354deb12091a1e27628498f81e16cba4af4f7/doc/lean_sphincs/main.tex), [constants](https://github.com/leanEthereum/leanVM/blob/751354deb12091a1e27628498f81e16cba4af4f7/crates/lean_sphincs/src/lib.rs) |
| Frame proposal | [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141), live draft reviewed on the date above |
| Wallet integration evidence | [MetaMask custom EVM accounts](https://docs.metamask.com/snaps/features/custom-evm-accounts/), [Smart Accounts Kit signer documentation](https://docs.metamask.com/smart-accounts-kit/guides/smart-accounts/signers/) |

The lean specification and constants at this head have the same blob contents as the earlier 2ab72b99 comparison. The pinned server and wallet work are development PRs. PR descriptions report their qualification results; this review did not rerun the reference VM or browser custody suite.

## Same frames do not require the same signature primitive

EIP-8141 identifies the proof verifier separately from the frame envelope. It explicitly permits a new signature scheme through a contract verifier or a new protocol verifier without changing that envelope. zkSYS's current development work already exercises Pali frames in the Ethereum Bogota reference VM with its SHRINCS verifier, 0x0102.

That is useful evidence for common encoding and execution semantics. It does not mean an unmodified Ethereum network already recognizes zkSYS's additional native verifier. Interoperability includes the registered verifier, signed digest, key binding, wallet account policy, RPC behavior and receipts as well as frame bytes.

leanSPHINCS can align that verifier and its signer library with upstream Ethereum work. However:

* Current EIP-8141 describes the older 7,740-byte, 32-byte-public-key/message profile.
* The new 144-bit-node draft is 9,930 bytes, with 36-byte public keys and messages.
* The new draft is therefore not a drop-in implementation of the current EIP's older native leanSPHINCS verifier. A future agreed binding or changed verifier definition is needed. A verifier may hash a key into a 32-byte claim, so this does not inherently require a different outer envelope.
* Our hidden-commitment rotation policy remains an account/wallet integration task with either primitive.

The official MetaMask documentation checked here documents Keyring account Snaps and custom smart-account signers. It did not establish native EIP-8141 plus leanSPHINCS support in the stock wallet. The custom EVM account page currently says new allowlisting requests are not accepted. Do not promise immediate production Snap distribution or that a generic custom-signer API already implements this PQ account.

Ordinary EVM calls, ABI encoding, contract interfaces and logs can remain familiar through a compatible provider. An application that expects ECDSA key recovery from every signature needs separate account-signature support.

## What rotation does for security

For a single initialized account with a full, properly domain-separated 256-bit commitment, a high-entropy hidden opening and no prior disclosure, the generic fixed-target commitment-opening problem has approximately 256-bit classical preimage work and 128-bit idealized quantum search work. This statement concerns that problem; it is not a whole-account security theorem.

In the current account, verifyOwner requires 112 bytes of VERIFY data. The first 80 contain the 32-byte blind and the 48-byte combined SHRINCS public key; the remaining 32 bind the successor commitment. The account hashes the opening into its stored commitment and checks a claim for the same key and transaction digest. Consequently the party receiving a submitted transaction sees the opening. The rule that VERIFY cannot inspect PROOF calldata does not hide the key from the receiving node or prover.

| Phase | Relevant protection |
| --- | --- |
| Unopened, initialized current commitment | Hidden commitment's fixed-target preimage protection, under the assumptions above |
| Submitted or abandoned authorization while the old key remains live | The opening has been disclosed; signature strength, message binding and account/proof correctness matter |
| Successfully retired old authority with a fresh unopened successor | Hidden commitment protection applies to the successor |
| Rejected transaction or reorganization restoring old authority | Do not assume the prior disclosure disappeared |

The account's isolated rollover before application execution helps retain the successor even if the application frame reverts. It does not guarantee every disclosed authorization promptly retires.

Thus rotation does not turn the new leanSPHINCS signature into a 256-bit-classical signature. The new document states a 143-bit classical strong-unforgeability bound in its random-permutation model, for roughly a 2^30 signing lifetime. Its approximately 72-bit quantum claim is explicitly a target without a proved quantum bound. It also identifies a mismatch between the formal model's layout/secret derivation and the new implementation, while PR 1076 remains draft/unmerged and its formal port is unfinished.

Likewise, current SHRINCS targets a different exposed-signature security level. The 256-bit hidden commitment should not be used to claim that differing exposed-signature strengths are identical.

There is a further composition boundary for any migration: the new lean signer accepts 36-byte messages, but the current frame signing digest is 32 bytes. Expanding that digest does not add entropy or strengthen its collision resistance. The complete transaction-to-signature security statement needs the upstream message binding, not only the primitive theorem.

## Current implementation policy

The current fresh worker initializes shape 0, depth 8: unbalanced XMSS. This tree has nine leaves; it is not the balanced depth-8 tree with 256 leaves. Its first three leaf depths produce 548-, 564- and 580-byte signatures. The balanced depth-8 alternative produces 660-byte signatures.

The worker has a global three-reservation fast-path budget and forces portable signing for rotation indices above two. Therefore these sizes describe successive reservations within a retained per-key signer, not an automatically replenished three-use allowance on every successor. A new successor normally starts with the first short leaf while the worker-wide budget remains. Canceled/replaced reservations consume their slot. Restored/portable or exhausted paths use the 5,777-byte stateless format.

On-chain rotation alone cannot establish that an XMSS leaf was never used on an abandoned message. The existing reservation and fallback policy still matters. Keeping the current hybrid means retaining this policy.

The combined SHRINCS public key is 48 bytes. All signature sizes below exclude the public key, blind, frame fields, account calldata and transaction framing.

## Construction-level work comparison

C denotes SHA-256 compressions under the optimized SHRINCS model, which amortizes reusable hash prefixes. K denotes Keccak-f[1600] permutations in the new leanSPHINCS document. They are different units. Signing entries are expected work, not worst-case limits or milliseconds.

| Path | Signature bytes | Signing | Verification | Complete successor key generation |
| --- | ---: | ---: | ---: | ---: |
| Current SHRINCS first short reservation | 548 | 4,520 C | 255 C | 297,048 C |
| Current SHRINCS second short reservation | 564 | 4,519 C | 256 C | 297,048 C |
| Current SHRINCS third short reservation | 580 | 4,518 C | 257 C | 297,048 C |
| Current SHRINCS stateless fallback | 5,777 | 1,707,229 C | 1,578 C mean; 2,792 C worst | 297,048 C |
| New 144-bit-node leanSPHINCS draft | 9,930 | approximately 473,000 K | 596 K | 242,688 K |

The stateful model gives 521 C for one WOTS public key. Its nine-leaf tree costs 9*521+8 = 4,697 C. Adding the stateless root's 292,351 C gives 297,048 C for a complete hybrid successor. Counting only 292,351 C undercounts the current combined key.

A cached authentication path could reduce direct short-signature work to approximately 345 modeled C, but that cache is not present in the pinned Rust signer. The current first-leaf signer recomputes eight sibling leaves and seven internal nodes.

| Signature plus one new successor key | Construction-level work |
| --- | ---: |
| SHRINCS first short path | 301,568 C |
| SHRINCS stateless fallback | 2,004,277 C |
| New leanSPHINCS | approximately 716,000 K |

Within the same SHA model, direct short signing is about 378 times less work than fallback signing; including the successor reduces the comparison to about 6.65 times. Neither ratio is a device timing measurement.

The new lean signature is about 18.1 times the first short SHRINCS signature and 1.72 times its stateless signature. Different security targets and signing lifetimes make this a deployment tradeoff, not a matched-security contest.

## Literal SHA blocks in the current Rust implementation

The pinned Rust hash layer constructs a fresh SHA-256 object for each call. It rehashes the public-seed prefix instead of reusing its midstate. The current 32-byte zkSYS digest with empty context also has the scheme's message framing and cross-binding roots.

Source-derived full-input block accounting, not an instrumented run:

| Operation | Current full-prefix SHA accounting |
| --- | ---: |
| Complete hybrid key generation | 589,416 C |
| First / second / third short signing, expected | approximately 8,970 / 8,968 / 8,966 C |
| First / second / third short verification | 498 / 500 / 502 C |
| Stateless signing, expected | approximately 3,391,420 C |
| Stateless verification | approximately 3,104 C mean; 5,533 C worst |

This yields about 598,386 C for first short signing plus a successor, and about 3,980,836 C for fallback signing plus a successor, before wallet self-verification and orchestration. These counts apply to the stated zkSYS message/context, not indiscriminately to other P2MR contexts.

The worker additionally self-verifies a signature. The construction tables omit that verification, seed derivation, commitment hashing, serialization, WASM compilation, RPC and wallet UX. A cold restored signer may need to regenerate its current key as well as its successor. Precomputing a successor can move work away from the approval moment without eliminating it.

## EVM/prover implications and next decision

A SHA compression and a Keccak permutation do not imply equal CPU time, WASM time, EVM gas or proof cost. The zkSYS reference fixture assigns the custom SHRINCS verifier 250,000 gas as a fixture policy; it is not a measured calibration. EIP-8141's 13,200-gas value belongs to its older leanSPHINCS profile. Do not compare those two numbers as performance measurements.

The next useful engineering comparison is a common-platform benchmark covering warm signing, full successor generation, cold restore and verification, with p50/p95 and grinding-tail observations. It should use the actual proposed native verifier or prover implementation. Safe midstate reuse and authentication-node caching are concrete performance opportunities that do not require new signature parameters.

Decision rule: preserve upstream frame semantics now; retain the implemented short-path/stateless fallback combination while its custody assumptions hold; add canonical leanSPHINCS when its security, framing and real wallet support are qualified. If that route yields practical stock-wallet interoperability, the ecosystem benefit can justify its extra signature bytes. No production signer or protocol was changed by this review.

## Reproducible arithmetic

The [SHA ledger script](zksys-shrincs-compression-ledger-20261209.py) computes exact digit-sum distributions and rational expected counts using only Python's standard library. Its [saved output](zksys-shrincs-compression-ledger-20261209.json) includes complete SHA input lengths, decomposition of each total, and the wallet self-verification counts. The [lean ledger](zksys-lean-compression-ledger-20261209.json) records the independent size/verification checks and the documented signing formula. Using the exact encoding coefficient gives approximately 472,921.57 signing permutations and 715,609.57 signing-plus-successor permutations; the text tables deliberately round these expectations.

Run the SHA arithmetic with: python3 zksys-shrincs-compression-ledger-20261209.py --output /tmp/zksys-shrincs-compression-ledger.json. This executes counting arithmetic, not a signer or security experiment.
