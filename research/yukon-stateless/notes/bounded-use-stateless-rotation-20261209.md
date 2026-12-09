# Bounded-use stateless signatures for rotating Syscoin authorization

Date: 2026-12-09  
Status: source-backed feasibility and deployment design note; no new cryptographic implementation, parameter certificate or local benchmark.  
Scope: separate from the unchanged Yukon 2^40-signing qualification contract.

## User proposal and conclusion

Use a genuinely stateless hash-based signature with a deliberately small per-key lifetime, such as 1,024 signing queries, while normally rotating the authorized key after one accepted spend. This is a coherent way to tolerate restored wallets and abandoned transaction variants without relying on a persistent one-time-leaf allocator.

The signature primitive must itself be secure for the chosen query budget. Rotation reduces normal use; it does not prove how many off-chain signatures were produced. The intended operational description is “one accepted authorization normally; up to q signing exposures covered by the selected security analysis.”

A small lifetime can preserve the chosen security target within that lifetime. It changes the allowed usage envelope, rather than necessarily lowering the claimed security bits within the envelope.

## Published concrete comparisons

Jonas Nick's SHRIMPS article publishes the following compact SPHINCS+ profiles. The wrapper includes a 16-byte sibling root:

| Maximum signing queries | Published bytes | Underlying bytes after subtracting 16 | Signing SHA-256 compressions |
|---:|---:|---:|---:|
| 32 | 2324 | 2308 | 2.5 million |
| 1024 | 2564 | 2548 | 6.8 million |
| 1024 | 2708 | 2692 | 2.4 million |

These are source-reported models, not measurements from this work. Complete Syscoin framing needs separate accounting. The full SHRIMPS wrapper uses state to select compact/fallback paths; its underlying small-query SPHINCS+ component is stateless. Its public seed is shared between the two instances, explaining the 16-byte sibling-root overhead. These profiles do not establish literal 128-bit quantum security for an exposed verification key.

[Blockstream primary source](https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices)

Kölbl and Philipoom's ordinary SPHINCS+ parameter study also gives q=2^10 profiles of 2944 bytes (size-focused) and 3968 bytes (fast). Its fast profile uses n=16,h=12,d=2,a=10,k=15,w=16. Its appendix reports 17,440,489 signing cycles on its AMD EPYC 7B12 setup. These are custom research parameters, not newly approved FIPS sets. The paper discusses backup/concurrency advantages and security degradation beyond a chosen lifetime.

[Primary paper](https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/a-note-on-sphincs-plus-parameter-sets.pdf)

NIST's SP 800-230 initial public draft studies the same lifetime tradeoff at 2^24 signatures, rather than 1024. It remains identified as a draft at the inspected source; it supports the design category, not approval of these smaller-query profiles.

[NIST SP 800-230 draft](https://csrc.nist.gov/pubs/sp/800/230/ipd)

## Signing latency remains a separate optimization

The current SHRINCS draft states about 1,707,229 SHA-256 compressions for its 5777-byte stateless path. Consequently, the three compact published points above do not demonstrate less signing work than that baseline. Compare implementations and exact cost conventions before claiming a speedup.

[SHRINCS rationale and performance](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md)

Optimize total work per rotating spend: current-key recovery, signature generation, successor key generation, commitment construction, and any proof/wallet overhead. Measure cold restore and warm operation separately. A very small signature achieved with an expensive single top tree can be a poor rotating-wallet choice.

Discardable precomputation is compatible with a stateless security model when losing it only requires recomputation. Do not make safe signing depend on whether a cached leaf has already been consumed.

## What the lifetime budget counts

The query budget covers the aggregate signing exposure under one actual key, across:

- Abandoned, rejected or never-broadcast transaction variants.
- Fee replacements and other newly signed competing authorizations.
- Restored backups and concurrent devices.
- Reorganizations that return the same authorization key to the live state.
- Every live P2MR output sharing that key.

Rebroadcasting exactly the same saved signed bytes adds no new transcript. Newly randomized or changed signatures must be covered by the proof/accounting. Deterministic canonical signing can make exact retries reproducible, but it does not erase earlier distinct messages.

A restored wallet can recover the current authority from authenticated chain state. It cannot reconstruct forgotten off-chain signing history from that state alone. Therefore a finite bound such as 1024 is a justified operating envelope, not a guarantee under unlimited resets or automated signing requests. Any mechanism that strictly enforces a total offline signing cap requires durable coordination, trusted state, or another explicit limiting assumption.

Select parameters with a documented degradation curve. Exceeding a good low-query SPHINCS+ profile can degrade gradually rather than causing the immediate leaf-reuse failure associated with an OTS allocator, but it still exceeds the claimed operating bound.

## Do not confuse tree capacity with stateless lifetime

A tree of 1024 one-time leaves is not automatically safe for 1024 stateless selections. Under independent uniform leaf selection, the birthday union bound is q(q-1)/(2N); at q=N=1024 repeated selection is overwhelmingly likely. Practical stateless constructions require their actual few-time component and chosen-message analysis.

In particular, do not use account nonce, rotation number, or a publicly grindable transaction hash as an OTS leaf selector and treat that as a proof. Several different pending transactions can share the same account nonce.

## Fit with the current wallet and rotation design

Pali PR #1623 at 4b9ce827da74d137aec95e13eeb24e6bb5590d42 documents a development path using the first three leaves of a depth-eight stateful tree. Host loss, exhaustion or restore switches to the 5777-byte stateless path; mnemonic-backed accounts also use that path. A new bounded-query stateless primitive could remove this original-host leaf-reservation dependency.

[Pali development signer](https://github.com/syscoin/pali-wallet/blob/4b9ce827da74d137aec95e13eeb24e6bb5590d42/scripts/shrincs-dev/README.md)

The checked zkSYS account already binds a successor commitment and requires an isolated rollover before application execution. The reference normal and application-revert cases retain the successor. Preserve that ordering.

[Current account](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/contracts/yul/pali/PaliFrameAccount.yul)  
[Reference rotation evidence](https://github.com/syscoin/zksync-os-server/blob/38dcd78c1b9c6a8374f1b55ed74c214581a73295/contracts/test/eels/README.md)

The proposed lifecycle is:

1. Authenticate the current account/UTXO authority and recover its exact key from domain-separated wallet derivation.
2. Sign using the bounded-query stateless algorithm; no next-leaf reservation is required.
3. Bind the complete transaction and the fresh successor commitment.
4. On accepted authorization, consume the old authority and install the successor.
5. Recover from the accepted state after restore; retain ordinary pending-transaction and replacement semantics.

This removes a cryptographic leaf-management hazard. It does not cancel a previously authorized payment or remove the need to reconcile pending transactions. For P2MR, use fresh keys for successor outputs: consuming one reused-address UTXO does not retire the key for other live outputs.

Keep the full hidden 256-bit commitment, adequate master entropy, and fresh successor key/blind where applicable. The previous approximately 128-bit generic quantum hidden-opening estimate is separate from the exposed signature's security and the proof system's guarantees.

## Recommendation and next concrete comparison

Treat q=1024 as an initial conservative deployment target, and examine q=32,64,256 as optional comparisons. Normal usage remains one accepted authorization per key. Select only after comparing full proof assumptions, behavior beyond the bound, complete bytes, worst-case verification, signing tails, successor key generation and phone/WASM latency.

First reproduce the published q1024 fast and size points, then compare a standard-structure fast SPHINCS+ baseline. Search for a joint byte/time improvement under Syscoin's actual verification budget. A sub2500-byte, faster-than-current, deployment-qualified profile has not been established by this note.

The hourly Yukon research retains its original lifetime and contract. A low-lifetime deployment result must not be recorded as solving that competition. No schedule or production verifier was changed here.
