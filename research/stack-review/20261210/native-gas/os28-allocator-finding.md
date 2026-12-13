# Confirmed OS #28 finding: tail ID vector grows through a guest allocator that forbids growth

## Disposition

**Block promotion of this candidate until repaired.** This is a deterministic guest liveness failure in a new bounded-buffer implementation, not a hash collision or forged proof. The current draft has not been promoted; no live public-chain exploit is claimed.

The conclusion is established by the candidate code, its actual proving allocator, and the exact Rust library source used by the associated guest-build CI job. A fresh executable Rust/RV32 reproduction was not run in this environment because Rust/Cargo are unavailable. A standalone allocator-regression harness is supplied for the next environment.

## Exact source identity

- PR: [syscoin/zksync-os #28](https://github.com/syscoin/zksync-os/pull/28)
- Base: `87d1e2cead826958d3852569f92591dd16e5326a`
- Head: `98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c`
- Compiler from build(b) job log: `rustc 1.99.0-nightly (771916f90 2026-08-08)`
- Exact rust-lang/rust source commit: `771916f9028e7fe56d2685f2c4f698de5d7d6a45`
- Build job: [148037482816](https://github.com/syscoin/zksync-os/actions/runs/48225927327/job/148037482816), verified against the exact-head check inventory.
- Local evidence: `os-breadth/28-patch.json`, `os-breadth/28-148037482816.log`, `os-perf/28/`, `rust/library/alloc/src/`, `allocator-source-manifest.json`.

## Source chain

1. `SyscoinDACommitmentGenerator::new_in` initializes `tail_ids` with `Vec::new_in(allocator)`, with no reserved capacity. A complete 2 MiB tail chunk hashes to one 32-byte identifier and pushes that identifier into the vector.
2. The SyscoinPoDA constructor passes the system allocator into that generator. The proving system's associated allocator is `BootloaderAllocator`.
3. `BootloaderAllocator` is `ProxyAllocator`, whose `Allocator::grow` unconditionally panics with `grow is not allowed`. Its allocation delegate returns the requested allocation length, so capacity is not accidentally larger.
4. In the exact compiler's `Vec` implementation, a push at full capacity calls `grow_one`; the raw vector's initial nonzero capacity for a 32-byte element is four. The fifth push therefore invokes `Allocator::grow`.
5. The size guard permits up to 32 framed 2 MiB chunks. It does not prevent this earlier vector growth. The panic occurs inside the infallible `WriteBytes::write` call before the new `check_pubdata_size()` error boundary is reached.

Pinned primary source links:

- [Empty tail ID vector](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/basic_bootloader/src/bootloader/block_flow/zk/post_tx_op/da_commitment_generator/syscoin_commitment_generator.rs#L25-L35)
- [Tail push](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/basic_bootloader/src/bootloader/block_flow/zk/post_tx_op/da_commitment_generator/syscoin_commitment_generator.rs#L59-L78)
- [SyscoinPoDA allocator routing](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/basic_bootloader/src/bootloader/block_flow/zk/post_tx_op/da_commitment_generator/mod.rs#L71-L79)
- [Proving allocator selection](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/proof_running_system/src/system/mod.rs#L54-L78)
- [Allocator grow panic](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/proof_running_system/src/system/bootloader.rs#L20-L46)
- [BootloaderAllocator alias](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/proof_running_system/src/system/bootloader.rs#L105-L108)
- [Exact allocation size](https://github.com/syscoin/zksync-os/blob/98c5f2dd94af62ab8d5c73ee4f297ec1e3aaef8c/proof_running_system/src/talc/mod.rs#L96-L109)
- [Rust initial capacity four](https://github.com/rust-lang/rust/blob/771916f9028e7fe56d2685f2c4f698de5d7d6a45/library/alloc/src/raw_vec/mod.rs#L152-L165)
- [Rust growth calls the supplied allocator](https://github.com/rust-lang/rust/blob/771916f9028e7fe56d2685f2c4f698de5d7d6a45/library/alloc/src/raw_vec/mod.rs#L503-L563)
- [Vec push at full capacity](https://github.com/rust-lang/rust/blob/771916f9028e7fe56d2685f2c4f698de5d7d6a45/library/alloc/src/vec/mod.rs#L1027-L1034)

## Trigger and legitimate controls

Let `C = 2 * 1024 * 1024`.

1. Construct the generator using an allocator with the same no-grow contract as the guest.
2. Write `C - 31` payload bytes, filling the first chunk including its length prefix.
3. Write four additional complete `C`-byte chunks. The first tail-ID push allocates room for four IDs; all four pushes fit.
4. Write one more complete `C`-byte chunk. The fifth tail-ID push tries to grow from capacity four to eight and panics.

The complete trigger contains `6 * C - 31 = 12,582,881` payload bytes, or `12,582,912` framed bytes (12 MiB). That is below the advertised `32 * C = 67,108,864` framed-byte limit. This concerns any permitted single- or multi-block SyscoinPoDA stream that reaches the threshold; the precise public deployment's configured batch-size reachability was not established here.

Controls that distinguish the defect:

- Four full tails remain within the first allocation.
- `Global` allocator permits growth, so the existing host test reaches all 31 tails and misses the proving constraint.
- The previous implementation preallocated its full buffer and did not grow this new ID vector.
- Preallocating the maximum 31 tail IDs (992 bytes) avoids every tail-ID growth while preserving the two raw chunk buffers and hash order.
- A fixed-capacity array of 31 identifiers plus an explicit length is also suitable.

The exact-limit/one-byte-over test should be rerun under a guest-faithful allocator. A boundary test must include the fifth completed tail, not only a two-chunk stream. Run a matched RV32 replay after the repair and qualify new guest identities separately.

## Existing CI failure is a distinct fact

The candidate's build(b) job successfully built guest artifacts and then rejected an old artifact pin: expected app.bin SHA-256 `678790776148ce3c67f2ecbbf976d8409e69ebd2fad3e10b0763923b69b642ac`, got `616c5e9be33390707bf2104918802dccbb7fbc1043517fc4dd0db54ce6e303b5`. The PR explicitly expects changed guest code to fail old published pins. That failure neither proves nor causes the allocator defect, and updating those pins alone would not repair it.

