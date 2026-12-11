# zkOS PR #30: host SHA-256 verifier review

Reviewed on 2026-12-09. Read-only source and live CI review. No repository changes, GitHub comments, merges, or release-pin changes were made. No Rust build or benchmark was executed in this environment: Cargo and rustc are unavailable.

## Scope and outcome

- PR: https://github.com/syscoin/zksync-os/pull/30
- Reviewed head: `2cc85272170d957debae73bcb5122ecf19af8ec8`.
- Base: `2b7a82e741f85c31ea46587174d046cddf0b326c` (`syscoin/v33-eip8141-value-transfer`).
- The change introduces opt-in cached SHA-256 prefix processing and a second opt-in x86-64 SHA-NI WOTS backend. It does not replace SHA-256 with another hash or change the signature format.

No concrete correctness defect was identified in the reviewed prefix processing, independent-lane scheduling, WOTS address construction, aggregation order, or instruction dispatch. This is a scoped source-review conclusion; it is not a security proof, an independently reproduced performance result, or approval of an integrated release.

## Correctness observations

### Cached prefix and SHA padding

The common first SHA-256 block is `PK.seed || 48 zero bytes`. The cached state is the unfinalized compression state after that entire 64-byte block. Each hash then starts from a fresh copy of this state and processes its own address and input. Sharing this public-seed state does not share a WOTS chain state, remove an address, or combine separate chain computations.

The tail implementation includes the cached 64 bytes in the final SHA-256 bit length. It directly builds a final block for suffixes of up to 55 bytes and handles multi-block tails and the 56-byte padding threshold separately. Reviewed test cases include boundary suffix lengths and the longer WOTS public-key and FORS aggregations.

Source: https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/supporting_crates/dev-shrincs/src/sha256_host_prefix.rs

### Independent WOTS lanes

The scheduler assigns separate WOTS chains from the same signature to two lanes. Each lane has its own current node, chain index, and step. Both use the same seed prefix because that prefix is already common to all hashes under the public key.

The hard-coded block offsets agree with the address structure: bytes 14–17 encode the chain index and bytes 18–21 encode the chain step, both big-endian. Other address fields remain copied from the relevant subtree and domain type. An index of 15 means that chain has no remaining steps and its input is written directly to its original output position. Other chains execute steps from their starting index through 14. Completed lanes refill with later chains; the final single active lane finishes through the scalar compression path.

Chain tips are written by their original chain index, so a short chain finishing before an earlier long chain does not reorder the WOTS public-key aggregation. The public-key hash changes to the appropriate public-key domain type and clears the chain/step fields in the same way as the scalar path. The stateful and stateless address domains remain separate. There is no probabilistic batch-verification acceptance rule, cross-signature batching, thread scheduling, or CPU-affinity change here.

Sources:

- https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/supporting_crates/dev-shrincs/src/fixed.rs
- https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/supporting_crates/dev-shrincs/src/adrs.rs

### SHA-NI and portability

The paired compression function uses separate message words and working states for its two blocks, starts both from the cached prefix state, and applies independent feed-forward. Its fixed-size reads and writes match the state, block, and truncated-output array bounds.

Dispatch checks SHA, SSSE3, and SSE4.1 before calling the function with those target features. The intrinsic module and paired path compile only for x86-64 on Unix or Windows, with the opt-in lane feature. Unsupported CPUs use the cached scalar path. Other host architectures can use the portable cached-prefix path without this x86 implementation. The two features are not defaults.

Source: https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/supporting_crates/dev-shrincs/src/sha256_host_lanes.rs

### Guest versus host

The cached-prefix implementation is excluded when `target_arch = "riscv32"`; the paired path is additionally constrained to x86-64. Thus selecting the feature does not route the RV32 guest through this host code. The PR reports an isolated feature-enabled RV32 compile check, not a rebuilt guest or a full proof qualification. Feature selection can affect dependency/build identity, so source gating alone does not establish an unchanged guest binary or proving key.

The relevant feature wiring is through `zksync_os_api`, `basic_bootloader`, `forward_system`, and `system_hooks` to `dev-shrincs`. The fixture command also selects `dev-frame-inspection` to exercise the development verifier hook.

## Why the older base is appropriate

The qualified server revision `706592b1027aaa3fd2d05746b0f66f3de130ecb7` pins all four Syscoin 0.5.6 host dependencies in its root Cargo.toml to zkOS `2b7a82e741f85c31ea46587174d046cddf0b326c`. The fixed verifier at that zkOS revision constructs a fresh SHA-256 hasher and feeds the seed and zero padding for each call.

The later cached verifier at `e98c93aef686527d526628d3b8bb1a9e602604e2` already caches a generic hasher prefix and clones it for calls. That later implementation does not demonstrate that the server's actual host dependency advanced to it. PR #30 therefore measures a real older host baseline, whereas a benchmark against the newer already-cached verifier would have a different baseline and smaller incremental benefit.

Sources:

- https://github.com/syscoin/zksync-os-server/blob/706592b1027aaa3fd2d05746b0f66f3de130ecb7/Cargo.toml
- https://github.com/syscoin/zksync-os/blob/2b7a82e741f85c31ea46587174d046cddf0b326c/supporting_crates/dev-shrincs/src/fixed.rs
- https://github.com/syscoin/zksync-os/blob/e98c93aef686527d526628d3b8bb1a9e602604e2/supporting_crates/dev-shrincs/src/fixed.rs

## Validation and outstanding qualification

The added source tests compare the original full-input implementation, cached scalar implementation, and public paired verifier on four genuine chain-31337 fixtures: two compact and two stateless. They cover truncated-signature rejection, SHA padding boundaries, both WOTS chain counts, no-work chains, all-full chains, alternating chain lengths, lane refill, and a single-chain tail. A separate intrinsic test compares 256 generated pairs of arbitrary SHA states and message blocks against `sha2::compress256`.

These tests were inspected, not executed here. Hardware tests return early when the required CPU features are missing; a green generic CI run alone therefore would not demonstrate that SHA-NI actually executed.

At the last live check on 2026-12-09, all five workflows on the exact head were still queued, with no conclusion: PR title (48357043821), Leaked Secrets Scan (48357044076), Compare performance to base branch (48357044145), Cargo deny check (48357044130), and Rust CI (48357043731).

The PR explicitly leaves the whole host admission fixture replay separate. Its documented command is:

```sh
cargo test --locked --release -p zksync_os_api \
  --features dev-frame-inspection,host-sha256-wots-lanes \
  --test dev_frame cross_client_hashes_and_live_admission
```

The release decision still needs that full fixture, a feature-enabled qualified host build, and actual SHA-NI execution on the intended hardware. A proof-speed claim would require a separate matched prover experiment.

## Performance interpretation and SHA versus SHAKE relevance

The PR reports nine rotating benchmark rounds on a Xeon Platinum 8573C, with original / cached scalar / paired medians of 40.37 / 22.07 / 13.15 microseconds for compact verification and 247.45 / 127.73 / 88.76 microseconds for stateless verification. These imply approximately 1.68x and 1.44x incremental speedups from pairing over the cached scalar path, respectively. They are reported fixed-verifier microbenchmarks, not independent measurements from this review and not whole-node, wallet-signing, or prover speedups.

Source: https://github.com/syscoin/zksync-os/blob/2cc85272170d957debae73bcb5122ecf19af8ec8/docs/shrincs-host-verification-experiment.md

Caching avoids recomputing the identical prefix compression. Pairing overlaps independent chain work in SHA-NI instructions without reducing the required chain-step count relative to the cached scalar algorithm. This supports retaining SHA-256 for the existing SHRINCS implementation on the measured host. It is not a matched SHA-256-versus-SHAKE benchmark and does not establish that one hash construction has stronger cryptographic security. Replacing the chain hash would define a different signature suite, unlike these byte-preserving implementation optimizations.
