# Keygen-only argument specialization: bounded negative screen

## Result

The exact 914-word guest already contains the large keygen-only tree, coefficient, polynomial and search-frame specializations. A census of 24 emitted routines and 48 JAL callsites found a small constant-propagation opportunity, but no credible 200-byte reduction.

An optimistic source-level projection deletes 34 words, rewrites 10 surviving instructions, and relocates 51 relative branch/JAL immediates. It saves 136 raw instruction bytes and approximately **80 bytes in the complete VM image: 3,346 → 3,266 bytes**. This is **unassembled and unproved**, with new caller-invariant and whole-image proofs still open. It is a size projection, not a candidate, certificate or accepted result. The active ae01 candidate is unchanged.

## Exact public source and caller facts

Every source read is pinned to Layr-Labs/shrincs.golf commit `54398711633e6cc4ed9c821c6c32f5474100f076`. Full source texts, public URLs and SHA256 pins are in `public-inputs.json`. The original code and proof authors retain their attribution; see `SOURCE-ATTRIBUTION.md` and the included Apache-2.0 license.

KeygenTree's existing leaf proof supplies ChainArgs with layer 3, tree 0, start 0, count 42 and flag 0. Its 22-chain loop needs ordinary chains 0–18, folded initialization at 19, and later folded cases 20/21. The useful specialization removes zero-count/start/flag handling and computes layer parity directly. Neither large chain family is dead.

The table-3 header is 206/12/0, visible in ImgKeygen.kroWords. SrTopEnd.ms_core_kg and SrFrameKG.frameIn_kg bind the search to that table, tree 0 and its zero few-time flag. This makes only the FTS header alternative inside ms_htip unreachable. Actual search still requires lazy and batch paths, collisions, duplicates, trial exhaustion and failure for adversarial oracles.

Merkle outputs have zero 129th bit: the existing leaf/heap invariant preserves zero high words and Hash's Merkle reducer supplies that bound for every answer. This motivates removing hash_merge_m's high-bit header packing and corresponding caller arguments. The stronger 128-bit assumption must **not** be applied to the chain or polynomial field elements.

These are source-level premises from original proofs, not a newly checked certificate for the proposed transformation. Preservation of the premises and every observable effect across the rewritten calls remains open.

## Whole encoded accounting

| Quantity | Current | Optimistic projection |
|---|---:|---:|
| Guest instructions | 914 | 880 |
| Opcode stream bytes before compression | 914 | 880 |
| Register stream bytes before compression | 1,861 | 1,788 |
| Immediate stream bytes before compression | 881 | 851 |
| Complete opcode Huffman book | 487 | 470 |
| Complete register Huffman book | 1,080 | 1,033 |
| Complete immediate Huffman book | 719 | 702 |
| Original data + descriptors + handler map | 264 | 264 |
| Data including padding | 2,550 | 2,470 |
| Native VM engine | 796 | 796 |
| Complete keygen image | 3,346 | 3,266 |

The JavaScript diagnostic uses the current per-opcode register arity, signed ZigZag/ULEB immediates, branch/JAL division by 4, and memory-width scaling. Canonical Huffman lengths use stable fresh parent IDs. It reproduces the baseline decoded-stream lengths and all three complete book sizes. Alphabetic opcode IDs form an arbitrary bijection, so this validates aggregate size rather than reconstructing byte-identical frozen data. The engine is held optimistically at 796 bytes; no assembled engine/boot port or exact proof was produced.

The four-byte book header, symbol bytes, length-count tables, original 198 data bytes, 33 descriptors, 33 handler-map bytes and even padding are all included. The removal set and every surviving rewrite/relocation are listed in RESULT.json.

## Why this lane was rejected

The shared 50-word mulmod routine serves polynomial evaluation and coefficient division. Zero addends in the division caller do not remove the polynomial caller's general arithmetic. A separate specialized helper would add code unless a distinct algorithmic replacement succeeded; this census found no large dead region there.

The observed 34-word projection is already optimistic. It does not remove complete oracle-sensitive routines or infer unreachability from successful random runs. The generic CODE_ms_search definition that is not emitted into keygen was never counted as available savings.

The projected edits would invalidate exact 914-record decoding, finite normalization, original-image linking, native boot, and affected guest safety/functional proofs. All changed control-flow offsets would need regeneration and checking. The approximately 80-byte potential does not justify that qualification effort under the user's material-improvement priority, so the lane is rejected before implementation. This is not an impossibility proof for all keygen optimizations.

## Reproduction and execution evidence

```sh
node screen.cjs public-inputs.json > replay.json
cmp RESULT.json replay.json
```

The exact core of screen.cjs was actually evaluated in the functions cloud V8 isolate, including source SHA256/length checks, literal RV64 decoding, the complete census, projection and full book accounting. Its result is RESULT.json. The Node wrapper was not executed because the local executor was offline. No local compiler, selected-source change, image write, cache mutation or hosted qualification job was launched for this screen.

The original attempted SHA/codec development probes are not used as qualification evidence. SHA256's implementation was checked on the standard empty-string and abc vectors before source pinning. Baseline container checks are built into the replay and fail if 3,346 or 487/1,080/719 do not reproduce.

During the outage, the complete inputs, script and result were retained in cloud functions state and then published as detached Git blobs for the research checkpoint writer. No branch/ref update is performed by this worker. Previously written scratch evidence is not asserted lost.
