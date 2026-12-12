# Context and cross-stream coding screen

## Decision

Preserve the selected 3,346-byte keygen image. This bounded experiment did not find a credible **200-byte net program reduction** after the complete runtime cost of context decoding.

The strongest measured format saves **266 data bytes**. It would need its complete additional native decoder, context scheduling, model initialization/update and cleanup to fit in **66 net bytes** to save 200 overall. With a favorable planning allowance of **128 added code bytes** (32 RV64 instructions), its projected reduction is **138 bytes**. That allowance is not an assembled engine size. This is a negative engineering screen for the tested family, not an impossibility theorem about compression.

This is a distinct context/correlation experiment. It does not change the selected image, repeat the earlier 34-word argument specialization, or port a pending competitor's codec.

## Exact input and accounting

The input is the corrected R50 proof source, Git blob `48c3a71922c8e8ac805058576ac8b5b5475c73d6` in `syscoin/PVUGC`, 850,955 bytes, SHA256 `313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28`. The one-line theorem normalization repair did not change the images. INPUT.json gives the complete byte identities.

| Component | Encoded bytes | Decoded bytes | Actual payload bits |
| --- | ---: | ---: | ---: |
| Native VM engine | 796 | 199 instruction words | — |
| Opcode Huffman book | 487 | 914 | 3,515 |
| Register Huffman book | 1,080 | 1,861 | 8,291 |
| Immediate Huffman book | 719 | 881 | 4,598 |
| Opcode descriptors | 33 | 33 | — |
| Handler mapping | 33 | 33 | — |
| Original guest data | 198 | 198 | — |
| **Total** | **3,346** | | |

Each original book contains a four-byte header, one count byte per code length, an ordered symbol list and its bit payload. The complete book overhead is 234 bytes; the bit payloads occupy 2,052 bytes.

The replay extracted the actual arrays from the pinned source, decoded all three canonical books, regenerated all semantic stream bytes from the 914 literal records, and re-encoded every record to its original RV64 word. It also checked each complete book at its actual offset in vmData and matched the descriptor/handler/original-data tail. Engine SHA256 is `5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a`; data SHA256 is `24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391`.

The guest instruction/data lineage remains public upstream #809, commit `54398711633e6cc4ed9c821c6c32f5474100f076`. Existing upstream source, licenses and authorship are unchanged.

## 1. Context-specific canonical Huffman books

The tested register contexts are opcode, architectural operand field, and their combination. Immediate contexts are opcode, encoded-byte position, and their combination. A deterministic greedy agglomeration measures the cost of merging each pair, charging bit payload, complete codebook tables, pointers and context selectors.

There is real correlation: fully separate opcode/field register models reduce the weighted Huffman length from 8,291 to 5,970 bits; opcode/byte-position immediate models reduce 4,598 to 3,070 bits. The cost of describing all the separate alphabets defeats that raw reduction.

| Clustered format | Complete bytes for affected stream | Existing stream | Gross saving |
| --- | ---: | ---: | ---: |
| Registers by opcode, ordinary explicit books | 1,081 | 1,080 | −1 |
| Registers by opcode and field, ordinary explicit books | 1,137 | 1,080 | −57 |
| Immediates by opcode, ordinary explicit books | 746 | 719 | −27 |
| Immediates by opcode and byte position, ordinary explicit books | 801 | 719 | −82 |
| Registers by opcode and field, packed length vectors and selectors | **1,001** | **1,080** | **79** |

The last variant is fully serialized and decoded in the replay. It uses four fixed 16-byte nibble-packed length vectors, a 25-byte packed selector map for 99 opcode/field contexts, and a 912-byte payload. It reproduces every one of the 1,861 register bytes. No native decoder for this representation was assembled.

A favorable additional sizing experiment for immediate-byte contexts reaches 714 bytes, only five below the existing book. Even adding that estimate to the actual 79-byte register saving gives just 84 gross bytes before new runtime code. It does not support the 200-byte net objective.

The clustering search is a greedy heuristic. The report preserves its whole cost curve and selected groups, rather than claiming a global optimum.

## 2. Joint token alphabets

Six alternatives replace part or all of the three streams with a Huffman-coded tuple alphabet. Every tuple byte is charged in the canonical dictionary. This format uses a five-byte header and two-byte length counts, so alphabets above 255 entries are represented without overflowing the original one-byte fields.

| Joint tuple | Gross saving across the three books |
| --- | ---: |
| Opcode + first present register | −280 |
| Opcode + all present registers | −979 |
| Opcode + first immediate byte | −222 |
| Opcode + full immediate | −282 |
| Opcode + first register + first immediate byte | −939 |
| Opcode + all registers + full immediate | −1,641 |

The static dictionaries cost more than the reduction in entropy. These are exact frequency/container size calculations, not native image implementations.

## 3. Adaptive arithmetic coding

Two model families avoid stored context-specific codebooks. Their integer probability models and a 32-bit arithmetic encoder/decoder were implemented in ordinary JavaScript, using BigInt for the interval arithmetic.

The register model selects the context from opcode and architectural operand field. The immediate model selects it from opcode and ULEB-byte position. During decoding, the actual opcode stream and descriptors determine which register fields exist; decoded continuation bits determine how many immediate bytes are read. The decoder is not supplied a hidden list of context IDs or original immediate lengths.

The uniform-prior grid tries seven integer update scales for each context family. The hierarchical grid tries eight prior masses and five global update scales over six context families, 240 combinations. The selected hierarchical model uses prior mass 16 and global update scale 1 for both streams. It combines the context's own counts with a shared, incrementally updated global model.

| Serialized arithmetic format | Register container | Immediate container | Combined | Gross saving | Net with +128 code bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Uniform context priors | 959 | 605 | 1,564 | 235 | 107 |
| Shared global + local context model | **952** | **581** | **1,533** | **266** | **138** |

Each container charges a two-byte payload length and four explicit padding bytes. The actual arithmetic payload lengths are 7,568 and 4,594 bits in the hierarchical case. The complete readers consume 7,598 of 7,600 available register bits and 4,624 of 4,632 available immediate bits. Both stream round trips passed.

The largest observed hierarchical model totals are 429,030 and 257,645; model selection and updates are exact integer operations. These measurements do not establish a native cycle bound or a valid memory reservation. A full implementation would need to reserve and clean its model arrays, preserve the existing immutable-code execution discipline, and prove boot simulation and the resulting exact image size. Those tasks are deliberately not hidden in the data saving.

With the original opcode book and 264-byte tail retained, the best measured data would occupy 2,284 bytes. The unchanged 796-byte engine plus a 128-byte increment would make a **3,208-byte hypothetical keygen**, 138 below 3,346. This is a projection, not an executable candidate. Achieving 200 net would leave at most 66 net added bytes—16 RV64 instruction words plus two bytes—for the entire new runtime contribution. There is no assembled implementation supporting that budget.

## Reproduction and evidence boundaries

1. Obtain the exact R50Vm.lean Git blob specified in INPUT.json.
2. Run `node screen.cjs /absolute/path/to/R50Vm.lean > RESULT.replayed.json`.
3. Compare the emitted JSON with RESULT.json.

The local executor was offline. The complete pure-JavaScript core was actually executed twice in the cloud V8 isolate, with byte-identical result JSON. REPLAY.json records source, script and output hashes and the successful checks. A Node-host run is not claimed.

The files contain a bounded empirical format experiment, full executable JavaScript replay and exact measured containers. They contain **no new native image, Lean certificate, full Solution result, official verification receipt or submission**. All existing proof artifacts and selected sources remain unchanged.

A different model family or substantially smaller runtime could change the conclusion; the saved measurements make that next decision reproducible. The current evidence does not justify another expensive qualification run for this lane.
