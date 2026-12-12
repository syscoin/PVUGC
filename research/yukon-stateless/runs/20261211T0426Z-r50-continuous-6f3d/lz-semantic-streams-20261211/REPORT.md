# LZ backreferences on the exact three semantic byte streams

## Result and decision

This completed screen did not identify a material program improvement. The best measured complete data container is **2,486 bytes**, compared with the selected container's **2,550 bytes**. It saves **64 data bytes before every added native decoding instruction**.

Even the strongest optimistic native-overhead lower bound, **zero additional bytes**, gives at most a 64-byte net reduction. This is insufficient for the 200-byte research objective. No native extension, selected-source change, new proof build or qualification job was started.

The experiment tested **395 configured profiles** and performed **3,645 actual parse/Huffman/LZ roundtrips**. The complete selected container was decoded from its serialized headers, tables and payloads, and its outputs reconstructed **all 914 original RV64 guest words exactly**. A consolidated reproduction repeated the closed experiment and produced the same complete container.

## Scope and previous-work check

This experiment operates directly on the three decoded semantic streams:

| Stream | Decoded bytes | Existing complete Huffman book |
| --- | ---: | ---: |
| Opcode variants | 914 | 487 B |
| Register fields | 1,861 | 1,080 B |
| Zigzag/scaled ULEB immediate bytes | 881 | 719 B |
| **Total** | **3,656** | **2,286 B** |

A bounded public-history inspection at research commit ed809f1c21033eec2c28b2c30c941886d4d86c28 found these different earlier experiments:

- R51, REPORT blob 72f1226c39b48363cb76e6a456721d69b16cbb30: LZ on original machine-word bytes, byte planes and XOR-delta planes.
- R52, REPORT blob c3e8bad2974bb4ed2eb6dfe4f7abe47d8d935c96: LZ on a peer's packed micro-operation representation.
- R50 follow-on, REPORT blob c75b003a211095a303d7d67765cb1aef66cb08fb: register predictors, adaptive rank coding, immediate deltas and register-column layouts.

Those inspected records did not contain this exact three-decoded-byte-stream format. The earlier private 78-byte/37-copy/92-instruction screen's path was not recovered. This is an explicit limit of the history check, not a claim that every earlier private experiment was inspected.

The exact input is the unchanged R50Vm source Git blob **48c3a71922c8e8ac805058576ac8b5b5475c73d6**, 850,955 UTF-8 bytes, SHA256 **313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28**. Its selected engine is 796 bytes and its data is 2,550 bytes, totaling 3,346 keygen bytes. The guest originates from upstream #809 at **54398711633e6cc4ed9c821c6c32f5474100f076**. The selected whole-source identity remains **96fe2b8ae20cdf50b1bf21b8b97bfd25236bd94bd990cdf15d75a8c82eaab4ef**.

The script checks all source/image pins, decodes each original Huffman book and reconstructs every original guest word before searching. Attribution and the upstream Apache 2.0 license are retained.

## What the repetition census found

All previous positions in each exact stream were inspected for overlapping matches, with a search cap of 258 bytes. The longest match anywhere in each stream is only:

| Stream | Longest exact earlier match |
| --- | ---: |
| Opcode | 7 bytes |
| Registers | 12 bytes |
| Immediates | 6 bytes |

The cap does not truncate any of these maxima. There are useful short motifs, but the exact streams have no long recurring prologue or register sequence. This is a measurement of these fixed inputs, not a theorem about other programs.

## Parser families and actual accounting

The parser uses dynamic programming under a fixed trial code-price model. After a parse, it builds the actual canonical Huffman codebook, measures the complete serialized book and refits the next trial's symbol prices. Multiple initial price models reduce dependence on the first parse.

Every distinct attempted parse is decoded and checked. Repeated parses within a seed stop that seed. The finite iterative process does not establish a globally optimal jointly chosen parse and codebook.

### 1. Byte tokens followed by ordinary Huffman

A literal is its original byte. Marker byte 38 is absent from all three original streams, so it can introduce a copy without literal escaping. A copy contains marker, length-minus-three, and one or two little-endian distance-minus-one bytes. Copying permits overlap.

This family tested windows 256, 512, 1,024 and 2,048; maximum lengths 18, 34, 66, 130 and 258; and three initial price models, with at most seven iterations per seed. The price seeds were uniform eight bits, original literal-Huffman lengths, and a copy-friendly marker price.

It ran **60 configured profiles / 585 actual roundtrips**. Its best books are 486, 1,061 and 720 bytes: **19 gross book bytes saved** before native post-processing, extra setup and final alignment.

### 2. Integrated literal/length Huffman plus fixed distance bits

For opcode and register streams, unused symbol values above the literal alphabet encode copy lengths directly. Opcode length symbols begin at 33; register length symbols begin at 32. Their decoded length is symbol-minus-alphabet-plus-three.

The immediate stream uses marker 38 followed by a raw length field. All formats then carry the actual distance-minus-one bits inside the same bitstream. The Huffman reader resumes after those extra bits. Its output count is the expanded byte count, not the number of tokens.

Windows from 256 through 2,048 and several maximum lengths were tested. Initial prices were uniform, original-Huffman and copy-friendly; each seed allowed up to six iterations.

It ran **80 configured profiles / 827 actual roundtrips**. Its best books are 480, 1,032 and 717 bytes: **57 gross book bytes saved**.

### 3. Short distances and Rice distance coding

The final closed extension added:

- Fixed windows 16, 32, 64 and 128.
- A one-bit selector between a short distance field of 4–8 bits and an 11-bit field.
- Rice distance codes with parameters 1–8 and a maximum search window of 2,048. The code is a unary quotient followed by the low parameter bits.
- Maximum lengths 18, 34 and 66, with the same three seed models and six-iteration cap.

It ran **255 configured profiles / 2,233 actual roundtrips**. The best opcode book uses Rice parameter 4; the best register book uses Rice parameter 6. The immediate stream retains the previous fixed eight-bit distance result. Their unextended-header book totals are **474 / 1,022 / 717 bytes**, saving **73 bytes**.

No further parser variants were run after this result.

## Complete selected container and exact roundtrip

The selected complete format uses a six-byte book header:

1. Expanded output count, two little-endian bytes.
2. Maximum canonical code length.
3. Number of symbols.
4. Literal alphabet boundary: 33 or 32 for direct length tokens, zero for the marker/immediate mode.
5. Distance format and parameter packed into one byte.

The marker is the fixed decoder constant 38. Marker-mode lengths use four raw bits. The distance format byte distinguishes fixed fields, short/11-bit fields and Rice coding. The canonical count and symbol tables follow, then the interleaved Huffman/extra-bit payload.

| Stream | Header | Model | Payload | Complete book | Copies | Copied bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Opcode | 6 B | 47 B | 423 B | 476 B | 74 | 281 |
| Registers | 6 B | 49 B | 969 B | 1,024 B | 143 | 592 |
| Immediates | 6 B | 141 B | 572 B | 719 B | 7 | 32 |
| **Total** | **18 B** | **237 B** | **1,964 B** | **2,219 B** | **224** | **905** |

Complete data accounting:

| Component | Bytes |
| --- | ---: |
| Three full books | 2,219 |
| Original descriptor table | 33 |
| Original handler map | 33 |
| Padding to the existing 16-byte source layout | 3 |
| Original guest data | 198 |
| **Complete data** | **2,486** |
| **Saving from selected 2,550-byte data** | **64** |

The independent complete-container decoder reads the actual six-byte headers and reconstructs canonical symbol codes from the stored tables. It consumes every distance and length bit, performs overlapping copies, checks that each copy reads an earlier output position and cannot overrun the required output count, and locates the exact descriptor tail.

All 914 opcode, 1,861 register and 881 immediate bytes match. The decoder then reconstructs semantic records using the descriptors, inverts zigzag/scale/ULEB immediate coding and re-encodes every instruction. The resulting 914 RV64 words match the pinned original word list exactly.

These are actual ordinary JavaScript checks, not Lean certificates or official isolated execution.

## Native overhead and stopping decision

The existing 180-byte canonical startup and the remaining 616-byte VM engine are retained in this hypothesis. The 64-byte data result excludes these necessary *additional* native operations:

- Loading and interpreting the two new per-book format fields.
- Distinguishing literals, direct length tokens and the immediate marker.
- Reading fixed, short-selector or Rice distance bits.
- Reading marker-mode lengths.
- Computing the previous-output source pointer and executing an overlapping byte-copy loop.
- Charging copied output lengths to the loop count and preserving the normalizer handoff frame.

The explicit lower bound used for rejection is **zero bytes for all of those additions**. Under this most favorable bound, the whole keygen would be 796 + 2,486 = **3,282 bytes**, a maximum 64-byte saving. Any actual native extension decreases that saving. The requested 200-byte objective is therefore already out of reach for the measured container.

No partial copy loop is presented as a complete decoder, and no unassembled positive net claim is made. Native assembly, reusable decoder proof and universal cycle proof were correctly held after the gross-resource screen failed. The format uses only previous output within the existing stream buffers; a successful future design would still need the full memory-frame and all-input boot proof.

## Reproduction and preservation

```sh
node screen.cjs exact-R50Vm.lean output-directory
```

The script writes RESULT.json and complete-container.bin. INPUT.json identifies the exact Git blob and image pins; PRIOR-SCREENS.json records the bounded history review. RESULT.json preserves each configured profile's best measured parse, actual trial count, the full selected token sequences, tables, payload, container and reconstructed guest words.

The closed full reproduction completed in the cloud JavaScript executor and matched the previously selected complete container byte for byte. REPLAY.json records the actual source/core/result hashes and explicitly records that the local executor was offline, no filesystem was touched, and no compiler or verifier job was launched.

This is a bounded negative result, not an impossibility theorem for all LZ formats or grammar compression. It supplies no qualifying improvement and does not alter the already-qualified 96fe candidate or its independent upstream receipt process.
