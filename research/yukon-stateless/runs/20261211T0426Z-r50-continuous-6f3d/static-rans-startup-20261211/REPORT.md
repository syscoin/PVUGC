# Static rANS startup replacement: completed negative experiment

## Result

The complete hand-encoded global decoder does not improve the selected keygen's accounted size. Its 53 RV64IM instructions occupy 212 bytes, 32 bytes more than the 180-byte Huffman startup they would replace. Its complete data container is 2,518 bytes, exactly 32 bytes smaller. The resulting size accounting is therefore **3,346 bytes, a zero-byte improvement**.

The best measured few-context container is **2,454 bytes**, saving 96 data bytes after the complete frequency models, selectors, headers, state alignment, book padding, descriptor/handler tail and final alignment are included. A 200-byte improvement would require the *entire* replacement startup to occupy at most **76 bytes (19 RV64 instructions)**. The simpler, actually hand-encoded global decoder already occupies 212 bytes. The few-context format additionally requires context selection and sparse bitmap handling. This tested design has no credible route to the material objective.

This is a completed diagnostic experiment. The fixed streams were round-tripped, the global decoder was hand-encoded and executed as actual RV64 instruction words in an independent subset interpreter, and the complete script was replayed twice with byte-identical results. No candidate source, executable image, proof object, cache, trace, workflow or submitted entry was changed. No new compilation or verification job was launched.

## Exact input and attribution

The reproduction input is the exact corrected R50Vm source:

- Repository: syscoin/PVUGC.
- Git blob: 48c3a71922c8e8ac805058576ac8b5b5475c73d6.
- UTF-8 size: 850,955 bytes.
- SHA256: 313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28.
- Selected VM2 code: 199 words / 796 bytes, SHA256 5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a.
- Selected VM2 data: 2,550 bytes, SHA256 24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391.
- Original guest: 914 RV64 words, public upstream commit **54398711633e6cc4ed9c821c6c32f5474100f076**, upstream PR #809.
- The existing guest's 198 data bytes, 33 descriptor bytes and 33 handler-map bytes are retained.

The script parses the exact constants, regenerates every guest instruction from its semantic record, independently decodes all original Huffman books, and checks the selected code and data hashes. SOURCE-ATTRIBUTION.md and the original Apache 2.0 license accompany this experiment. The selected VM and upstream guest are inputs; their previous savings are not attributed to this experiment.

## Model screen

The rANS state normalization threshold is L = 2^23. A payload begins with a four-byte little-endian state, followed by the reversed bytes emitted by the backwards encoder. Models use cumulative frequencies with total 2^scale. The decoder extracts the low scale bits, scans symbols linearly to identify the cumulative interval, applies the rANS inverse update and reads bytes until the state returns above L. There is no 2^scale lookup table.

For each of the three exact streams, the screen tested normalized arbitrary integer frequencies at scales 8, 9, 10, 11 and 12. The model stores either symbol/frequency pairs or a presence bitmap followed by ULEB frequencies. It also tested dyadic frequencies reconstructed from nibble-packed code lengths, with dense and bitmap layouts. Actual rANS encoding and decoding determine payload size; these are not entropy estimates.

The following preliminary totals include a four-byte book header, the model, and the complete payload including its four-byte initial state. Native alignment is added separately below.

| Model representation | Opcode bytes | Register bytes | Immediate bytes |
| --- | ---: | ---: | ---: |
| Best normalized symbol/frequency pairs | 510 | 1,100 | 839 |
| Best normalized bitmap/frequencies | 482 | 1,073 | 741 |
| Dyadic dense lengths | 464 | 1,060 | 710 |
| Dyadic bitmap/lengths | 469 | 1,064 | 679 |
| Existing complete Huffman book | 487 | 1,080 | 719 |

Arbitrary frequency normalization slightly improves the payloads, but its larger model representation consumes the saving. The winning global payload lengths are 443, 1,040 and 578 bytes for the three dyadic models.

The few-context screen forms actual conditional event streams for previous opcode, opcode plus operand field, opcode, opcode plus immediate-byte position, and immediate-byte position. It greedily merges frequency models and tests each remaining group count from one through eight where available, in both dense and sparse formats. Every recorded candidate receives an actual rANS roundtrip. The merge heuristic is deterministic, and this finite search is not an impossibility proof.

The best useful change is four register models indexed by opcode and operand field: a 25-byte packed selector map, 64 model bytes and a 915-byte payload. Previous-opcode conditioning does not beat one global opcode model. None of the tested immediate contexts beats one global sparse immediate model.

## Fully serialized few-context container

This version has an eight-byte header per book: output count, alphabet size minus one, scale, group count/bitmap flag, selector length, and model length. The state is four-byte aligned, and each following book begins at a four-byte boundary. The final source prefix is aligned to 16 bytes before the original 198-byte guest data.

| Stream | Groups | Header | Selector | Model | State padding | Payload | Book padding | Complete book |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Opcode | 1 | 8 | 0 | 17 | 3 | 443 | 1 | 472 |
| Registers | 4 | 8 | 25 | 64 | 3 | 915 | 1 | 1,016 |
| Immediates | 1 | 8 | 0 | 97 | 3 | 578 | 2 | 688 |

The three books occupy 2,176 bytes. Adding the unchanged 66-byte descriptor/handler tail, 14-byte alignment padding and original 198-byte guest data gives **2,454 bytes**.

The complete serialized decoder reads these actual headers, maps and models. It derives register contexts from the already-decoded opcode stream and descriptor bits. Immediate boundaries come from the decoded continuation bits. No external oracle or precomputed context sequence is supplied to the roundtrip decoder. All 914 / 1,861 / 881 output bytes match, all payloads finish at state L, and the descriptor-tail position is exact.

This context-aware format has not been implemented in RV64 or proved in Lean. Its 76-byte whole-startup budget for a 200-byte net gain is already too small to justify that next step.

## Complete native global decoder

The actual hand-encoded alternative uses a simpler four-byte header: output count, padded dense model size, and scale. Nibble-packed code lengths produce frequencies by shifting one. The native loop scans symbols cumulatively, performs the inverse rANS state update, renormalizes and writes the decoded byte. A book loop advances the output page and source pointer. It returns with x22 pointing at the unchanged descriptor tail.

The complete 53-word inventory, assembly, labels and decimal words are included in RESULT.json and startup.s:

| Phase | Instructions |
| --- | ---: |
| Initial source/output/page setup | 5 |
| Per-book header/model/state setup | 10 |
| Symbol slot and scan-index setup | 2 |
| Linear frequency scan and loop branches | 15 |
| Inverse state update | 3 |
| Renormalization test/load/loop | 6 |
| Byte emit and output-count branch | 4 |
| Book padding, page advance and next-book branch | 7 |
| Descriptor handoff | 1 |
| **Total** | **53** |

There are no pseudo-instructions in the submitted assembly. A small encoder emits actual 32-bit RV64IM words. The independent decoder/interpreter consumes those words, not assembly strings. Every load checks its width alignment and memory range; every store checks width alignment and containment in the existing reserved interval.

The global book sizes after alignment are 468, 1,060 and 712 bytes. Their 2,240-byte sum is followed by the 66-byte unchanged tail, 14 bytes of alignment and 198 original bytes, giving **2,518 bytes**.

| Account | Bytes |
| --- | ---: |
| Existing whole VM engine | 796 |
| Remove existing Huffman startup | −180 |
| Add complete rANS startup | +212 |
| Retained normalizer/runtime instruction budget | 616 |
| Complete rANS data | 2,518 |
| **Accounted keygen size** | **3,346** |
| **Improvement** | **0** |

The old normalizer/runtime is retained only in the byte budget; its shifted whole-image relocation and source-erasure proof were not implemented because the size result already fails the research objective. The table is therefore an optimistic whole-image accounting, not a claim of a compiled replacement keygen.

## Actual native execution and bounded cost screen

The exact startup replay completed in **955,508 instructions** and **966,476 model cycles**, with MUL charged four cycles and the other used ordinary instructions one. The observed instruction mix, per-book checkpoints, code hash and container hash are preserved.

The replay checks:

- Exact outputs at the existing e02000, e03000 and e04000 stream buffers.
- Exact descriptor pointer at handoff.
- All writes inside the existing e00000–e05000 reserved interval.
- No virtual-register-slot writes.
- Unmodified source bytes and unmodified sample secret bytes.

The program has no HASH instruction, adaptive model, model-initialization writes or additional scratch region. Its constant input and memory isolation make the startup independent of the secret and oracle; this statement is a code-level observation, not a new all-input Lean certificate.

A conservative arithmetic count gives at most 15*K+22 instructions per output, plus 57 fixed book/startup instructions. For alphabets 33, 32 and 256 and output lengths 914, 1,861 and 881, that is **4,809,239 instructions** and **4,820,207 cycles** including the extra MUL charge. A valid normalized state is below 2^31; frequencies are positive at the selected symbol, scales are at most 10, and at most two byte renormalizations are needed. This bound is a written operational argument, not a machine-checked universal cost theorem or a whole-keygen cycle certificate.

No official isolated interpreter, Lean kernel, full normalizer composition, comparator or upstream submission was run for this experiment.

## Reproduction and decision

Use the exact input blob identified by INPUT.json, decode its Git blob response to R50Vm.lean, then run:

```sh
node screen.cjs R50Vm.lean output-directory
```

The program writes RESULT.json, startup.s and both complete data containers as ordinary binary files. The recorded experiment ran the same pure-JavaScript core twice in the available cloud executor, because the local filesystem executor was offline. Both results were byte-identical; REPLAY.json records their source, code and output identities.

The measured complete global design is a size tie, and the more complex context design cannot meet the 200-byte objective with a credible complete decoder budget. Preserve this negative result and move to a different structural hypothesis. It does not establish a lower bound for every possible rANS implementation or model family.
