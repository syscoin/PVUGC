# Full startup-codec replacement: completed negative experiment

The previous screen charged arithmetic coding as an addition to the retained Huffman decoder. This follow-up removes the entire old Huffman startup, codes all three streams, and reuses the normalized-record area for temporary models. A complete hand-encoded RV64IM startup was executed against the exact fixed data. It **grows** the projected keygen from 3,346 to **3,554 bytes**, a **208-byte loss**.

## Exact byte accounting

The input remains R50Vm Git blob48c3a71922c8e8ac805058576ac8b5b5475c73d6, SHA256313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28. Neither the selected source nor any native image was edited.

| Item | Bytes |
| --- | ---: |
| Existing native engine | 796 |
| Remove original45-word Huffman startup, PC0x1000..0x10b4 | −180 |
| Complete replacement startup,156 RV64IM words | +624 |
| Retained normalizer's relocated opcode-buffer pointer | +4 |
| Resulting native engine | 1,244 |
| Complete replacement data | 2,310 |
| **Projected complete keygen** | **3,554** |
| Existing keygen | 3,346 |
| **Net saving** | **−208** |

All three streams use a byte-renormalized32-bit range coder. The opcode model conditions on the preceding opcode; register contexts use opcode and architectural field; immediate contexts use opcode and ULEB-byte position. A33-byte prefix table maps the actual31 immediate contexts compactly. Model frequencies combine local and shared global counts.

Complete encoded books are444/962/592 bytes, including their12-byte headers and even-byte alignment. The remaining prefix contains the context map, original descriptors/handler map and alignment. The full prefix is padded to16 bytes before the untouched198-byte guest data, preserving its original absolute load address. These charges reduce the gross data saving to240 bytes.

A200-byte net improvement would require the entire replacement startup to fit216 bytes after accounting for the4-byte normalizer adjustment. A330-byte improvement leaves86 bytes. The actual standalone symbol decoder is already188 bytes; the remaining initialization and context/output control are required and present in the624-byte implementation. This is a concrete engineering rejection, not a theorem that every possible range decoder is too large.

## Complete native inventory

| Region | Words | Bytes |
| --- | ---: | ---: |
| Entry and fixed pointers | 7 | 28 |
| Book/model initialization and initial range state | 45 | 180 |
| Context selection | 32 | 128 |
| Output, context updates and book control | 25 | 100 |
| Range/model symbol decoder | 47 | 188 |
| **Total** | **156** | **624** |

startup.S contains only ordinary RV64IM instructions, with no pseudo-instruction size assumptions. The supplied hand encoder resolves every label and emits624 exact bytes. The existing independent instruction decoder then drives a bounded instruction interpreter over those emitted words; it does not execute the assembly text as high-level pseudocode.

## Actual execution

The native component produced all914 opcode,1,861 register and881 immediate bytes exactly. Actual execution used **1,071,672 instructions** and **1,334,559 model cycles**. The component reads no hash oracle and issues no HASH instruction.

All stores remained inside0xe00000..0xe05000. Virtual register slots0xe00000..0xe00100 stayed zero; the fixed source data and sample secret bytes were unchanged. The final descriptor pointer is correct for the retained normalizer. This is an empirical JavaScript instruction-interpreter result, not an official isolated execution or a Lean proof.

Native code SHA256:3869f3c910705d3c5c35784b946cc0dfd4e1704a6513fd71b6ab83fda88173e3.

## Model initialization, scratch reuse and cleanup

Each stage reuses model memory beginning at0xe00100. The largest stage allocates7,998 local bytes and512 global bytes, ending at0xe0223e. The temporary opcode stream moves to0xe02400; register and immediate streams remain at0xe03000 and0xe04000. All fit inside the existing reserved interval.

Local frequencies use one byte and per-context totals two bytes; global frequencies use two bytes. Every local row is explicitly zeroed and every global frequency initialized to one before use. Allocated/active context counts are34/34 for opcodes,99/73 for registers, and31/31 for immediates. The actual counters stay within these widths.

Normalization later overwrites all7,312 record bytes. The original checked VmFrame requires exact normalized records, virtual registers and memory outside the reserve; it does not require unused reserve cells to be zero. Thus residual model cells outside the records and register slots need no extra final erase. The unchanged later source-prefix erase remains part of the retained engine. A full proof would still need to establish these new boot facts, pointer relocation and exact model bounds.

## Conservative bounded cost

The largest measured exact model total is429,030. Before each symbol, range is at least2^24; therefore the range unit is at least39. Positive model weights are at least16, so the next range is at least624 and needs at most two byte renormalizations.

The explicit loop accounting gives4,418,640 instruction steps and a conservative17,674,560-cycle ceiling using at most four cycles per ordinary instruction; rounding to20,000,000 leaves margin. This is an analytical operational bound for the exact immutable codec and initialized model sequence, not a Lean theorem. It is independent of the secret and oracle once the boot frame/data hypotheses hold. Whole-keygen resource certification was not attempted for this rejected size result.

## Reproduction and limits

Run `node screen.cjs EXACT_R50Vm.lean > RESULT.replayed.json`. Two complete executions of the pure-JavaScript replay in the cloud V8 isolate produced byte-identical results. The local executor remained offline, so no Node host invocation or external assembler run is claimed.

The artifacts preserve the complete assembly, encoded words, range containers, interpreter, per-operation counts, memory checks and arithmetic bound. They contain no replacement full VM proof, complete Solution certificate, official verification receipt or submission. Existing qualified and partial proof artifacts remain unchanged.
