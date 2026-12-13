# R47 program architecture screen: compressed interpreted keygen

## Scope and decision

Read-only research; no branch mutation, submission, VM implementation, or Lean build.
The tested competitor baseline is pending upstream PR #804, source
`93f4b4519bf3466926d39ceea04ca5993f0bcc9e`, attributed to @yukonautominer.
It claims S=2758, A=20140, C=551600. It is not official acceptance.
This supersedes A=25114 from pending #800 as the useful comparison floor.

**Decision:** retain an interpreted-keygen experiment as a conditional program-size
fallback. Do not describe it as a large achieved gain. The concrete first gate is
whether a complete RV64 runtime engine can fit within 887 bytes while satisfying
the existing keygen cycle and memory bounds. That ceiling would yield 500 net
program bytes beyond #804 with the measured semantic container. A 1,000-byte
gain would leave just 387 bytes for the entire engine, which is an aggressive
unproven target. A full signing interpreter is not supported by the existing
cycle certificate.

## Reproduction

From this directory: `python3 screen.py`.

Inputs: `images804.json`; outputs: `results.json`.
The input contains exact concatenated machine-word arrays and named block lists
extracted from #804's Img.lean, ImgKeygen.lean, ImgSign.lean, and the four imported
S2795.Img constants. Counts match the PR: 941, 2584, 1151.

The Python semantic codec splits each original RV64IM instruction into opcode
template, registers, and scaled signed immediate. It independently compresses
the three byte streams with raw DEFLATE. The container includes an 18-byte
header and 4 bytes per opcode template. Decoding reconstructs and compares every
original 32-bit instruction in all three images. This is a representation-size
experiment, **not an existing on-machine DEFLATE decoder or interpreter**.

| Image | Native instructions | Native code | Existing data | Original image | Measured semantic container | Gross reduction before runtime engine |
|---|---:|---:|---:|---:|---:|---:|
| Keygen | 941 | 3764 | 198 | 3962 | 2377 | 1387 |
| Sign | 2584 | 10336 | 688 | 11024 | 6329 | 4007 |
| Verify | 1151 | 4604 | 550 | 5154 | 2989 | 1615 |

All sizes are bytes. Original total A=20140. The 198/688/550 existing data bytes
are retained, so their unchanged contribution cancels in the difference.
The runtime engine debt includes the interpreter, DEFLATE decoder, semantic
reconstructor, setup, any additional tables, address mapping, and alignment.
No runtime engine byte count or speed is measured here.

For keygen, the bare ordinary machine-word stream compresses to 2576 bytes with
raw DEFLATE, excluding header/decoder. The semantic container's 2377-byte count
already includes its opcode table/header and is the better measured target.

## Actual machine constraint

ShrincsGolf/Riscv.lean defines `fetch` using `image.code[(pc-0x1000)/4]`.
It never fetches an instruction from writable RAM. Decompressing the old
instruction image into RAM cannot execute it directly. The candidate would
need a native interpreter operating on the reconstructed virtual instruction
array. The pricing remains 4*image.code.length+image.data.length; source-level
abbreviations and sharing between three Lean image definitions do not avoid
per-image byte charges.

The apparent 4,007-byte signing reduction is not a feasible claim: its interpreter
has not been built and the timing constraint is much tighter than keygen.
Verify should remain native under the C=551600 limit.

## Exact current cycle bounds

These arithmetic values are recomputed from #804 IfaceSign.lean,
SkelParams.lean, Next60Num.hard_values, and KeygenTop.lean:

- Universal cycle limit: 68,719,476,736.
- Top-tree groups: 103; htL=22, htW=43; search hard cap=101364.
- trCyc(3)=103*226173+1000=23,296,819.
- trBl(3)=103*(4*(22*42+2)+5)+101364=483391.
- Keygen own-cycle bound: 90,299,119.
- Keygen guest step bound: 90,782,310.
- Keygen hard compression bound including final hash: 483,392.
- Keygen total with the existing 1,000-cycle margin: 153,141,079.
- Keeping native HASH costs fixed, 760 host cycles per old bounded own cycle
  could fit before accounting for a new boot cost. This is an arithmetic
  upper ceiling, not a measured VM slowdown or proof.
- Sign SG_TRY=1,826,889,700; SG_ONCE=153,268,849.
- Existing sign upper bound:
  2^26*260+26*SG_TRY+SG_ONCE=65,100,705,689.
- Remaining signing headroom: 3,618,771,047 cycles.
- Across 26 attempts and mTop=[859226,892151,1293503,1,605421], only 38 extra
  cycles per offered pair fit under the current bounds; 39 do not.

The keygen hard compression bound above is used for unconditional termination.
It is not the separate exponential-moment keygen budget and does not mean that
483392 average compressions would satisfy the challenge.

## First feasibility experiment and stop conditions

1. Assemble a native interpreter restricted to the 33 operation variants that
   actually occur in the extracted keygen image. Include all dispatch,
   decompression, setup, tables, and alignment in its byte count.
2. Before any expensive Lean proof, require total replacement size <=3462 bytes
   (old keygen3962 minus500): semantic code2377+existing data198 leaves887 bytes
   for the complete engine. Reject the 500-byte target if the engine exceeds
   that size. A different simpler codec may win after decoder cost is included.
3. Execute differential traces with the existing keygen on identical
   deterministic oracle answer streams; compare output, all HASH queries in
   order, and compression counts. Derive per-op and boot worst-case host-cycle
   bounds, not only average emulator timing.
4. Only after these gates, prove a general interpreter simulation lemma and
   transport the old keygen_sim/ProgOkP result. This should avoid re-proving
   cryptographic security, constant-sum/FTR coverage, and budget mathematics.

A tiny domain-specific microcode VM could outperform a generic RV64 interpreter,
but it is currently a hypothesis with no constructed encoding or instruction
count. Do not add speculative savings to the measured table.

## Proof obligations and practical limits

- Identical virtual register arithmetic including x0, 64-bit wraparound,
  signed immediate extension, and the exact MULHU/DIVU/REMU behavior used here.
- Exact original PC/jump and return semantics, including exceptions/termination.
- Identical input initialization and old stack/dataBase values in the virtual
  state, even though the physical compressed image has a new dataBase.
- A proved reserved RAM interval for the VM's register file and virtual code.
  The original keygen's scratch, heap, matched-search state, decompressed
  rodata, and stack must not overwrite it. This reservation is not established.
- Native HASH bridges preserve the exact bytes, ordering, returned values, and
  compression charge; interpreter execution must add no oracle calls.
- Proved decompressor correctness on the exact embedded bytes; no native_decide,
  sorry, or unverified external evaluation in the exported certificate.
- Export/comparator memory use remains a separate deployment risk. Transporting
  a compact general simulation theorem is preferable to expanding millions of
  interpreted instructions, but no memory certificate is supplied.

## Novelty and attribution

This screen is an additional representation/VM hypothesis relative to #804,
not a claim to its existing startup compression, runtime table synthesis,
shared prologues, fixed base pointers, or the S2758 security construction.
Those improvements belong to the attributed upstream authors. #804 already
claims A20140; #800's A25114 and previous two-byte prefix work are stale target
floors. The signature-level 48-byte structural experiment remains the more
ambitious lead; this program route is a conditional fallback.

## Source pointers

- https://github.com/Layr-Labs/shrincs.golf/pull/804
- https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/ShrincsGolf/Riscv.lean
- https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/submission/ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean
- https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/submission/ShrincsGolfCandidate/Match/Machine/IfaceSign.lean
- https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/submission/ShrincsGolfCandidate/Match/Machine/KeygenTop.lean
- https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/submission/ShrincsGolfCandidate/Match/Next60Num.lean

