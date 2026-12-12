# Keygen stable-insertion-sort screen

**Decision: close this route before implementation.** The exact replaceable
fill/merge-sort core is only 48 RV64 words, or 192 raw bytes, before paying for
an insertion-sort replacement. In the current VM2 container it contributes
833 Huffman bits (104.125 bytes). There is no separately linked comparison or
merge helper to remove. The whole 72-word `ms_twins` routine contributes only
158 bytes under the current Huffman books; an intentionally invalid experiment
that deletes the whole routine and recomputes the books saves 166 container
bytes. A real replacement also needs code, data and relocation work.

This fails the requested hundreds-of-bytes research objective. No assembler,
Lean build, candidate modification or qualification run was started.

## Exact scope and provenance

The examined guest is the 914-word keygen based on public #809,
`54398711633e6cc4ed9c821c6c32f5474100f076`. The current coherent helper source
tree is `ae01d0ccdd77034c62776ee4bdcecff4061608dc99034d3968ddb94dac895926`.
The examined VM2 code is 796 bytes, SHA-256
`5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a`;
its data is 2,550 bytes, SHA-256
`24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391`.

The original sorter, tables, caller proofs and codec remain credited to their
existing source authors. `SOURCE-PINS.json` records every actual source path,
byte count and SHA-256; `inputs/` preserves exact copies. This report describes
a new bounded screen, not a new implementation of that existing code.

## Executable boundary

`ImgKeygen.CODE_ms_twins` is exactly guest words 495 through 566. The actual
source relation `SrCall.code_twins` is `CODE_ms_twins.drop 6 = CODE_sort`.
The Python screen independently compares these literal sequences.

| Region | Words | Raw bytes | Existing fixed-book bits | Invalid empty-deletion saving after recomputing books |
|---|---:|---:|---:|---:|
| Setup and shared `ms_base` call | 6 | 24 | 120 | 17 bytes |
| Pointer fill and merge sort | 48 | 192 | 833 | 110 bytes |
| Adjacent duplicate marking and return | 18 | 72 | 311 | 40 bytes |
| Whole `ms_twins` | 72 | 288 | 1,264 | 166 bytes |

The five-word `ms_base` routine is used by other search operations, so it is
not sort-only removable code. `SrSort`, `SrSortBlk`, `SrSortRun` and related
modules contain proofs, not additional executable sort helpers. Comparator
instructions are inline. The routine contains no `ECALL` instruction.

The empty-deletion numbers are codec sensitivity diagnostics only. They omit
the replacement, do not repair branches or calls, and are not executable
candidates. They are not a universal bound on every possible global
codebook redesign. They are enough to show that the requested local sorter
replacement has no credible 200-byte contribution in this container.

## Comparator and observable effects

The key of a 24-byte entry is the unsigned 128-bit lexicographic pair formed
by its first two 64-bit words. In source it is
`firstWord.toNat * 2^64 + secondWord.toNat`. The third word is metadata.
The merge predicate is `key x ≤ key y`, so the left entry wins an equality.
The initial pointer list follows entry order. An insertion replacement would
therefore have to shift only entries whose keys are **strictly greater**, to
retain the current order among equal keys.

The caller needs more than a permutation. After sorting, the tail compares
neighbors and sets entry byte 22 to one for every entry whose key occurs at
least twice. Other entry bytes remain unchanged, and `x17` reports whether
any duplicate exists. The current correctness theorem covers empty and
singleton lists as well as successful and rejected search paths.

A direct quadratic duplicate checker would change the requested stable-sort
boundary. It might eliminate the scratch sorting result, which is not part
of the caller's exported postcondition, but it would be a separate algorithm
hypothesis. Even the optimistic whole-routine deletion above is below the
material container objective; this screen does not promote that variant.

## Actual keygen sizes and all-path schedule envelope

Keygen calls the table-3 search once through `KeygenTree.kg_htTree_spec`.
Its table has 206 nonce leaves and 410 non-root nodes. The lazy twin scan
visits each non-root node at most once; the batch phase has at most one tail
sort for each such node. Early termination can omit work. The resulting
conservative envelope is at most 820 sorter calls.

| Depth | Kind | Nodes | Maximum lazy length | Maximum batch length |
|---|---|---:|---:|---:|
| 1 | Join | 2 | 7,183 | 14,366 |
| 2 | Join | 4 | 1,492 | 2,984 |
| 3 | Join | 8 | 543 | 1,086 |
| 4 | Join | 16 | 274 | 548 |
| 5 | Join | 32 | 134 | 268 |
| 6 | Join | 64 | 115 | 230 |
| 7 | Join | 78 | 112 | 224 |
| 7 | Leaf | 50 | 12 | 12 |
| 8 | Leaf | 156 | 12 | 12 |

Summing `m*(m-1)/2` over these maxima gives 59,016,206 lazy comparisons and
236,073,482 batch comparisons: **295,089,688 total**. These maxima do not
assert that one oracle attains every row simultaneously. They provide a
conservative source-level envelope for a prospective all-input proof.
`NODE-BOUNDS.json` lists every individual node, and `RESULT.json` records
the sums. This computation has not been turned into a new Lean theorem.

The pointer arrays are at `0x13a000` and `0x15c000`, ending at `0x17e000`.
Each has room for 17,408 pointers. The largest table-3 list needs 114,928
pointer bytes and spans 344,784 entry bytes. The wrapper saves one return
word at `T.F+120`. A drop-in insertion sorter could use the first scratch
array, but its full memory and register frame would still need a new proof.

## Cycle consequence

The exact current source constants evaluate to:

| Quantity | Value |
|---|---:|
| `trCyc 3` | 23,296,819 |
| `(htShape 3).hard` | 101,364 |
| `trBl 3` | 483,391 |
| `msCyc 3` | 67,000,000 |
| `KG_STEPS` | 90,782,310 |
| Current original-native cycle ceiling | 153,141,079 |
| Current conservative VM2 cycle ceiling | 11,683,683,911 |
| Strict contest limit | 68,719,476,736 |

The current VM2 proof charges 128 host cycles per guest step, in addition to
the unchanged hash cost. Its available slack allows another 445,592,131
guest steps under that same conservative transport. Adding only two guest
instructions per comparison in the envelope above, while retaining the
old whole-program ceiling, already produces 87,226,644,039 host cycles.
An actual insertion loop needs additional comparison, shifting, control and
linear setup work. This does **not** prove that insertion sorting cannot fit:
the node envelope and transport are conservative, and a native escape or
tighter per-handler proof would be a different design. It means cycle
headroom cannot simply be assumed for the interpreted guest.

For a direct native routine, the same 16-instruction-per-comparison
illustration is only 4,874,576,087 cycles before additional linear work,
showing why the original intuition had merit. Neither illustration is a
new executable cost certificate. The code-size gate already rejects this
research lane without paying for that substantial new proof work.

## Reproduction and retained result

Run `python3 screen.py` in this directory while the exact source paths in the
script are available. It copies and hashes the actual inputs, checks the
72/66-word source equality and exact 914-word image location, extracts all
560 table words, reproduces the three canonical Huffman streams, verifies
their exact prefix in the frozen VM2 data, computes the source-level bounds,
and writes `RESULT.json`, `NODE-BOUNDS.json` and `SOURCE-PINS.json`.

`screen.log` is the actual successful Python output. The screen creates no
candidate or compiler artifact. A later loss of the live source tree can be
handled by adjusting only the input root to the exact saved snapshots;
their hashes must continue to match the recorded pins.

The next useful program experiment needs a larger removable executable
boundary than this sorter. This report is retained so that a later run does
not restart the same undersized replacement or mistake the invalid deletion
numbers for an improvement.
