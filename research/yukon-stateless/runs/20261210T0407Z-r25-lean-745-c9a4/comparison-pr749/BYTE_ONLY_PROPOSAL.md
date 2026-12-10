# Pending #749: bounded two-byte keygen proposal

## Status and scope

**A byte-only improvement was found; no modified Lean certificate exists.** The proposal applies to exact upstream head `943c543bac225a5e1a8f6c472a5406c487f87271`, submission `c16efe5f-36e6-43ff-8ba6-28939c4a1215`. Its claimed S2759 result remains unverified in this analysis. This scan did not refresh upstream acceptance status, retarget R25, launch Lean, change a candidate source, or generate another submission package.

The bounded search considered 12 startup variants and 440 algebraic direct/quotient encodings for the 96 keygen words. It also rehashed all 967 files in the isolated upstream snapshot and matched its pinned manifest.

The sole surviving proposal saves **two stored bytes in keygen**, at a cost of **10 additional ordinary startup instructions/cycles**. No verifier or signer saving is claimed.

## Proposed data change

In the pinned `Match/Machine/ImgKeygen.lean`, change only the embedded payload selection, conceptually:

```lean
-- Current stored payload:
def kgPacked : List Byte := (kgData.drop 16).take 228

-- Byte-only proposal:
def kgPacked : List Byte := (kgData.drop 16).take 226
```

This is a proposed runtime-byte change, not a complete source patch: the decoder's effective stream, loading facts, finite checks, and startup step theorems would also need to be updated and kernel checked.

| Quantity | Pinned source | Proposal |
|---|---:|---:|
| Stored keygen data | 228 bytes | 226 bytes |
| Keygen image size | 5,176 bytes | 5,174 bytes |
| Combined A, with other images untouched | 25,264 | 25,262 |
| Data base | `0xffff10` | `0xffff10` |
| Decoder loop steps | 2,002 | 2,012 |
| Complete startup steps | 2,026 | 2,036 |
| Continuation PC | `0x1004` | `0x1004` |
| Continuation sp and x15 | `0xfffd00` | `0xfffd00` |

All machine instructions and their addresses are retained. The claimed C551800 verifier bound is unchanged because this proposal only affects keygen. This does not establish a new complete S/A/C certificate.

## Why the omitted bytes can be replaced by zero fill

The omitted stored bytes are both `0x80`, at full-stream offsets 242 and 243, physical addresses `0xfffff2` and `0xfffff3`. They encode zero table words.

The actual loading contract starts from zero memory. It writes the image and then the declared input buffers; the keygen secret key is at the low-address buffer. With either 228 or 226 stored bytes, the contract's formula

```text
dataBase = 16 * floor((2^24 - data.length) / 16)
```

gives `0xffff10`. The two omitted locations therefore contain zeros rather than shifting the payload or changing sp.

The fixed tail patch already writes `0x80808080` as a word at `0xfffff4` and as a dword at `0xfffff8`. Together these supply eight consecutive `0x80` bytes at full-stream offsets 244 through 251. After the unchanged prefix and tail restoration, the effective stream is:

```text
kgData.take 242 ++ [0, 0] ++ replicate 8 0x80
```

It is 252 bytes long. The first changed decoded word now consumes `[0, 0, 0x80]` instead of one `0x80`. The two zero groups leave the accumulator unchanged. The terminating `0x80` still produces the zero word through the decoder's existing quotient branch. The remaining seven zero words consume the seven subsequent patched terminators.

The loaded word at `0xfffff0` changes from `0x80808048` to `0x8048`; the corresponding loading and restoration lemmas must reflect this. Treating the old `PackedAt` premise as unchanged would be incorrect.

## Output, termination, and padding checks

The independent helper interprets only the actual fixed startup instruction words. It reproduced both original baselines before checking the proposed variants:

- Original keygen: 2,026 instructions, expected continuation, all 768 table bytes correct.
- Original verifier: 14,360 instructions, expected continuation, every declared decoded table byte correct.

For the proposed 226-byte keygen payload:

- All 96 64-bit table words, comprising 768 bytes, equal the pinned `kroWords`/`kroBytes`.
- Every continuing dword satisfies the source decoder's strict output-pointer/input-pointer inequality. The smallest positive gap is **3 bytes**.
- The final input read ends at `0xfffffc`, below the memory limit.
- The last table write ends exactly at `0x1000000`; its last accessed byte remains in range.
- The decoder terminates after the intended 96 words and reaches `pc = 0x1004`, `sp = 0xfffd00`.
- All observed loads and stores satisfy their width/alignment bounds.
- The complete startup costs 2,036 ordinary instructions. This agrees independently with the decoded-word cost sum, 2,012, plus the unchanged 24 setup/exit instructions.

The existing top-level step allowance retains **seven steps of arithmetic margin**:

```text
2036 + 7 + 50 = 2093 <= 2100
```

The seven instructions are the existing `KeygenTopP.k0` continuation block; the 50-step reserve and 2100 allowance are taken from the pinned `KeygenTop.lean`. This is a checked arithmetic observation, not a rebuilt top-level theorem.

## Exact register and frame limits

The replay begins with the image loaded into fresh zeroed byte memory, x2 equal to its computed data base, and all other registers zero. Low-address inputs are the **all-zero concrete instance**.

At the proposed continuation, all 32 registers equal those of the original concrete replay. The only nonzero registers are:

| Register | Value |
|---|---|
| x2 | `0xfffd00` |
| x5 | `0x1000000` |
| x6 | `0xffffffffffffff80` |
| x15 | `0xfffd00` |

The replay observes 102 writes, all within `[0xfffd00, 0x1000000)`; none touches memory outside the output-table region. Reads range from `0xffff00` through the exclusive end `0xfffffc`, so this concrete trace does not read the low-address secret-key buffer.

These are exact observations of the checked concrete startup execution and its instruction footprint. **They are not a Lean theorem quantified over all secret keys, arbitrary initial machine states, or an arbitrary memory frame.** The helper is a small independent RV64 subset interpreter with bounds and alignment checks, not the trusted Lean kernel or the official isolated verifier. It runs no oracle calls and does not execute the complete keygen, signer, or verifier.

No claim is made here about complete program correctness, admission, security, accepted score, or the final certificate. A later implementation must preserve the full required postcondition and frame and pass its complete kernel/axiom checks.

## Rejected nearby changes

| Checked change | Result |
|---|---|
| Remove one trailing keygen payload byte | Correct startup, one-byte saving, +5 cycles; dominated by the two-byte proposal. |
| Remove three trailing keygen payload bytes | Corrupts a nonzero decoded word and eventually attempts a load at `0x1000000`. |
| Remove four trailing keygen payload bytes | Moves dataBase to `0xffff20`; the unchanged tail patch attempts an invalid store. |
| Shorten direct/quotient encodings of individual keygen words | No shorter valid encoding among the 440 algebraic alternatives checked. |
| Remove one or both leading zero groups of the verifier stream | The unchanged nibble-tail loop overruns its output boundary. |
| Remove one through three final unary-padding bytes | Fails fixed-tail termination and, in some cases, changes decoded data. |
| Remove the final verifier data byte | Changes the last two decoded bytes. |

The verifier's apparent leading-zero redundancy is therefore not a valid byte-only saving with its fixed instruction sequence and tail endpoint.

## Reproduction and source pins

From the research workspace:

```sh
python transport/pr749/byte_only_scan.py > transport/pr749/byte-only-scan-results.json
```

The helper reads the isolated `source/` snapshot next to it, checks its manifest, and prints the complete result. It does not write to the snapshot, R25, the shared checkout, or a Lean cache.

Artifacts:

- `byte_only_scan.py`: SHA-256 `7536789a3168053ba63d64eaf2065c5eac6473d3a9cbf966fd927d03768cacc9`.
- `byte-only-scan-results.json`: SHA-256 `f7f970755966a26e2a41a8ccd0b6df4e1e6a9bf993b233894e7da29a38bea8bc`.
- Original source tree SHA-256: `63a90f09bcb9b0856b665a87a6cfa8bcd71d078528389cece6b9be455b6d8bd2`.
- Original 228-byte stored payload SHA-256: `b2c8c60297209485b70e59af5bfc483157b4faa82a516de2b680c9ac962a2264`.
- Proposed 226-byte stored payload SHA-256: `4385781c1f91a0e1b2932981a19cc669f34ae451acd74a46ac2fd16421ef0216`.

Direct pinned sources:

- [Upstream PR #749](https://github.com/Layr-Labs/shrincs.golf/pull/749)
- [Image and stored stream](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean)
- [Prefix and tail restoration](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/KgPrefix.lean)
- [Decoder semantics, bounds, and cost](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/KgDec.lean)
- [Top-level keygen allowance](https://github.com/Layr-Labs/shrincs.golf/blob/943c543bac225a5e1a8f6c472a5406c487f87271/submission/ShrincsGolfCandidate/Match/Machine/KeygenTop.lean)

