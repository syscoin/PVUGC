# Verifier prefix dictionary on accepted PR #732

**Candidate: S = 2760, A = 23676, C = 552000. Full verification is pending.**

This candidate retains every keygen/sign image and proof from accepted PR #732,
including its smaller verifier core. Its verifier startup uses the Q decoder
from PR #729 and the checked 119-byte TailLZ stream, whose one additional copy
reads from the already decoded table prefix. The nominal reduction is 65 bytes
from #732's verified A = 23741. This source package is not an accepting receipt.

## Exact base and proposed result

- Accepted source commit: `7fc93e1a61bb11674d343c3af63389b54a3a3fa7`.
- Submission Git tree: `c5f7606a93a78d0478ddcc615fbf552ea7e9869d`.
- [Official verified receipt](https://github.com/Layr-Labs/shrincs.golf/pull/732#issuecomment-7574202016), created 2026-12-10 03:42:17 UTC.
- The subsequent promoted commit `be3d45a31762833e078ad2fa5111e628f77be795`
  has the same submission contents.
- Candidate source tree SHA-256:
  `341d3761e1cb521981eefb9d8d8c80e998f5c7f46b171b0075157523a60ad788`.
- The digest covers sorted relative path, NUL, source SHA-256, newline records.

| Image | Accepted #732 bytes | Candidate bytes |
|---|---:|---:|
| Keygen | 5036 | 5036 |
| Sign | 12565 | 12565 |
| Verify | 6140 | 6075 |
| Total | 23741 | 23676 |

The verifier core is unchanged through instruction 1363. Its old 47-word boot is
replaced with a 55-word boot: 32 additional code bytes. Its data drops from 496
to 399 bytes, saving 97. The net reduction is 65 bytes. Compared with the same
Q decoder using PR #729's original 120-byte tail, the prefix dictionary saves
one further byte.

## Changes and proof boundaries

Five existing verifier modules change: `Img`, `Rod`, `VfBoot`, `VerifyTopStart`,
and `VerifyTop`. Three modules are added: `MtExpandQ`, `RodecQ`, and `TailLZ`.
Four checked import-header overrides are retained: `SearchChernoff`,
`SearchProb`, `SearchNode`, and `SearchAll`; each proof body exactly matches
the #732 source. `Solution.lean` and `claim.json` change only the artifact size.

All 965 unaffected base files remain byte-identical, including #732's keygen
and signing modules. No files are deleted. Every raw table and the old packed
data used by the signer remain unchanged. The latest verifier optimization does
not change the wire format, security construction, or HASH interface.

The new boot occupies these addresses:

| Block | Instruction index | Address |
|---|---:|---:|
| Packed middle-table expansion | 1364 | 0x2550 |
| First 103 raw words | 1379 | 0x258c |
| TailLZ | 1400 | 0x25e0 |
| Exit | 1417 | 0x2624 |

The entry JAL remains `0x550010ef`. The exit JAL at 0x2628 is `0xadcff06f`,
which targets #732's `VF_PC_unpack_sig` at 0x1904. Its encoding and decoding
were checked independently by the composing and decoder agents.

The full generic TailLZ module compiled and passed its axiom audit at SHA-256
`3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185`.
Its run theorem uses only `propext`, `Classical.choice`, and `Quot.sound`.
The relocated `VfBoot` source has SHA-256
`a4af2fac1e08c6ca30b9a4c2e18d279cd67db3bc09c96a29858ccc51b6b72135`;
its check against the combined #732 environment is pending.

The proposed startup proof has 7287 ordinary steps. The aggregate verifier bound
is `130 * 2263 + 250200 + 7286 = 551676`, leaving 324 cycles under 552000.
These are source-level proof bounds, not an accepting-run instruction profile.

## Reproduction and current checks

The unchanged source policy checker passes: **990 entries, 15,033,103 bytes,
no errors**. The complete package was independently reconstructed into a fresh
temporary directory and every resulting file matched. These checks do not
replace the complete Lean certificate and official verifier.

`inputs/` freezes the twelve overlay files. `inputs-manifest.json` records their
source hashes and provenance; `changed-files.json` lists all fourteen changed
paths and base/candidate hashes; `all-source-hashes.json` covers all 979 files.
Reconstruct into a fresh directory:

```sh
python3 reconstruct.py --checkout ../checkout --output /absolute/new/directory/submission
```

The reconstruction script checks the exact base Git tree and all frozen hashes,
refuses existing destinations, and never writes to the shared Git checkout.
`apply_verifier_changes.py` records the concrete source transformation excluding
the separately maintained `VfBoot` relocation. Its script is
`decoder/retarget732_vf_boot.py` in the parent proof workspace.

`non-machine-source-comparison.json` confirms 755 non-Machine modules match
the existing shared build byte-for-byte. The sole differing non-Machine file is
#732's runtime certificate adapter, `Match/SkelSolution.lean`, which supplies the
new frame arguments for its shorter signing routines. The common security
proofs can continue compiling unchanged.

See `status.json`, `policy-result.json`, and `reconstruction-result.json` for
the current evidence. Official verification and final certificate remain pending.
