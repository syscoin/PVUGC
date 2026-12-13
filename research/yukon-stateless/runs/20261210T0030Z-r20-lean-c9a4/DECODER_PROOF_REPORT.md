# R19 decoder proof: completed component

Both concrete R19 startup decoders are proved against the pinned upstream RISC-V
`Steps` relation and have passed the Lean axiom audit. This report covers the
decoder component. The complete candidate certificate and official submission
verifier are separate integration obligations.

## Exact exports

All decoder exports below are in namespace
`ShrincsGolfCandidate.S2769.Machine.R19.Decoder`.

| Export | Appended instructions and cycles | Result |
| --- | ---: | --- |
| `keygen_steps_restored` in `DecoderTrace.lean` | 7,489 | Exact original table, cleared scratch, and original first-instruction register result |
| `sign_steps_restored` in `SignTrace.lean` | 60,271 | Exact original table, cleared scratch, and original first-instruction register result |

The signing theorem is:

```lean
theorem sign_steps_restored (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      60271 60271 (signTarget.toState s signReturn)
```

The key generation theorem has the same shape with `keygenDecoderImage`,
`keygenInitial`, `keygenTarget`, `keygenReturn`, and counts `7489 7489`.

These are universal in the fallback machine state. Memory outside the explicit
finite footprint and unrelated machine metadata are preserved. The local image
contains the exact 37 decoder instruction words; the separately checked
`DecoderPrefix` transport module relocates it into the candidate image and adds
the entry jump. The corresponding full prefix counts are 7,490 and 60,272,
ending at the original body's address `0x1004` after executing the effect of its
original first instruction.

## What is checked

The key generation proof uses 30 bounded symbolic paths. The signing proof uses
471 bounded paths: 470 paths of 128 instructions and one path of 111. Every path
is connected to the actual upstream machine semantics through `pathRun_sound`.
The witness generator is untrusted: every resulting symbolic path equation is
checked by Lean's kernel.

Signing uses small local memory overlays to avoid carrying all 1,540 target
words through every instruction. The checked generic overlay lemmas connect
each local path to its complete prior machine state. `SignCoverage00` through
`SignCoverage15` prove that every resulting overlay key belongs to the target
footprint. `SignValues.lean` checks all target values in 97 blocks of at most 16
words. `AgreementChunks.agreesWith_of_blocks` reconstructs the complete value
agreement by symbolic list induction; it does not recompute a giant flattened
list equality. `sign_final_eq` then establishes equality of the complete final
machine states.

The original program body and its total execution budget are not re-proved by
these decoder theorems alone. The candidate loading bridge, relocation,
continuation correctness, global budget, and exact submitted source-tree checks
belong to the complete certificate integration.

## Successful checks and provenance

Pinned Lean: official Lean 4.33.1, commit
`819816b2e0a3bf405af45ae5c7af2491d8f5bee6`.

Original program source pin:
`Layr-Labs/shrincs.golf@3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`.

R19 source pin:
`syscoin/PVUGC@7e2fd1b4e5203ae1da925af2038356bd8a3f541e`, under
`research/yukon-stateless/runs/20261210T0004Z-r19-promoted-c18f`.

| Check | Exit | Wall time | Maximum resident memory |
| --- | ---: | ---: | ---: |
| Final signing trace batch, `SparseSign15.lean` | 0 | 208.522 s | 4,580,216 KiB |
| Final target-value blocks, `SignValues.lean` | 0 | 317.397 s | 2,989,816 KiB |
| Final restored signing theorem, `SignTrace.lean` | 0 | 25.775 s | 2,638,928 KiB |
| Signing axiom audit, `SignAxioms.lean` | 0 | 154.079 s | 2,954,932 KiB |
| Key generation axiom audit, `CheckedAxioms.lean` | 0 | 2.325 s | 3,461,096 KiB |

The corresponding logs and status JSON files are adjacent to the source files.
Coverage logs, status JSON files, and compiled objects are in the sibling
`transport` directory. All 16 coverage groups passed.

The successful source hashes for the final signing modules are:

```text
SignValues.lean
ae643e0e95d2961d147edc5858c3c7741d2def9ad870fff1700d146b57006a2e

SignTrace.lean
669de827a9b0d71d36ce94100451f06c412b466d2429f9218c23605b54fef77a

SignAxioms.lean
5cc6e2751c2e55d567b35258a92edd11b7e26cee17b6b2e818efa2f502100d93
```

`#print axioms` reports only `propext`, `Classical.choice`, and `Quot.sound`
for the signing and key generation execution theorems. `sign_final_eq` uses
only `propext` and `Quot.sound`. The audited theorems do not depend on
`sorryAx`, a native-decide axiom, or an added assumption.

## Reproduction and packaging

`run_lean.py` runs the pinned compiler with the exact upstream dependency path,
one Lean worker, and a 6,000 MiB Lean memory setting. It records the checked
source hash and exit code. With the dependency modules already compiled:

```bash
python3 run_lean.py SignValues.lean
python3 run_lean.py SignTrace.lean
python3 run_lean.py SignAxioms.lean
```

`generate_sign_restoration.py` reproduces all 16 coverage modules plus
`SignValues.lean` and `SignTrace.lean` byte for byte. The isolated reproduction
check is recorded in `restoration-generator-check.json`. The checked live
sources were not rewritten for that check.

Keep `SignValues.lean` separate when packaging to preserve the bounded memory
use. The two small `AgreementChunks` theorems can be merged into the helper
module after `LocalOverlay`; this creates no new declaration dependencies.
Failed and interrupted exploratory checks remain under `attempts` for audit
history and are not part of the actual proof import closure.
