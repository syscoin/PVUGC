# Yukon stateless signature research

## Goal

Find a genuinely stateless, hash-based SLH/SHRINCS-style signature with a complete fixed size of **2,499 bytes or fewer** under the current [Yukon shrincs.golf contract](https://github.com/Layr-Labs/shrincs.golf). A modified scheme is not automatically standardized SLH-DSA.

This branch is the durable checkpoint for Jagdeep Sidhu's recurring research task. It contains research in progress, including unsuccessful directions and incomplete proofs. The current lead repair target is the dot's 2,490-byte structural preflight, which fails its recorded security screen. The 2,761-byte packet remains a separate reference. Both are models, not complete cryptographic implementations or accepted entries.

## Resume here

1. Read [STATUS.md](STATUS.md) and [checkpoint.json](checkpoint.json) at the latest remote branch head.
2. Read [RUNBOOK.md](RUNBOOK.md) for checkpoint and concurrent-run handling.
3. Read the latest relevant run record, then continue its first unfinished step.
4. Treat [the recovered preflight](baselines/2761-preflight/README.md) as historical input with its stated limitations.

Repository: `syscoin/PVUGC`  
Research branch: `research/yukon-stateless-20261209`  
Write scope: `research/yukon-stateless/`

The user authorized a dedicated research PR and ongoing checkpoint commits during and between runs. Save new work on this branch without needing another confirmation. External Yukon submission is a separate action.

## Leading repair target

The user directed research to repair the newer sub-2,500-byte candidate without lowering the required security, or find another construction. Start with the [2,490-byte structural preflight](baselines/2490-structural-preflight/README.md) and [repair plan](candidates/2490-repair/PLAN.md). Its two-disclosure coverage is the first gate; the remaining challenge obligations still apply.

- [Original 2,490-byte preflight ZIP](baselines/Yukon-2490-structural-preflight.zip).
- [Thirteen extracted original files](baselines/2490-structural-preflight/).
- [Provenance and SHA-256 manifest](provenance/2490-structural-preflight.json).

## Preserved 2,761-byte starting material

- [Original ZIP](baselines/Yukon-2761-preflight.zip), preserved byte-for-byte.
- [Nine extracted original files](baselines/2761-preflight/), including Lean arithmetic, three Python programs, and recorded outputs.
- [Provenance and SHA-256 manifest](provenance/2761-preflight.json).

The imported output files are prior-run evidence. Importing them does not mean the commands were rerun. Keep these baseline files unchanged; put new work under `candidates/`, `proofs/work-in-progress/`, and `runs/<unique-run-id>/`.

## Success criterion

A small layout is provisional until the exact implementation has the required completeness, strong-unforgeability, resource, and termination proofs, and the official verifier passes against the pinned contract revision. Record modeled, measured, formally proved, and officially accepted results separately. Yukon's classical single-user random-oracle certificate alone does not establish quantum, multi-user, or concrete-hash security.

Checkpoint publication preserves work; it is not itself a cryptographic advance.
