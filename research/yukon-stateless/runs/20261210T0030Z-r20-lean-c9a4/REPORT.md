# R20 Lean proof work: keygen decoder checked

This checkpoint contains compiled Lean proofs. It is not a complete contest certificate and makes no official record claim.

## Verified locally

The official Lean 4.33.1 compiler and pinned dependencies are installed; the trusted contract library build completed successfully (2712 jobs).

`DecoderTrace.lean` proves all 7489 ordinary instructions of R19's appended keygen decoder using the actual contest `Steps` relation and upstream kernel-checked symbolic executor. It restores the declared registers and complete memory overlay, including zeroed scratch, while untouched memory remains arbitrary. The additional entry jump and concrete loaded input connection are separate integration steps.

`FiniteMemory.lean` and `MemoryBridge.lean` connect finite checks to equality of actual complete machine memory/state. `LoadingBridge.lean` proves that actual `writeBytesAsWords` and `initialState` correspond to finite word overlays for every declared input, including partial final words. `ConcreteLoading.lean` checks packed/raw lengths and proves input memory and support properties for arbitrary secret keys/messages.

The five transport/relocation modules in `proofs/ShrincsGolfCandidate/R19/` compiled. The transport axiom audit contains only permitted `propext`, `Classical.choice`, and `Quot.sound` dependencies.

## Active work

The 60271-step signing decoder is being checked in bounded chunks. Concrete loading, decoder entry and return connections remain to be completed. `generate_replay.py` reproduces 101 image-dependent proof modules in a new namespace while preserving the original sources. Their first instruction is handled by the decoder; the continuation starts at 0x1004. The replay endpoints are being built; generated code is not yet verified.

A complete `Solution` certificate and its axiom audit are still required before upstream submission. R19's experimental S=2760, A=27859, C=552000 dimensions remain unqualified.

## Provenance

Candidate bytes: syscoin/PVUGC `7e2fd1b4e5203ae1da925af2038356bd8a3f541e`, run `20261210T0004Z-r19-promoted-c18f`.

Upstream source: Layr-Labs/shrincs.golf `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`.

Lean 4.33.1 compiler commit: `819816b2e0a3bf405af45ae5c7af2491d8f5bee6`. Environment evidence includes archive hash, manifest revisions, and successful build-log hashes. Project pins and trusted files remain unchanged.
