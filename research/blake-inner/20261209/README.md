# Airbender BLAKE review checkpoint

Start with [REPORT.md](REPORT.md). The review compares registered-reference PR18 at `9b9a63d83013eff102d9f4a3fb264c9cf9633067` and ten-round draft PR20 at `ab8fe058803bbfff0ca60b26555a343258cc4bd6`.

The draft has two confirmed source-level profile-binding gaps: the production CPU Merkle alias still defaults to seven rounds, and five older program-prover inner transcript type arguments retain the same default. The proposed patch is uncompiled and has not changed the source PR. No proof forgery was demonstrated.

## Reproduce the arithmetic check

Requirements: Python 3 with standard-library hashlib, and a C++17 compiler named `g++`. From this directory:

```sh
python3 verify_hash_modes.py
```

The script reads the two preserved exact GitHub source headers under `registered/gpu/hash/native/hash.cuh` and `candidate/gpu/hash/native/hash.cuh`, extracts the compression constants and function bodies without changing their arithmetic, and compiles them as ordinary C++ on the CPU. It checks them against an independent Python model, itself cross-checked against `hashlib.blake2s` for full rounds. It writes `validation-results.json` and temporary compilation output under `validation-build/`.

This does not execute CUDA kernels, Rust, RV32, circuit constraints or a proof chain. The raw zero-length GPU stream helper is not the independent test wrapper. The report records the protocol reachability investigation of that difference.

## Reproduce the profile-binding patch check

In a separate Airbender checkout at the exact candidate commit, copy the proposed patch and run:

```sh
git apply --check proposed-pr20-profile-fix.patch
```

The recorded validation also applied it to temporary exact source copies. It was not compiled. [The regression notes](proposed-pr20-profile-fix-notes.md) describe tests that exercise the real default tree and affected proof helper paths, instead of only checking that a constant says ten.

## Evidence and scope

- `reviewed-sources.json` lists 131 repository/ref/path combinations from 146 verified local copies. Most source bodies are not duplicated in this research checkpoint; use their pinned source URLs and Git blob hashes to recover them. The two headers needed by the executable arithmetic check are included.
- `host-gpu-transcript.md`, `circuit-delegation.md`, and `recursion-boundary.md` contain the detailed source traces.
- `pr20-snapshot.json` records the source PR metadata at review time; its reported builds/tests were not independently rerun here.
- `findings.json` and `checkpoint.json` preserve the actionable status for another run.

Production release pins, deployed registries and PR20 were not changed. The next work is source-profile repair and candidate qualification, not a claim of a new security level.
