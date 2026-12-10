# PairEJ3 inactive shadow-output recovery

This private archive preserves only twelve real generated proof-output files. It contains no candidate sources, logs, original check receipts, shared cache, credentials, configuration, or symlinks. Those source/check records remain separately available.

## Restore without touching live links

1. Verify the archive SHA-256 against its external capture receipt, then run `zstd -t ARCHIVE.tar.zst`.
2. Create a new empty recovery directory, outside every active build or submission. Do not extract over the original shadow artifact directory or any directory containing links.
3. Extract into the empty directory: `zstd -dc ARCHIVE.tar.zst | tar -xf - -C recovered-shadow --no-same-owner --no-same-permissions`. Every archive member was checked to be a regular file with a relative, non-traversing name.
4. Read `MANIFEST.json`. For every entry in `files`, check the byte length and SHA-256 of `artifacts/` followed by its `relative_path`. There must be exactly twelve artifact files. The only other members are `MANIFEST.json` and `RECOVERY.md`.
5. Before any diagnostic reuse, verify the exact Lean compiler, proposal sources, original check-receipt hashes, and direct-import object hashes recorded in the manifest. The six `.olean` hashes were matched to actual successful direct-Lean receipts. The six `.ilean` files were captured as unchanged associated outputs.

## Scope and later retirement

These outputs came from the isolated bounded PairEJ3 checks and audit, not the later normal Lake build. There are no Lake traces in this archive. Do not copy these objects into the shared Lake cache or a public source submission. Normal source/dependency validation, complete Solution compilation, and final axiom auditing remain required.

No file was deleted by capture. Retirement of inactive originals is a separate authorized action after durable saving. Any such action must match only the twelve recorded regular files by path, identity and hash; the 877 ignored links and all shared outputs must remain untouched.
