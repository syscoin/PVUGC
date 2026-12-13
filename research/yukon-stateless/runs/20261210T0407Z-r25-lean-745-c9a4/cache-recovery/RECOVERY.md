# R25 compiled-cache recovery checkpoint

This archive contains partial, completed compiler artifacts. It is NOT a certificate,
a successful full Solution build, an axiom audit, an accepted submission, or an
official verification result.

Restore only after reconstructing the exact frozen candidate source tree from its
separate published source checkpoint, using Lean 4.33.1 (commit
819816b2e0a3bf405af45ae5c7af2491d8f5bee6), trusted contract commit
3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2, and all dependency pins in MANIFEST.json.
Compare SOURCE-HASHES.json and the recorded tree hash before reusing anything.

The archive contains .lake/build candidate files plus this metadata. It contains no
candidate source repository, .git directory, toolchain binary, standard dependency
cache, setup JSON, credentials, or configuration copy. Small generated C files and
their real hash files are included because the successful Lake traces declare
them as outputs. No placeholder .olean files were created.

The .tar.zst is a standard tar stream compressed as concatenated single-thread zstd
frames, one completed module per frame, with metadata and the sole tar end marker
in the final frame. This allowed changed modules to be omitted without uncompressed
staging. Use a normal zstd decompressor supporting concatenated frames and tar.

1. Verify the archive SHA-256 against the separate receipt and run zstd --test.
2. Inspect MANIFEST.json. Verify every artifact hash before installing it.
3. Reconstruct and independently validate the exact source/toolchain/dependencies.
4. Restore the archived .lake/build paths into that matching checkout.
5. Run the normal pinned Lake build/hash checks. Let Lake rebuild any mismatch.
   Do not rewrite .hash/.trace files or suppress checks to force cache acceptance.
   Absolute paths in genuine traces may differ after recovery; Lake decides reuse.
6. Finish the complete Solution/certificate build and final axiom/source-policy
   audit. Hosted verification and acceptance remain separate, still pending.

Selection used successful non-synthetic traces, exact frozen source SHA-256s,
declared output-hash agreement, conservative source/import/output timestamps,
recursively current candidate prerequisites, pinned clean external packages, and
absence from the active compiler process list. These are cache recovery safeguards,
not proof of complete candidate correctness. Per-file SHA-256s were checked before
and while streaming, followed by unchanged source/dependency/artifact checks.
Changed modules and their dependents were omitted.

The cache's private/server/compiler outputs are opaque build artifacts; use only
with normal Lean/Lake integrity and final audit checks. Build state may advance
after this checkpoint and that does not make this partial archive complete.
