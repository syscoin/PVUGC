# Lean 4.33.1 static-library recovery

This private archive contains exactly the twenty `.a` files from the authorized inventory, plus this note and MANIFEST.json. It contains no `.so`, compiler executable, generated IR, source, credential, configuration, symlink, or other native input.

## Verify and restore

1. Match the complete archive SHA-256 to its external capture receipt and run `zstd -t ARCHIVE.tar.zst`.
2. Extract into a new empty temporary recovery directory with no pre-existing symlinks: `zstd -dc ARCHIVE.tar.zst | tar -xf - -C recovered-static --no-same-owner`. The twenty archive paths are relative to the original workspace root and start with `toolchain/lean-4.33.1-linux/lib/`.
3. Check every path, byte count and SHA-256 against MANIFEST.json. The only other archive members are MANIFEST.json and RECOVERY.md; every member was verified to be a regular file.
4. Before restoring into an installed toolchain, establish the exact Lean 4.33.1 release identity, stop any conflicting mutation of the target paths, and check all target ancestors are real directories. Never write through a symlink. Copy only the twenty inventoried files, preserve their recorded modes, and rehash every destination. Do not overwrite a different toolchain revision.

## When restoration is required

The recorded source-specific assessment excludes static linking only for the exact current module build, direct Solution check, and direct final axiom audit. It does not cover arbitrary future targets. Restore these exact libraries before native executable builds, cache utility regeneration, official setup helper builds, newly introduced precompiled imports, or any other operation that links them. The original full release archive URL and SHA-256 are also recorded as an independent recovery source.

Capture changed or deleted no original file. Durable saving and separately authorized retirement are later operations. Any retirement must match only these twenty regular files by exact path, identity and hash; leave shared libraries, IR, source and every other toolchain file intact. This archive is recovery material, not a proof certificate.
