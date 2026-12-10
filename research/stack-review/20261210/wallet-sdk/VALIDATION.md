# Validation reproduction

The immutable source copies are listed in `source-manifest.json`. They are
verified as Git blobs before staging. `prepare_frame_validation.py` copies the
inputs and supplies the official ethers 6.17.0 UMD distribution through an ESM
shim. The script also replaces the journal's Noble SHA-256/hex imports with
Node crypto equivalents in the disposable copy; no journal algorithm or
subject source snapshot is changed. This is not a full dependency-resolved
Noble/mobile/controller integration run.

The local WASM inherited from the earlier reproduction was accepted only after
its SHA-256 matched current `private-signer-pin.mjs`:
`d36a88f85b59db09f7607192a9de6ed2c805262c835ee8421e317146cda958aa`.

Stage with `python3 prepare_frame_validation.py /absolute/path/private-signer.wasm`.
Then change into `isolated-run` and use a disposable execution context. The
recorded environment used Linux user/network namespaces, no inherited
environment variables, Node 24.22.3 and Node filesystem read permissions scoped
to the staged tree. No npm installation, outbound network, or credentials were
available during subject execution.

```bash
unshare --user --map-root-user --net env -i PATH=/usr/bin:/bin \
  /opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin/node \
  --permission \
  --allow-fs-read=/workspace/scratch/31fac76ec1a4/stack-review-20261210/wallet-sdk/isolated-run \
  --test --test-isolation=none \
  scripts/shrincs-dev/eip8141-frame.test.mjs \
  scripts/shrincs-dev/eip8141-native-account.test.mjs \
  scripts/shrincs-dev/eip8141-private-rpc.test.mjs \
  scripts/shrincs-dev/eip8141-tank-payment.test.mjs \
  scripts/shrincs-dev/eip8141-call-request.test.mjs \
  scripts/shrincs-dev/eip8141-replacement.test.mjs \
  scripts/shrincs-dev/eip8141-slot-persistence.test.mjs
```

Result: 31 tests, 31 passed, zero failed, zero skipped, approximately 2.78 seconds.
`validation-frame-tests.txt` is the complete successful output. Early staging
attempts identified missing local fixture files and shim exports; those were
harness setup failures, not reported subject defects. The final invocation
contains all seven suites together. No further optional tests were run after
this result.

Actual signed proof construction and verification used WASM. RPC, balances,
canonical headers and tank receipt integration use the upstream test mocks.
Consequently this result cannot establish real OS tank state-gas sufficiency,
actual deposit/withdrawal balance backing, public deployment readiness or
physical-device storage durability.
