# Reproduce the Core verifier-lane review

Reviewed Core head: c5d311c65c8be21304c98de826121eb80013c746. Base: dabb0c633c55a022d466755592f9ea58c1d15cb6.

Files: sha_primitive_regression.cpp, lane_differential.cpp, source-manifest.json, results.json, core-review.md and zkos-review.md. Results are correctness checks, not benchmarks. Source/dependency copies are fetched from the original repository and verified against source-manifest.json; they are not duplicated here.

## Materialize pinned sources

From this directory, with Python 3 and network access to public GitHub:

```sh
python3 - <<'PY'
import hashlib, json, pathlib, urllib.request
root = pathlib.Path('.')
for row in json.loads((root/'source-manifest.json').read_text()):
    url = 'https://raw.githubusercontent.com/syscoin/syscoin/' + row['commit'] + '/' + row['repository_path']
    data = urllib.request.urlopen(url).read()
    actual = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
    assert actual == row['git_blob_sha1'], row['path']
    path = root/row['path']
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
PY
```

The review environment used the authenticated GitHub connector to retrieve these same public revisions; its raw HTTP egress was restricted.

## Compile and run on x86-64 Linux

g++ 14.2.0 was used. Do not add global -msha flags to the main program: accelerated instructions belong only in the dispatched translation unit.

```sh
mkdir -p build
g++ -std=c++20 -O2 -I src -DUSE_ASM -DENABLE_X86_SHANI -c src/crypto/sha256.cpp -o build/sha256.o
g++ -std=c++20 -O2 -I src -DENABLE_X86_SHANI -msha -msse4.1 -mssse3 -c src/crypto/sha256_x86_shani.cpp -o build/sha256_x86_shani.o
g++ -std=c++20 -O2 -I src -c src/crypto/sha256_sse4.cpp -o build/sha256_sse4.o
g++ -std=c++20 -O2 -I src sha_primitive_regression.cpp build/sha256.o build/sha256_x86_shani.o build/sha256_sse4.o -o build/sha_primitive_regression
g++ -std=c++20 -O2 -Wall -Wextra -I src lane_differential.cpp build/sha256.o build/sha256_x86_shani.o build/sha256_sse4.o -o build/lane_differential
./build/sha_primitive_regression
./build/lane_differential
```

Require an output backend of x86_shani(1way,2way) and paired_hardware=true / paired=1 to establish that acceleration executed. A scalar-only pass is useful but is not hardware-path coverage. USE_SSE4_AND_SHANI is intentional: the existing Core feature detector only checks SHA inside its SSE4-enabled path.

The root primitive harness uses a fixed xorshift seed. The scheduler harness uses a fixed mt19937_64 seed and compares the actual base/candidate functions. Original files retain their original license notices.

Neither harness replaces whole-node/payment/Sentry-owner tests, Rust CI, zkSYS admission replay, a security proof, or a matched SHAKE/prover benchmark.

