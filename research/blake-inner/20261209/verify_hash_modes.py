#!/usr/bin/env python3
"""Check exact reviewed CUDA compression bodies on a CPU, plus independent vectors.

This extracts initialize/compress and their constants without changing arithmetic.
CUDA launch, device execution, Rust, delegated circuits, and full proofs are NOT run.
The independent Python implementation is checked against hashlib BLAKE2s-256.
"""
from __future__ import annotations
import hashlib
import json
import random
import re
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MASK = (1 << 32) - 1
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
CV0 = IV.copy()
CV0[0] ^= 0x01010020
SIGMA = [
    [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
    [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
    [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
    [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
    [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
    [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
    [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
    [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
    [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
    [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
]

def ror(x, n):
    return ((x >> n) | (x << (32-n))) & MASK

def compress(cv, block, t, final, rounds, count):
    v = list(cv) + IV.copy()
    t = (t + (count if final else 16) * 4) & MASK
    v[12] ^= t
    if final:
        v[14] ^= MASK
    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & MASK
        v[d] = ror(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & MASK
        v[b] = ror(v[b] ^ v[c], 12)
        v[a] = (v[a] + v[b] + y) & MASK
        v[d] = ror(v[d] ^ v[a], 8)
        v[c] = (v[c] + v[d]) & MASK
        v[b] = ror(v[b] ^ v[c], 7)
    for s in SIGMA[:rounds]:
        for (a,b,c,d), j in zip([(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
                                (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)], range(0,16,2)):
            g(a,b,c,d,block[s[j]],block[s[j+1]])
    return [cv[i] ^ v[i] ^ v[i+8] for i in range(8)], t

def function_text(source, marker):
    start = source.index(marker)
    brace = source.index('{', start)
    depth = 1
    at = brace + 1
    while depth:
        depth += (source[at] == '{') - (source[at] == '}')
        at += 1
    return source[start:at]

def extract(source, namespace):
    macros = source[source.index('#define ROTR32'):source.index('constexpr unsigned ROUNDS')]
    constants = '\n'.join(re.findall(r'constexpr unsigned (?:ROUNDS|STATE_SIZE|BLOCK_SIZE) = \d+;', source))
    params = source[source.index('constexpr u32 IV_0_TWIST'):source.index('DEVICE_FORCEINLINE void initialize')]
    init = function_text(source, 'DEVICE_FORCEINLINE void initialize')
    core = function_text(source, 'template <bool IS_FINAL_BLOCK> DEVICE_FORCEINLINE void compress')
    return f'namespace {namespace} {{\n{macros}\n{constants}\n{params}\n{init}\n{core}\n}}\n'

def main():
    build = ROOT / 'validation-build'
    build.mkdir(exist_ok=True)
    sources = {}
    code = '#include <cstdint>\n#include <iostream>\nusing u32=std::uint32_t;\n#define DEVICE_FORCEINLINE inline\n'
    for role, namespace in [('registered','seven'), ('candidate','ten')]:
        path = ROOT / role / 'gpu/hash/native/hash.cuh'
        data = path.read_bytes()
        # apply_patch may append one newline; remove it only if matching pinned blob.
        sources[role] = {'path': str(path.relative_to(ROOT)), 'sha256': hashlib.sha256(data).hexdigest()}
        code += extract(data.decode(), namespace)
    code += r'''
int main() {
    unsigned rounds, final, count; u32 t, cv[8], m[16];
    while (std::cin >> rounds >> final >> count >> t) {
        for (auto &x: cv) std::cin >> x;
        for (auto &x: m) std::cin >> x;
        if (rounds==7) {
            if (final) seven::compress<true>(cv,t,m,count);
            else seven::compress<false>(cv,t,m,count);
        } else if (rounds==10) {
            if (final) ten::compress<true>(cv,t,m,count);
            else ten::compress<false>(cv,t,m,count);
        } else return 3;
        std::cout << t;
        for (auto x: cv) std::cout << ' ' << x;
        std::cout << '\n';
    }
}
'''
    cpp = build / 'exact_compression.cpp'
    cpp.write_text(code)
    executable = build / 'exact_compression'
    subprocess.run(['g++','-std=c++17','-O2','-Wno-unknown-pragmas',str(cpp),'-o',str(executable)],check=True)
    rng = random.Random(20261209)
    lines, expected = [], []
    counts = {'7':0, '10':0}
    def add(cv, block, t, final, rounds, count):
        out, next_t = compress(cv,block,t,final,rounds,count)
        lines.append(' '.join(map(str,[rounds,int(final),count,t,*cv,*block])))
        expected.append([next_t,*out])
        counts[str(rounds)] += 1
        return out, next_t
    def checked_hash(words, rounds, initial=None):
        cv, t = list(CV0 if initial is None else initial), 0
        for off in range(0,max(1,len(words)),16):
            piece = words[off:off+16]
            final = off+16 >= len(words)
            cv,t = add(cv,piece+[0]*(16-len(piece)),t,final,rounds,len(piece))
        return struct.pack('<8I',*cv)
    boundaries = [0,1,7,8,10,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,1024]
    message_lengths = boundaries * 4 + [rng.randrange(0,513) for _ in range(940)]
    assert len(message_lengths) == 1024
    different = 0
    for n in message_lengths:
        words = [rng.getrandbits(32) for _ in range(n)]
        full = checked_hash(words,10)
        assert full == hashlib.blake2s(struct.pack(f'<{n}I',*words)).digest()
        reduced = checked_hash(words,7)
        different += reduced != full
    for _ in range(1024):
        cv = [rng.getrandbits(32) for _ in range(8)]
        words = [rng.getrandbits(32) for _ in range(rng.randrange(0,65))]
        for rounds in (7,10):
            checked_hash(words,rounds,cv)
    for i in range(4096):
        cv = [rng.getrandbits(32) for _ in range(8)]
        block = [rng.getrandbits(32) for _ in range(16)]
        t = rng.choice([0,64,128,0xFFFFFFC0,rng.getrandbits(32)])
        final = bool(i % 2)
        count = rng.randrange(17) if final else 16
        for rounds in (7,10):
            add(cv,block,t,final,rounds,count)
    leaves = [hashlib.blake2s(struct.pack('<16I',*range(k,k+16))).digest() for k in (0,16)]
    parent = hashlib.blake2s(b''.join(leaves)).digest()
    assert list(struct.unpack('<8I',parent)) == [0xbd36f6f8,0x4842d217,0xabde4c90,0xd8cf4eff,0xfc257ae7,0x3ea05a6c,0x2bd75325,0x7f18aca5]
    seed = struct.pack('<8I',*range(8))
    nonce = next(n for n in range(10000) if int.from_bytes(hashlib.blake2s(seed+struct.pack('<Q',n)).digest()[:4],'little') < 1 << (32-9))
    assert nonce == 113
    pow_digest = hashlib.blake2s(seed+struct.pack('<Q',nonce)).digest()
    run = subprocess.run([str(executable)], input='\n'.join(lines)+'\n',text=True,capture_output=True,check=True)
    actual = [[int(x) for x in line.split()] for line in run.stdout.splitlines()]
    assert len(actual) == len(expected)
    for i,(a,b) in enumerate(zip(actual,expected)):
        assert a == b, (i,a,b)
    output = {
        'status':'passed', 'scope':'Exact CUDA compression arithmetic compiled as CPU C++; not CUDA kernel, Rust, circuit or full-proof execution',
        'registered_pin':'9b9a63d83013eff102d9f4a3fb264c9cf9633067',
        'candidate_pin':'ab8fe058803bbfff0ca60b26555a343258cc4bd6',
        'independent_hashlib_messages':1024, 'round_profile_differences':different,
        'chaining_value_sequences_per_round_profile':1024, 'arbitrary_compression_cases_per_round_profile':4096,
        'exact_source_compression_cases':counts, 'total_exact_source_compression_cases':len(actual),
        'pr20_merkle_parent_hex':parent.hex(), 'pr20_pow_nonce_9_bits':nonce,
        'pr20_pow_digest_hex':pow_digest.hex(), 'source_files':sources,
        'compiler':subprocess.check_output(['g++','--version'],text=True).splitlines()[0],
        'limitations':['Host compilation checks arithmetic only; CUDA scheduling and memory access not run.',
                       'Rust aliases and call sites are assessed statically; no Cargo/rustc in this environment.',
                       'No security proof, attack search, hardware benchmark or end-to-end proof validation.',
                       'The independent hash wrapper handles empty input; raw GPU absorb_stream itself has different zero-length API semantics.']
    }
    (ROOT/'validation-results.json').write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps(output,indent=2))

if __name__ == '__main__':
    main()
