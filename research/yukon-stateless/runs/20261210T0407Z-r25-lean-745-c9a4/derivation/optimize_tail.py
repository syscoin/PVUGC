#!/usr/bin/env python3
"""Optimize the exact verified #729 byte-decoder format; no source mutations.

The generator is untrusted. Its proposed stream must pass the Lean TokOk and
cycle checks, the complete certificate, and the official verifier before use.
"""
from pathlib import Path
import hashlib
import json
import re

BASE = Path(__file__).resolve().parent
SOURCE = BASE.parent / 'decoder/review729/submission/ShrincsGolfCandidate/Match/Machine/Img.lean'
text = SOURCE.read_text()

def literal_list(name, bits):
    match = re.search(r'\bdef\s+' + name + r'\b[^=]*:=\s*\[([\s\S]*?)\]', text)
    assert match, name
    body = match.group(1)
    pattern = r'(0x[0-9a-fA-F]+|[0-9]+)\s*#' + str(bits)
    values = [int(value, 0) if value.startswith('0x') else int(value) for value in re.findall(pattern, body)]
    assert not re.sub(pattern, '', body).replace(',', '').strip(), name
    return values

raw_all = bytes(literal_list('roBytes', 8))
stored_all = bytes(literal_list('vfDataQ', 8))
assert len(raw_all) == 1424 and len(stored_all) == 376
raw = raw_all[824:]
old = stored_all[256:]

def decode(stream, prefix=b''):
    output = bytearray(prefix)
    src, cycles, tokens = 0, 0, []
    while src < len(stream):
        s0, d0 = src, len(output)
        b = stream[src]; src += 1
        if b < 128:
            output.append(b); cycles += 7
        else:
            assert src < len(stream)
            dist = stream[src]; src += 1
            assert 1 <= dist <= min(255, len(output))
            length = 256 - b
            assert 1 <= length <= 128
            for _ in range(length): output.append(output[-dist])
            cycles += 7 + 6 * length
        tokens.append({'src': s0, 'dst': d0, 'next_src': src, 'next_dst': len(output)})
    return bytes(output), cycles, tokens

old_raw, old_cycles, old_tokens = decode(old)
assert old_raw == raw and old_cycles == 3860 and len(old_tokens) == 92

def optimize(data, initial=0):
    n = len(data)
    choices = [[] for _ in range(n)]
    for i in range(initial, n):
        if data[i] < 128:
            choices[i].append((1, bytes([data[i]]), 7))
        maximum = 0
        for dist in range(1, min(i, 255) + 1):
            length = 0
            while length < 128 and i + length < n and data[i + length] == data[i + length - dist]:
                length += 1
            for size in range(maximum + 1, length + 1):
                choices[i].append((size, bytes([256 - size, dist]), 7 + 6 * size))
            maximum = max(maximum, length)
    costs = [None] * (n + 1)
    prev = [None] * (n + 1)
    costs[n] = (0, 0, 0)
    for i in range(n - 1, initial - 1, -1):
        for length, encoded, cycles in choices[i]:
            tail = costs[i + length]
            if tail is None: continue
            cost = (len(encoded) + tail[0], cycles + tail[1], 1 + tail[2])
            if costs[i] is None or cost < costs[i]:
                costs[i], prev[i] = cost, (length, encoded, cycles)
    if costs[initial] is None: return None
    stream = bytearray(); i = initial
    while i < n:
        length, encoded, _ = prev[i]
        stream.extend(encoded); i += length
    decoded, cycles, tokens = decode(stream, data[:initial])
    assert decoded == data and (len(stream), cycles, len(tokens)) == costs[initial]
    # The original input starts 480 bytes beyond the tail output start.
    inplace = all(t['next_dst'] - initial <= 480 + t['next_src']
                  for t in tokens if t['next_src'] < len(stream))
    return {'bytes': len(stream), 'cycles': cycles, 'tokens': len(tokens),
            'in_place_at_current_addresses': inplace, 'hex': stream.hex(),
            'tokDsts': [t['dst'] - initial for t in tokens] + [n - initial],
            'tokSrcs': [t['src'] for t in tokens] + [len(stream)],
            'requires_prefix_dictionary': initial > 0}

results = {
    'verified_base': '0c97626d3503db7632b342a234f85d229a2f7b13',
    'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    'old': {'bytes': len(old), 'cycles': old_cycles, 'tokens': len(old_tokens), 'hex': old.hex()},
    'same_proof_dictionary': optimize(raw),
    'extended_prefix_dictionary': optimize(raw_all, 824),
    'formal_verification': False,
}
BASE.mkdir(exist_ok=True)
(BASE / 'tail-optimization.json').write_text(json.dumps(results, indent=2) + '\n')
print(json.dumps({key: {k:v for k,v in value.items() if k not in ['hex','tokDsts','tokSrcs']}
                  for key,value in results.items() if isinstance(value,dict)}, indent=2))
