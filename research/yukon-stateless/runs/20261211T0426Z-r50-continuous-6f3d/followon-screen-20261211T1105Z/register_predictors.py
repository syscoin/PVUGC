#!/usr/bin/env python3
"""Bounded follow-on compression screen on the frozen R50 guest.

Python round trips and exact container sizes only. This does not change selected
images, implement a native decoder, run Lean, or establish a new A claim.
Additional decoder/state/initialization/padding costs are NOT included in the
reported gross savings. The existing canonical Huffman book headers are counted.
"""
from pathlib import Path
import collections
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import semantic_vm as vm


def size(data):
    packed, description = vm.huffman(bytes(data))
    # The actual existing Python decoder must recover the complete stream.
    decoded, end = vm.decode_blocks(packed, count=1)
    assert decoded == [bytes(data)] and end == len(packed)
    return len(packed), description


def roles(base):
    desc = vm.descriptor(base)
    return [r for r in range(3) if desc & (1 << r)]


def predictor_transform(mode, encoding, decode=False, encoded=None):
    previous = [0, 0, 0]
    by_opcode = collections.defaultdict(lambda: [0, 0, 0])
    last_global = last_destination = 0
    out = []
    pos = 0
    for opcode, source_regs, _ in vm.SPLIT:
        actual = []
        for role, value in zip(roles(opcode), source_regs):
            if mode == 'global':
                prediction = last_global
            elif mode == 'role':
                prediction = previous[role]
            elif mode == 'opcode_role':
                prediction = by_opcode[opcode][role]
            elif mode == 'within_instruction':
                prediction = actual[-1] if actual else last_destination
            elif mode == 'last_destination':
                prediction = last_destination
            else:
                raise ValueError(mode)
            if decode:
                code = encoded[pos]
                if encoding == 'xor':
                    value = code ^ prediction
                else:
                    delta = code // 2 if code % 2 == 0 else -(code // 2) - 1
                    value = (delta + prediction) % 32
                out.append(value)
            else:
                if encoding == 'xor':
                    code = value ^ prediction
                else:
                    delta = (value - prediction + 16) % 32 - 16
                    code = 2 * delta if delta >= 0 else -2 * delta - 1
                out.append(code)
            actual.append(value)
            previous[role] = by_opcode[opcode][role] = value
            last_global = value
            if role == 0:
                last_destination = value
            pos += 1
    assert pos == len(vm.STREAMS[1])
    return bytes(out)


def adaptive_rank(data, initial, policy, decode=False):
    book = initial.copy()
    out = []
    for v in data:
        rank, value = (v, book[v]) if decode else (book.index(v), v)
        out.append(value if decode else rank)
        if policy == 'mtf':
            book.insert(0, book.pop(rank))
        elif policy == 'transpose' and rank:
            book[rank], book[rank - 1] = book[rank - 1], book[rank]
        elif policy == 'swap_front':
            book[rank], book[0] = book[0], book[rank]
    return bytes(out)


def immediate_delta(mode, decode=False, encoded=None):
    last = 0
    per_opcode = collections.defaultdict(int)
    output = []
    position = 0
    for base, _, value in vm.SPLIT:
        if value is None:
            continue
        prediction = last if mode == 'global' else per_opcode[base]
        if decode:
            n = shift = 0
            while True:
                b = encoded[position]
                position += 1
                n |= (b & 127) << shift
                if b < 128:
                    break
                shift += 7
            delta = n // 2 if n % 2 == 0 else -(n // 2) - 1
            value = prediction + delta
            output.append(value)
        else:
            delta = value - prediction
            output.extend(vm.prior.uleb(2 * delta if delta >= 0 else -2 * delta - 1))
        last = per_opcode[base] = value
    if decode:
        assert position == len(encoded)
        return output
    return bytes(output)


def main():
    output = Path(__file__).resolve().parent
    baseline = [size(s)[0] for s in vm.STREAMS]
    trials = []
    for mode in ['global', 'role', 'opcode_role', 'within_instruction', 'last_destination']:
        for encoding in ['xor', 'signed_mod32']:
            encoded = predictor_transform(mode, encoding)
            assert predictor_transform(mode, encoding, True, encoded) == vm.STREAMS[1]
            length, book = size(encoded)
            trials.append(dict(family='register_predictor', mode=mode, encoding=encoding,
                               packed_bytes=length, gross_saving=baseline[1] - length,
                               round_trip=True, stream_sha256=hashlib.sha256(encoded).hexdigest(),
                               huffman=book))
    for stream_index, alphabet in [(0, len(vm.OPS)), (1, 32)]:
        data = vm.STREAMS[stream_index]
        order = [x for x, _ in collections.Counter(data).most_common()]
        order += [x for x in range(alphabet) if x not in order]
        for initial_name, initial in [('numeric', list(range(alphabet))), ('frequency', order)]:
            for policy in ['mtf', 'transpose', 'swap_front']:
                encoded = adaptive_rank(data, initial, policy)
                assert adaptive_rank(encoded, initial, policy, True) == data
                length, book = size(encoded)
                trials.append(dict(family='adaptive_rank', stream=stream_index,
                                   initial=initial_name, policy=policy, packed_bytes=length,
                                   gross_saving=baseline[stream_index] - length,
                                   initial_table_bytes_if_stored=alphabet if initial_name == 'frequency' else 0,
                                   round_trip=True, huffman=book))
    for mode in ['global', 'opcode']:
        encoded = immediate_delta(mode)
        assert immediate_delta(mode, True, encoded) == [i for _, _, i in vm.SPLIT if i is not None]
        length, book = size(encoded)
        trials.append(dict(family='immediate_delta', mode=mode, packed_bytes=length,
                           gross_saving=baseline[2] - length, round_trip=True, huffman=book))
    rows = []
    for base, rs, imm in vm.SPLIT:
        row = [0, 0, 0]
        for role, value in zip(roles(base), rs):
            row[role] = value
        rows.append(row)
    column_sizes = [size(bytes(row[j] for row in rows))[0] for j in range(3)]
    trials.append(dict(family='full_register_columns', rows=len(rows), packed_bytes=sum(column_sizes),
                       column_packed_bytes=column_sizes,
                       gross_saving=baseline[1] - sum(column_sizes), round_trip=True,
                       caveat='Includes absent zero fields; needs a different native normalization path.'))
    best_per_stream = {}
    for i in range(3):
        eligible = [t for t in trials if t.get('stream') == i or
                    (i == 1 and t['family'] in ['register_predictor', 'full_register_columns']) or
                    (i == 2 and t['family'] == 'immediate_delta')]
        best_per_stream[str(i)] = max([0] + [t['gross_saving'] for t in eligible])
    report = dict(status='PYTHON_EXACT_STREAM_ROUNDTRIPS_ONLY_NOT_NATIVE_OR_LEAN_QUALIFIED',
                  frozen_guest_words=len(vm.BASE), frozen_stream_bytes=list(map(len, vm.STREAMS)),
                  frozen_huffman_container_bytes=baseline,
                  trials=trials, trial_count=len(trials),
                  best_gross_saving_by_stream=best_per_stream,
                  optimistic_independent_gross_total=sum(best_per_stream.values()),
                  native_decoder_cost_included=False, frozen_images_changed=False,
                  sources_changed=False, official_submission=False)
    path = output/'RESULTS.json'
    path.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'trials'}, indent=2))
    for trial in sorted(trials, key=lambda t: t['gross_saving'], reverse=True)[:8]:
        print(json.dumps(trial))


if __name__ == '__main__':
    main()
