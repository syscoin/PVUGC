#!/usr/bin/env python3
"""Read-only, reproducible size/cycle screen of pending shrincs.golf PR #804.

This is NOT an interpreter implementation or a Lean certificate. Its semantic
container is decoded in Python and compared with every original machine word.
The sizes INCLUDE an opcode table/header; they EXCLUDE all RV64 interpreter,
DEFLATE, setup and address-mapping code. Break-even limits expose that debt.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import struct
import zlib

ROOT = pathlib.Path(__file__).resolve().parent
SOURCE = "93f4b4519bf3466926d39ceea04ca5993f0bcc9e"


def sx(n, width):
    return n - (1 << width) if n >> (width - 1) else n


def split_word(w):
    op, f3 = w & 127, (w >> 12) & 7
    rd, a, b = (w >> 7) & 31, (w >> 15) & 31, (w >> 20) & 31
    if op == 0x33:
        return w & 0xFE00707F, [rd, a, b], None
    if op == 0x13:
        if f3 in (1, 5):
            return w & 0xFC00707F, [rd, a], (w >> 20) & 63
        return w & 0x707F, [rd, a], sx(w >> 20, 12)
    if op == 0x03:
        imm, scale = sx(w >> 20, 12), 1 << (f3 % 4)
        assert imm % scale == 0
        return w & 0x707F, [rd, a], imm // scale
    if op == 0x23:
        imm, scale = sx((w >> 25) * 32 + rd, 12), 1 << f3
        assert imm % scale == 0
        return w & 0x707F, [a, b], imm // scale
    if op == 0x37:
        return op, [rd], sx(w >> 12, 20)
    if op == 0x6F:
        imm = sx(((w >> 31) << 20) | (((w >> 12) & 255) << 12)
                 | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1), 21)
        assert imm % 4 == 0
        return op, [rd], imm // 4
    if op == 0x67:
        assert f3 == 0
        return op, [rd, a], sx(w >> 20, 12)
    if op == 0x63:
        imm = sx(((w >> 31) << 12) | (((w >> 7) & 1) << 11)
                 | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1), 13)
        assert imm % 4 == 0
        return w & 0x707F, [a, b], imm // 4
    assert w == 0x73, hex(w)
    return w, [], None


def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return out


def deflate(data):
    enc = zlib.compressobj(level=9, wbits=-15)
    return enc.compress(data) + enc.flush()


def pack_semantic(words):
    split = [split_word(w) for w in words]
    bases = sorted(set(x[0] for x in split))
    ids = {b: i for i, b in enumerate(bases)}
    op_stream = bytes(ids[b] for b, _, _ in split)
    reg_stream = bytes(r for _, rs, _ in split for r in rs)
    imm_stream = b"".join(uleb(2 * n if n >= 0 else -2 * n - 1)
                          for _, _, n in split if n is not None)
    compressed = [deflate(x) for x in (op_stream, reg_stream, imm_stream)]
    # 4-byte instruction count, 2-byte opcode-table count, 3 compressed lengths.
    header = struct.pack("<IHIII", len(words), len(bases), *(len(x) for x in compressed))
    table = b"".join(struct.pack("<I", b) for b in bases)
    return header + table + b"".join(compressed), {
        "opcode_variants": len(bases),
        "uncompressed_stream_bytes": [len(op_stream), len(reg_stream), len(imm_stream)],
        "compressed_stream_bytes": [len(x) for x in compressed],
        "header_bytes": len(header), "opcode_table_bytes": len(table),
    }


def unpack_semantic(data):
    count, nb, n0, n1, n2 = struct.unpack_from("<IHIII", data)
    bases = struct.unpack_from("<" + "I" * nb, data, 18)
    p, streams = 18 + 4 * nb, []
    for n in (n0, n1, n2):
        streams.append(zlib.decompress(data[p:p + n], wbits=-15))
        p += n
    assert p == len(data)
    ops, regs, imms = streams
    ri = ii = 0

    def getregs(n):
        nonlocal ri
        r = regs[ri:ri + n]
        assert len(r) == n and all(x < 32 for x in r)
        ri += n
        return r

    def getimm():
        nonlocal ii
        n = shift = 0
        while True:
            b = imms[ii]
            ii += 1
            n |= (b & 127) << shift
            if b < 128:
                return n // 2 if n % 2 == 0 else -(n // 2) - 1
            shift += 7

    out = []
    for oi in ops:
        w = bases[oi]
        op, f3 = w & 127, (w >> 12) & 7
        if op == 0x33:
            d, a, b = getregs(3)
            w |= (d << 7) | (a << 15) | (b << 20)
        elif op in (0x13, 0x03, 0x67):
            d, a = getregs(2)
            n = getimm()
            if op == 0x03:
                n *= 1 << (f3 % 4)
            w |= (d << 7) | (a << 15) | ((n & 4095) << 20)
        elif op == 0x23:
            a, b = getregs(2)
            n = (getimm() * (1 << f3)) & 4095
            w |= (a << 15) | (b << 20) | ((n & 31) << 7) | ((n >> 5) << 25)
        elif op == 0x37:
            d, = getregs(1)
            w |= (d << 7) | ((getimm() & 1048575) << 12)
        elif op == 0x6F:
            d, = getregs(1)
            n = (getimm() * 4) & 2097151
            w |= (d << 7) | ((n >> 20) << 31) | (((n >> 12) & 255) << 12)
            w |= (((n >> 11) & 1) << 20) | (((n >> 1) & 1023) << 21)
        elif op == 0x63:
            a, b = getregs(2)
            n = (getimm() * 4) & 8191
            w |= (a << 15) | (b << 20) | ((n >> 12) << 31) | (((n >> 11) & 1) << 7)
            w |= (((n >> 5) & 63) << 25) | (((n >> 1) & 15) << 8)
        else:
            assert w == 0x73
        out.append(w)
    assert len(out) == count and ri == len(regs) and ii == len(imms)
    return out


def budgets():
    # Exact literals from #804 IfaceSign, SkelParams, Next60Num.hard_values.
    groups, chain_count, chain_len, search_hard = 103, 22, 43, 101364
    tr_own = groups * 226173 + 1000
    tr_blocks = groups * (4 * (chain_count * (chain_len - 1) + 2) + 5) + search_hard
    kg_own = tr_own + 67000000 + 2300
    kg_blocks = tr_blocks + 1
    kg_steps = tr_own + 67000000 + tr_blocks + 2100
    limit = 1 << 36
    pre = 21 * (54 - 1) + 7
    sg_try = (130 * (pre + 1600000) + 300000 + 90000000 + 53000000
              + 100 * 605421 + 130 * 5630000 + 430000000
              + 79000000 + 94000000 + 80000000 + 2000)
    sg_once = 130 * tr_blocks + tr_own + 67000000 + 46200 + 80000 + 5000
    sg_total = (1 << 26) * 260 + 26 * sg_try + sg_once
    return {
        "universal_cycle_limit": limit,
        "keygen_own_cycle_bound": kg_own,
        "keygen_step_bound": kg_steps,
        "keygen_hard_compression_bound": kg_blocks,
        "keygen_cycle_bound_with_1000_margin": kg_own + 130 * kg_blocks + 1000,
        "keygen_host_cycles_per_old_own_cycle_ceiling_excluding_boot":
            (limit - 130 * kg_blocks - 1000) // kg_own,
        "sign_attempt_cycle_bound": sg_try,
        "sign_once_cycle_bound": sg_once,
        "sign_cycle_bound": sg_total,
        "sign_remaining_cycles": limit - sg_total,
        "sign_extra_cycles_per_offer_ceiling":
            (limit - sg_total) // (26 * (859226 + 892151 + 1293503 + 605421)),
        "notes": "Hard compression caps are termination bounds, not the stricter exponential-moment average budgets. Uniform full-sign interpretation cannot be certified by multiplying the existing bound. Keygen ceiling excludes new boot costs; it is not a measured VM overhead.",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", type=pathlib.Path, default=ROOT / "results.json")
    args = ap.parse_args()
    source = json.loads((ROOT / "images804.json").read_text())
    assert source["source"] == SOURCE
    expected = {"keygen": (941, 198), "sign": (2584, 688), "verify": (1151, 550)}
    result = {"source_commit": SOURCE, "source_pr": "https://github.com/Layr-Labs/shrincs.golf/pull/804", "status": "Pending competitor baseline, not official acceptance; screen only", "images": {}, "budgets": budgets()}
    for name, item in source["images"].items():
        words = item["code"]
        n, old_data = expected[name]
        assert len(words) == n
        raw = b"".join(struct.pack("<I", w) for w in words)
        encoded, detail = pack_semantic(words)
        assert unpack_semantic(encoded) == words
        gross = len(raw) - len(encoded)
        result["images"][name] = {
            "instructions": n, "native_code_bytes": len(raw),
            "existing_data_bytes": old_data, "old_image_bytes": len(raw) + old_data,
            "raw_code_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_deflate_bytes_excluding_header_decoder_vm": len(deflate(raw)),
            "semantic_container_bytes": len(encoded), **detail,
            "semantic_roundtrip_all_words": True,
            "gross_code_reduction_before_runtime_engine": gross,
            "runtime_engine_ceiling_for_positive_saving": gross - 1,
            "runtime_engine_ceiling_for_500_byte_net_saving": gross - 500,
            "runtime_engine_ceiling_for_1000_byte_net_saving": gross - 1000,
            "runtime_engine_cost_includes": "VM, DEFLATE decoder, semantic reconstruction, setup, extra embedded data, address mapping and padding. None is implemented here.",
        }
    result["baseline_A"] = sum(x["old_image_bytes"] for x in result["images"].values())
    assert result["baseline_A"] == 20140
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
