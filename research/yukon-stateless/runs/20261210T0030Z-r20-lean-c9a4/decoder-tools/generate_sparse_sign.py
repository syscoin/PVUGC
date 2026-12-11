"""Generate local trace seeds; Lean checks every seed and instruction trace.

This generator is not trusted by any theorem. It only supplies literal candidate
witnesses for the pinned upstream pathRun soundness theorem and memory checker.
"""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parent
MASK64 = (1 << 64) - 1
START = 0x1000
OLD_BASE = 16771056
NEW_BASE = 16774800
RAW_BYTES = 6160
RETURN = (0x1004 - (16560 - 0x1000)) & MASK64
FUEL = 128


def literals(text, name, width):
    body = re.search(r"def " + re.escape(name) + r" : [^=]+:= \[([^\]]+)\]", text).group(1)
    return [int(x, 0) for x in re.findall(r"(0x[0-9a-fA-F]+|[0-9]+)#" + str(width), body)]


def sext(value, width):
    return value - (1 << width) if value & (1 << (width - 1)) else value


def word_at(mem, address):
    return mem.get(address, 0)


source = (ROOT / "Loader.lean").read_text()
code = literals(source, "signLoader", 32)
encoded = literals(source, "signData", 8)
assert len(code) == 37 and len(encoded) == 2407
mem = {0x100000 + 8 * i: 0 for i in range(RAW_BYTES // 8)}
mem.update({OLD_BASE + 8 * i: 0 for i in range(RAW_BYTES // 8)})
for i in range(0, len(encoded), 8):
    mem[NEW_BASE + i] = sum(b << (8 * j) for j, b in enumerate(encoded[i:i+8]))
regs = [0] * 32
regs[2] = NEW_BASE
pc = START
total_steps = 0
chunks = []
while pc != RETURN:
    start_pc, start_regs, initial_mem = pc, regs.copy(), mem.copy()
    accesses = set()
    all_accesses = set()
    steps = 0
    while steps < FUEL and pc != RETURN:
        assert pc >= START and (pc - START) % 4 == 0
        word = code[(pc - START) // 4]
        opcode, rd, funct, rs1, rs2 = word & 127, (word >> 7) & 31, (word >> 12) & 7, (word >> 15) & 31, (word >> 20) & 31
        imm = sext(word >> 20, 12)
        next_pc = (pc + 4) & MASK64
        def put(r, value):
            if r:
                regs[r] = value & MASK64
        if opcode == 0x13:
            if funct == 0:
                put(rd, regs[rs1] + imm)
            elif funct == 7:
                put(rd, regs[rs1] & (imm & MASK64))
            elif funct == 5:
                put(rd, regs[rs1] >> (imm & 63))
            else:
                raise ValueError("unsupported OP-IMM")
        elif opcode == 0x37:
            put(rd, sext(word & 0xfffff000, 32))
        elif opcode in (3, 0x23):
            if opcode == 0x23:
                imm = sext(((word >> 25) << 5) | ((word >> 7) & 31), 12)
            address = (regs[rs1] + imm) & MASK64
            width = (1 if funct == 4 else 8) if opcode == 3 else (1 if funct == 0 else 8)
            assert (opcode == 3 and funct in (3, 4)) or (opcode == 0x23 and funct in (0, 3))
            assert address % width == 0 and address + width <= 1 << 24
            aligned = address & ~7
            assert aligned in initial_mem, "read/write outside fixed known footprint"
            all_accesses.add(aligned)
            # Only reads and subword read/modify/write stores need an initial
            # value. A full-word SD overwrites its old value without reading it.
            if opcode == 3 or width == 1:
                accesses.add(aligned)
            if opcode == 3:
                value = word_at(mem, aligned)
                put(rd, (value >> (8 * (address % 8))) & 255 if width == 1 else value)
            elif width == 8:
                mem[aligned] = regs[rs2]
            else:
                shift = 8 * (address % 8)
                mem[aligned] = (word_at(mem, aligned) & ~(255 << shift)) | ((regs[rs2] & 255) << shift)
        elif opcode == 0x63:
            offset = sext(((word >> 31) << 12) | (((word >> 25) & 63) << 5) | (((word >> 8) & 15) << 1) | (((word >> 7) & 1) << 11), 13)
            assert funct in (0, 1)
            if (funct == 0 and regs[rs1] == regs[rs2]) or (funct == 1 and regs[rs1] != regs[rs2]):
                next_pc = (pc + offset) & MASK64
        elif opcode == 0x6f:
            offset = sext(((word >> 31) << 20) | (((word >> 21) & 1023) << 1) | (((word >> 20) & 1) << 11) | (word & 0xff000), 21)
            put(rd, next_pc)
            next_pc = (pc + offset) & MASK64
        else:
            raise ValueError(f"unsupported instruction {word:x}")
        pc = next_pc
        steps += 1
        total_steps += 1
    chunks.append({"index": len(chunks), "steps": steps, "start_pc": start_pc, "end_pc": pc,
                   "start_regs": start_regs, "end_regs": regs.copy(),
                   "initial_words": [[a, initial_mem[a]] for a in sorted(accesses)],
                   "all_initial_words": [[a, initial_mem[a]] for a in sorted(all_accesses)],
                   "final_words": [[a, mem[a]] for a in sorted(accesses)]})

assert total_steps == 60271 and len(chunks) == 471
expected_regs = [0] * 32
expected_regs[2], expected_regs[15] = OLD_BASE, 0x1000000
assert regs == expected_regs
data = (ROOT / "DecoderData.lean").read_text()
raw = []
for i in range(25):
    raw += literals(data, f"signRawWords_{i}", 64)
assert len(raw) == 770
assert all(mem[OLD_BASE + 8*i] == w for i, w in enumerate(raw))
assert all(mem[0x100000 + 8*i] == 0 for i in range(770))
(ROOT / "sign-local-seeds.json").write_text(json.dumps({"steps": total_steps, "chunks": chunks}, indent=2)+"\n")
print(json.dumps({"steps": total_steps, "chunks": len(chunks), "max_local_words": max(len(c["initial_words"]) for c in chunks), "total_local_words": sum(len(c["initial_words"]) for c in chunks)}))
