"""Relocate only the Q/TailLZ boot proof to PR #732's unchanged verifier core."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'retarget727/submission/ShrincsGolfCandidate/Match/Machine/VfBoot.lean'
TARGET = ROOT / 'retarget732/submission/ShrincsGolfCandidate/Match/Machine/VfBoot.lean'

def encode_jal(offset, rd=0):
    assert offset % 2 == 0 and -(1 << 20) <= offset < (1 << 20)
    imm = offset & ((1 << 21) - 1)
    return (((imm >> 20) & 1) << 31 | ((imm >> 1) & 0x3ff) << 21 |
            ((imm >> 11) & 1) << 20 | ((imm >> 12) & 0xff) << 12 |
            rd << 7 | 0x6f)

def decode_jal(word):
    imm = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3ff) << 1 |
           ((word >> 20) & 1) << 11 | ((word >> 12) & 0xff) << 12)
    return imm - (1 << 21) if imm & (1 << 20) else imm

assert encode_jal(0x1904 - 0x2628) == 0xadcff06f
assert 0x2628 + decode_jal(0xadcff06f) == 0x1904
assert encode_jal(0x2550 - 0x1000, 1) == 0x550010ef

text = SOURCE.read_text()
replacements = [
    ('0x2690#64', '0x2550#64', 1),
    ('0x26cc#64', '0x258c#64', 1),
    ('0x2720#64', '0x25e0#64', 1),
    ('0x2764#64', '0x2624#64', 1),
    ('drop 1444', 'drop 1364', 2),
    ('drop 1459', 'drop 1379', 2),
    ('drop 1480', 'drop 1400', 2),
    ('drop 1497', 'drop 1417', 2),
    ('0xa64ff06f#32', '0xadcff06f#32', 1),
    ('0x1690#21', '0x1550#21', 2),
    ('0x690010ef#32', '0x550010ef#32', 1),
]
for before, after, count in replacements:
    assert text.count(before) == count, (before, text.count(before), count)
    text = text.replace(before, after)
text = text.replace('set_option maxRecDepth 8000',
                    'set_option maxRecDepth 8000\nset_option Elab.async false')
text = text.replace('/-! The start-up of the verifier (q60):',
                    '/-! The Q/TailLZ start-up retained from PR #729 and relocated to PR #732\'s\n'
                    'unchanged shorter verifier core. The prefix-dictionary tail proof supplies\n'
                    'all178 table words. The start-up consists of:')
TARGET.write_text(text)
print(TARGET)
