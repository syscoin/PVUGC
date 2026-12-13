#!/usr/bin/env python3
"""Apply the verifier-only change to an exact PR #732 baseline copy.

VfBoot.lean is intentionally excluded: its relocation proof is maintained by the
decoder reviewer. The final reconstruct.py uses frozen, hash-checked sources.
"""
from pathlib import Path
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "retarget732/submission"
SOURCE = ROOT / "retarget727/submission"
MACHINE = Path("ShrincsGolfCandidate/Match/Machine")

def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError(f"Expected one occurrence: {before!r}")
    return source.replace(before, after)

def list_definition(source, name):
    pattern = r"^def " + re.escape(name) + r"\s*:[^\n]*:=\s*\[.*?\]"
    match = re.search(pattern, source, re.M | re.S)
    if not match:
        raise ValueError(f"Missing literal list {name}")
    return match.group(0)

def encode_jal(rd, delta):
    assert delta % 2 == 0 and -(1 << 20) <= delta < 1 << 20
    imm = delta & ((1 << 21) - 1)
    return ((imm >> 20) << 31 | ((imm >> 1) & 1023) << 21 |
            ((imm >> 11) & 1) << 20 | ((imm >> 12) & 255) << 12 | rd << 7 | 0x6f)

old = (DEST / MACHINE / "Img.lean").read_text()
new = (SOURCE / MACHINE / "Img.lean").read_text()
assert "verifyImage.byteSize = 6140" in old
exit_word = encode_jal(0, 0x1904 - 0x2628)
assert exit_word == 0xadcff06f
boot = list_definition(new, "CODE_VF_boot")
tail = list_definition(new, "CODE_tail_lz")
exit_code = replace_once(list_definition(new, "CODE_VF_exit"), "0xa64ff06f", f"0x{exit_word:08x}")
result = replace_once(old, list_definition(old, "CODE_VF_boot"), boot + "\n" + tail + "\n" + exit_code)
result = replace_once(result, "CODE_fold_go ++ CODE_fold_ok ++ CODE_VF_boot", "CODE_fold_go ++ CODE_fold_ok ++ CODE_VF_boot ++ CODE_tail_lz ++ CODE_VF_exit")
packed = list_definition(new, "vfDataQ")
comment = "/-- Packed verifier tables: the first 103 words use the dword stream; the\nremaining bytes use a 119-byte token stream with the decoded prefix as a dictionary.\nThe signer retains its original packed tables. -/\n"
result = replace_once(result, "def bootData : List Byte := mtPacked ++ vfData", "def bootData : List Byte := mtPacked ++ vfData\n\n" + comment + packed + "\ndef bootDataQ : List Byte := mtPacked ++ vfDataQ")
result = replace_once(result, "def verifyImage : Image := ⟨verifyCode, bootData⟩", "def verifyImage : Image := ⟨verifyCode, bootDataQ⟩")
result = replace_once(result, "verifyImage.byteSize = 6140", "verifyImage.byteSize = 6075")
result = replace_once(result, "dataBase verifyImage = 0xfffe10", "dataBase verifyImage = 0xfffe70")
assert result.split("def CODE_VF_boot", 1)[0] == old.split("def CODE_VF_boot", 1)[0]
(DEST / MACHINE / "Img.lean").write_text(result)

for name in ["Rod", "MtExpandQ", "RodecQ", "TailLZ"]:
    data = (SOURCE / MACHINE / f"{name}.lean").read_bytes()
    if name == "TailLZ":
        assert hashlib.sha256(data).hexdigest() == "3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185"
    (DEST / MACHINE / f"{name}.lean").write_bytes(data)

p = DEST / MACHINE / "VerifyTopStart.lean"
s = p.read_text()
s = replace_once(s, "257552 254551 Done", "259765 256764 Done")
s = replace_once(s, "Sim.steps hst0 5074 le_rfl le_rfl", "Sim.steps hst0 7287 le_rfl le_rfl")
p.write_text(s)
p = DEST / MACHINE / "VerifyTop.lean"
p.write_text(replace_once(p.read_text(), "+ 1500 + 5073", "+ 1500 + 7286"))

def body(data):
    lines = data.decode().splitlines(keepends=True)
    index = 0
    while index < len(lines) and (lines[index].startswith("import ") or not lines[index].strip()):
        index += 1
    return "".join(lines[index:]).encode()

headers = json.loads((ROOT / "toolchain/candidate-overrides.json").read_text())
for module, info in headers["overrides"].items():
    path = Path(module.replace(".", "/") + ".lean")
    data = (ROOT / info["source"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == info["source_sha256"]
    assert body(data) == body((DEST / path).read_bytes())
    (DEST / path).write_bytes(data)

p = DEST / "Solution.lean"
p.write_text(replace_once(p.read_text(), "= 23741 :=", "= 23676 :="))
p = DEST / "claim.json"
claim = json.loads(p.read_text())
assert claim["A"] == 23741 and claim["S"] == 2760 and claim["C"] == 552000
claim["A"] = 23676
p.write_text(json.dumps(claim, separators=(",", ":")) + "\n")
print(json.dumps({"new_claim": claim, "exit_jal": f"0x{exit_word:08x}",
                  "verifier_bytes": 6075, "reduction_from_base": 65,
                  "VfBoot": "owned separately by decoder reviewer"}, indent=2))
