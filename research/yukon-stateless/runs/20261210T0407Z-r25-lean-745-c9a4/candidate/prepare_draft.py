#!/usr/bin/env python3
"""Prepare an unverified forward port on pending PR #745, never an active build.

Only the already checked 119-byte prefix-dictionary stream is introduced.
The exact pending baseline is copied to this separate directory. No code word,
code address, trusted source, active candidate, or remote repository is changed.
"""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import re
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HEAD = "fce6f70653e4b22ac2587a5040e8b982af950bba"
DEST = HERE / "submission"
CHECKED = ROOT / "retarget732/submission"
MACHINE = Path("ShrincsGolfCandidate/Match/Machine")

def once(text, before, after):
    assert text.count(before) == 1, (before, text.count(before))
    return text.replace(before, after)

def literal_def(text, name):
    match = re.search(r"^def " + re.escape(name) + r"\s*:[^\n]*:=\s*\[.*?\]", text, re.M | re.S)
    assert match, name
    return match.group(0)

def body(data):
    lines = data.decode().splitlines(keepends=True)
    i = 0
    while i < len(lines) and (lines[i].startswith("import ") or not lines[i].strip()):
        i += 1
    return "".join(lines[i:]).encode()

assert not DEST.exists(), "Refusing to overwrite an existing draft"
archive = subprocess.check_output(["git", "archive", HEAD + ":submission"], cwd=ROOT / "checkout")
with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
    for entry in tf:
        path = PurePosixPath(entry.name)
        assert not path.is_absolute() and ".." not in path.parts
        if entry.isdir():
            continue
        assert entry.isfile()
        target = DEST / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(tf.extractfile(entry).read())

p = DEST / MACHINE / "Img.lean"
s = p.read_text()
checked_img = (CHECKED / MACHINE / "Img.lean").read_text()
for name in ["roBytes", "roWords", "mtBytes", "mtPacked", "vfData", "CODE_tail_lz"]:
    def values(text):
        return re.findall(r"(0x[0-9a-fA-F]+|[0-9]+)#(8|32|64)\b", literal_def(text, name))
    assert values(s) == values(checked_img), name
s = once(s, literal_def(s, "vfDataQ"), literal_def(checked_img, "vfDataQ"))
s = once(s, "verifyImage.byteSize = 5992", "verifyImage.byteSize = 5991")
s = once(s, "120-byte token stream", "119-byte token stream using the decoded prefix as a dictionary")
p.write_text(s)

p = DEST / MACHINE / "ImgSign.lean"
p.write_text(once(p.read_text(), "signImage.byteSize = 12392", "signImage.byteSize = 12391"))
for name in ["Rod", "MtExpandQ", "TailLZ"]:
    data = (CHECKED / MACHINE / f"{name}.lean").read_bytes()
    if name == "TailLZ":
        assert hashlib.sha256(data).hexdigest() == "3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185"
    (DEST / MACHINE / f"{name}.lean").write_bytes(data)

for name, old, new, count in [("SgGen", "544", "543", 3), ("RestoreSign", "496", "495", 4)]:
    p = DEST / MACHINE / f"{name}.lean"
    s = p.read_text()
    assert len(re.findall(r"\b" + old + r"\b", s)) == count
    p.write_text(re.sub(r"\b" + old + r"\b", new, s))

p = DEST / MACHINE / "VfBoot.lean"
s = p.read_text()
s = once(s, "Steps verifyImage s 7286 7286 t", "Steps verifyImage s 7290 7290 t")
prefix = """  have hprefix3 (k : Nat) (hk : k < 103) :
      s3.getMem (BitVec.ofNat 64 (0xfffa70 + 8*k)) = roWords.getD k 0 := by
    rw [hs3, MachineState.getMem_setPC]
    exact mainWords k hk
"""
s = once(s, "  obtain ⟨u, hrun, up, u15, out, um0, ur⟩ := TailLZ.run", prefix + "  obtain ⟨u, hrun, up, u15, out, um0, ur⟩ := TailLZ.run")
s = once(s, "((e3 .x6).trans s2dst) htail3", "((e3 .x6).trans s2dst) hprefix3 htail3")
s = once(s, "have um : ∀ a : Word, a.toNat < 0xfffda8", "have um : ∀ a : Word, a.toNat < 0xfffa70")
s = once(s, "have tm0 : ∀ a : Word, a.toNat < 0xfffda8", "have tm0 : ∀ a : Word, a.toNat < 0xfffa70")
old = """  · intro k hk
    by_cases h : k < 103
    · have e : (BitVec.ofNat 64 (RODATA_LO + 8*k)).toNat < 0xfffda8 := by rw [hR, bv_ofNat_toNat_of_lt (by omega)]; omega
      rw [tm0 _ e, hR, mainWords k h]
    · have eq : RODATA_LO + 8*k = 0xfffda8 + 8*(k-103) := by omega
      rw [tm, eq, out (k-103) (by omega)]
      rw [show 103+(k-103)=k by omega]
"""
new = """  · intro k hk
    change t.getMem (BitVec.ofNat 64 (0xfffa70 + 8*k)) = _
    exact (tm _).trans (out k hk)
"""
s = once(s, old, new)
p.write_text(s)

p = DEST / MACHINE / "SignBoot.lean"
s = p.read_text()
s = once(s, "private theorem data_boot : ∀ i < 400", "private theorem data_boot : ∀ i < 399")
s = once(s, "    rfl r2 r6 htail", "    rfl r2 r6 (fun i hi => rRo i hi) htail")
s = once(s, "have memFinal (x : Word) (hx : x.toNat < 0xfffda8)", "have memFinal (x : Word) (hx : x.toNat < 0xfffa70)")
old = """  · intro i hi
    by_cases hlo : i < 103
    · exact (memFinal (BitVec.ofNat 64 (0xfffa70+8*i))
        (by rw [bv_ofNat_toNat_of_lt (by omega)]; omega)).trans (rRo i hlo)
    · have eq : RODATA_LO + 8*i = 0xfffda8 + 8*(i-103) := by
        change 0xfffa70 + 8*i = _
        omega
      change w.getMem _ = _
      rw [eq, wOut (i-103) (by omega)]
      rw [show 103+(i-103)=i by omega]
"""
new = """  · intro i hi
    change w.getMem (BitVec.ofNat 64 (0xfffa70 + 8*i)) = _
    exact wOut i hi
"""
s = once(s, old, new)
p.write_text(s)

p = DEST / MACHINE / "VerifyTopStart.lean"
s = once(p.read_text(), "260164 257163 Done", "260168 257167 Done")
s = once(s, "Sim.steps hst0 7286 le_rfl le_rfl", "Sim.steps hst0 7290 le_rfl le_rfl")
p.write_text(s)
p = DEST / MACHINE / "VerifyTop.lean"
p.write_text(once(p.read_text(), "+ 800 + 7285", "+ 800 + 7289"))

headers = json.loads((ROOT / "toolchain/candidate-overrides.json").read_text())
for module, info in headers["overrides"].items():
    path = Path(module.replace(".", "/") + ".lean")
    data = (ROOT / info["source"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == info["source_sha256"]
    assert body(data) == body((DEST / path).read_bytes())
    (DEST / path).write_bytes(data)

# Later concrete consumer checks required these direct imports. Preserve bodies.
for name, modules in {
    "PairLaw": ["Mathlib.Logic.Equiv.Fin.Basic"],
    "PairEval": ["Mathlib.Data.ZMod.Basic", "Mathlib.Data.List.GetD", "Mathlib.Tactic.LinearCombination"],
}.items():
    p = DEST / "ShrincsGolfCandidate/Match" / (name + ".lean")
    before = p.read_bytes()
    after = "".join("import " + module + "\n" for module in modules).encode() + before
    assert body(before) == body(after)
    p.write_bytes(after)

# The later bounded PairEJ3 proof is replayed from its exact checked frozen sources.
proof_inputs = json.loads((HERE / "inputs-manifest.json").read_text())
for info in proof_inputs["overrides"]:
    if not info["target"].startswith("ShrincsGolfCandidate/S2795/PairEJ3"):
        continue
    path = DEST / info["target"]
    if info["base_sha256"] is None:
        assert not path.exists()
    else:
        assert hashlib.sha256(path.read_bytes()).hexdigest() == info["base_sha256"]
    data = (HERE / info["snapshot"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == info["snapshot_sha256"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)

p = DEST / "Solution.lean"
p.write_text(once(p.read_text(), "= 23420 :=", "= 23418 :="))
p = DEST / "claim.json"
claim = json.loads(p.read_text())
assert claim["A"] == 23420 and claim["S"] == 2760 and claim["C"] == 552000
claim["A"] = 23418
p.write_text(json.dumps(claim, separators=(",", ":")) + "\n")
print(json.dumps({"draft": str(DEST), "claim": claim, "base_officially_verified": False,
                  "draft_officially_verified": False, "code_words_changed": False,
                  "active_732_package_touched": False}, indent=2))
