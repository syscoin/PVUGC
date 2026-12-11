#!/usr/bin/env python3
"""Read-only exact-head comparison for the verifier-only PR #727 combination."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
CHECKOUT = ROOT / "checkout"
HERE = Path(__file__).resolve().parent
MACHINE = "submission/ShrincsGolfCandidate/Match/Machine/"
H727 = "76fb85aa91eaba8a74a7193580a086f97002123e"
H729 = "0c97626d3503db7632b342a234f85d229a2f7b13"

def git_source(head, name):
    return subprocess.check_output(
        ["git", "show", f"{head}:{MACHINE}{name}.lean"], cwd=CHECKOUT
    ).decode()

def sha(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()

def literal(source, name):
    match = re.search(r"^def " + re.escape(name) + r"\s*:[^\n]*:=\s*\[(.*?)\]", source, re.M | re.S)
    if match is None:
        raise ValueError(f"No literal definition for {name}")
    values = re.findall(r"(0x[0-9a-fA-F]+|[0-9]+)#(8|32|64)\b", match.group(1))
    assert values
    return b"".join(int(value, 0).to_bytes(int(width) // 8, "little") for value, width in values)

old = git_source(H727, "Img")
new = git_source(H729, "Img")
candidate = (ROOT / "retarget729" / MACHINE / "Img.lean").read_text()
sign = git_source(H727, "ImgSignData")
tables = []
for name in ["mtBytes", "roBytes", "roWords", "mtPacked", "vfData"]:
    a, b, c = [literal(s, name) for s in [old, new, candidate]]
    assert a == b == c, name
    tables.append({"name": name, "bytes": len(a), "identical_in_all_three": True, "sha256": sha(a)})

core = [s.split("def CODE_VF_boot", 1)[0] for s in [old, new, candidate]]
assert core[0] == core[1] == core[2]
old_data = literal(old, "mtPacked") + literal(old, "vfData")
assert literal(sign, "signPackedData") == old_data
data = literal(candidate, "mtPacked") + literal(candidate, "vfDataQ")
raw = literal(candidate, "roBytes")
stream = literal(candidate, "vfDataQ")[256:]
decoded = bytearray(raw[:824])
tokens = []
pos = 0
while pos < len(stream):
    encoded_at = pos
    byte = stream[pos]
    pos += 1
    dst = len(decoded)
    if byte < 128:
        decoded.append(byte)
        tokens.append({"kind": "literal", "dst": dst, "stream_offset": encoded_at, "steps": 7})
    else:
        length, distance = 256 - byte, stream[pos]
        pos += 1
        assert 0 < distance <= len(decoded)
        source = len(decoded) - distance
        for _ in range(length):
            decoded.append(decoded[-distance])
        tokens.append({"kind": "copy", "dst": dst, "stream_offset": encoded_at, "length": length,
                       "distance": distance, "source": source, "steps": 7 + 6 * length})
assert bytes(decoded) == raw
external = [dict(token_index=i, **token) for i, token in enumerate(tokens)
            if token["kind"] == "copy" and token["source"] < 824]
assert len(stream) == 119
assert len(tokens) == 90
assert sum(t["steps"] for t in tokens) + 1 == 3865

owned_sources = {}
for name in ["Img", "Rod", "MtExpandQ", "RodecQ", "TailLZ", "VfBoot", "VerifyTopStart", "VerifyTop"]:
    path = ROOT / "retarget729" / MACHINE / f"{name}.lean"
    owned_sources[name] = {"path": str(path), "sha256": sha(path.read_bytes())}

result = {
    "baseline_head": H727,
    "verifier_source_head": H729,
    "comparison_kind": "Static source and byte comparison, not a Lean acceptance receipt",
    "shared_tables": tables,
    "shared_verifier_prefix_source_sha256": sha(core[0]),
    "shared_verifier_prefix_words": 1444,
    "legacy_signPackedData_equals_preserved_bootData": True,
    "legacy_boot_data_sha256": sha(old_data),
    "legacy_boot_data_bytes": len(old_data),
    "candidate_verifier_data_bytes": len(data),
    "candidate_verifier_data_sha256": sha(data),
    "candidate_tail_stream_bytes": len(stream),
    "candidate_tail_stream_sha256": sha(stream),
    "tail_output_exactly_matches_raw_table": True,
    "tail_token_count": len(tokens),
    "tail_steps_including_entry_lui": sum(t["steps"] for t in tokens) + 1,
    "prefix_dictionary_copies": external,
    "image_sizes": {"keygen": 5124, "sign": 12888, "verify": 6395, "total": 24407},
    "baseline_total": 24468,
    "improvement_bytes": 61,
    "new_verifier_proof_cycle_bound": 130 * 2263 + 250200 + 7286,
    "cycle_limit": 552000,
    "cycle_headroom": 552000 - (130 * 2263 + 250200 + 7286),
    "replace_baseline_files": ["Img", "Rod", "VfBoot", "VerifyTopStart", "VerifyTop"],
    "add_files": ["MtExpandQ", "RodecQ", "TailLZ"],
    "preserve_baseline_files": ["RodInit", "NibbleTail", "MtExpand", "Rodec", "SignBoot", "ImgKeygen", "ImgSign", "ImgSignData", "all keygen/sign continuation and search proofs"],
    "source_snapshots": owned_sources,
}
(HERE / "verifier-combination.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps({key: value for key, value in result.items() if key not in ["shared_tables", "source_snapshots"]}, indent=2))
