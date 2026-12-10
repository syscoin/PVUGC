#!/usr/bin/env python3
"""Preserve the exact combined candidate and its partial Lean qualification."""
from pathlib import Path
import datetime
import hashlib
import json

base = Path(__file__).resolve().parent
run_id = "20261210T0348Z-r23-lean-combined-c9a4"
run = "research/yukon-stateless/runs/" + run_id
files, manifest = [], []

def add(source, destination):
    path = base / source
    if not path.is_file():
        raise FileNotFoundError(path)
    data = path.read_bytes()
    files.append({"path": run + "/" + destination, "mode": "100644",
                  "type": "blob", "content": data.decode()})
    manifest.append({"path": destination, "bytes": len(data),
                     "sha256": hashlib.sha256(data).hexdigest()})

for path in sorted((base / "retarget727/inputs").rglob("*")):
    if path.is_file():
        add(path.relative_to(base), "candidate/" + str(path.relative_to(base / "retarget727")))
for name in ["reconstruct.py", "inputs-manifest.json", "changed-files.json", "all-source-hashes.json", "status.json"]:
    add("retarget727/" + name, "candidate/" + name)
for name in ["Solution.lean", "claim.json"]:
    add("retarget727/submission/" + name, "candidate/exports/" + name)
for source, destination in [
    ("retarget729/optimize_tail.py", "optimization/optimize_tail.py"),
    ("retarget729/tail-optimization.json", "optimization/tail-optimization.json"),
    ("transport/pr727/verifier-combination.json", "evidence/verifier-combination.json"),
    ("transport/pr727/compare_verifier.py", "evidence/compare_verifier.py"),
    ("transport/pr727/source-manifest.json", "evidence/base-source-manifest.json"),
    ("decoder/RETARGET_TAIL_PROOF_REPORT.md", "TAIL-PROOF-REPORT.md"),
    ("toolchain/retarget729-taillz-success.json", "evidence/taillz-success.json"),
    ("decoder/RetargetTailAxioms.lean", "evidence/RetargetTailAxioms.lean"),
    ("decoder/RetargetTailAxioms.build.json", "evidence/RetargetTailAxioms.build.json"),
    ("decoder/RetargetTailAxioms.build.log", "evidence/RetargetTailAxioms.build.log"),
    ("toolchain/candidate-overrides.json", "evidence/candidate-overrides.json"),
    ("toolchain/narrow/SearchAll.build.json", "evidence/SearchAll.build.json"),
    ("toolchain/narrow/SearchAll.build.log", "evidence/SearchAll.build.log"),
    ("toolchain/environment-evidence.json", "evidence/environment-evidence.json"),
    ("toolchain/run_shared_build.py", "build-tools/run_shared_build.py"),
    ("run_lean.py", "build-tools/run_lean.py"),
    ("make_r23_checkpoint.py", "make_r23_checkpoint.py")
]:
    add(source, destination)

now = datetime.datetime.now(datetime.timezone.utc).isoformat()
status = {
    "run_id": run_id, "updated_at": now,
    "status": "active_common_proof_build_and_retarget_after_record_change",
    "candidate": "R23 combined #727 keygen/sign with improved #729 verifier",
    "candidate_claim": {"S": 2760, "A": 24407, "C": 552000},
    "candidate_tree_sha256": "665740353a4f437b0223afc9d7dc524d9382d9bccbc43c43e2d2337686861d69",
    "candidate_base": "76fb85aa91eaba8a74a7193580a086f97002123e",
    "image_bytes": {"keygen": 5124, "sign": 12888, "verify": 6395},
    "full_decoder_lean_checked": True, "decoder_axiom_audit_passed": True,
    "full_solution_checked": False, "officially_verified": False,
    "current_record_improvement": False,
    "latest_verified": {
        "pr": 732, "S": 2760, "A": 23741, "C": 552000,
        "score": 185220488381, "verified": True,
        "head": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "contractCommit": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "receipt": "https://github.com/Layr-Labs/shrincs.golf/pull/732#issuecomment-7574202016"
    },
    "next_step": "Continue reusable full security proof build; compare exact #732 image changes and transfer checked optimizations. Compile the resulting full Solution and audit its allowed axioms before upstream submission.",
    "restartable": True,
    "local_working_directory": str(base),
    "active_partition": "pinned Lean full qualification and current-baseline composition",
    "prior_r22": "runs/20261210T0304Z-r22-729-transfer-dcb8",
    "prior_r22_scope": "Independent three-byte stream saving retained for later composition; no claim it has passed Lean."
}
report = f"""# R23: full decoder proof checked; combined size target overtaken

Updated: {now}.

The exact new prefix-dictionary decoder proof passes pinned Lean 4.33.1. Its transitive axiom audit contains only propext, Classical.choice, and Quot.sound. This is an actual instruction-level theorem: given the previously decoded prefix, the 17-word decoder completes in 3,865 ordinary steps, reconstructs all 178 words, preserves memory below the table, and makes no oracle calls. All 90 token obligations and the 3,864-cycle token-loop sum are kernel checked. Source and command hashes, exit status, resource measurements and the complete theorem scope are in TAIL-PROOF-REPORT.md and evidence/.

The proof initially exceeded local memory when checking all token obligations in one reduction. Splitting the same predicate into individual kernel-checked token facts and deriving the word-byte relation structurally reduced peak memory enough for the full proof to pass. No premise or obligation was removed.

The R23 package combines exact accepted #727 keygen/sign images with the improved #729 verifier. Images are 5,124 + 12,888 + 6,395 = 24,407 bytes, at S=2,760 and C=552,000. Shared raw tables and the verifier core match exactly. It retains #727's signer and its legacy decoder proofs. Four narrowed import headers preserve the proof bodies byte for byte. The source policy check passed with 988 entries and 14,898,248 bytes; this is not a complete certificate acceptance.

The full combined Solution is not yet checked. While it was being assembled, #732 received an official verified result of A=23,741 at the same S and C. Therefore R23 is already overtaken and must not be called or submitted as the current winning result. Receipt: {status['latest_verified']['receipt']} . The live target must be refreshed again before submission.

Continue the reusable cryptographic/security dependency build while comparing #732's executable changes. Transfer the checked optimization to the latest accepted construction where compatible. The independent R22 stream optimization remains preserved in its own run, with its own unqualified status. Avoid duplicating the active expensive build.

## Reconstruction

Obtain the exact upstream repository at 76fb85aa91eaba8a74a7193580a086f97002123e. Read candidate/reconstruct.py for its command-line arguments, use that exact baseline and the adjacent frozen candidate/inputs files, and verify candidate/changed-files.json and candidate/all-source-hashes.json. The final claim and Solution are preserved in candidate/exports. Do not alter trusted contract files, checker, build pins or workflow. Build receipts identify the absolute paths used in this execution; adjust only paths when recovering elsewhere.

## Submission state

No upstream submission, complete-certificate claim, or official acceptance is asserted. The user has authorized normal publication once a candidate qualifies and beats the live verified result. This checkpoint preserves actual checked proofs and pending source, with attribution and licenses retained.
"""
for name, content in [("REPORT.md", report), ("progress.json", json.dumps(status, indent=2)+"\n"),
                      ("SOURCE-MANIFEST.json", json.dumps(manifest, indent=2)+"\n")]:
    files.append({"path": run + "/" + name, "mode": "100644", "type": "blob", "content": content})

directory = base / "r23-checkpoint-packets"
directory.mkdir(exist_ok=True)
packets, packet, size = [], [], 0
for item in files:
    count = len(json.dumps(item))
    if packet and size + count > 100000:
        packets.append(packet)
        packet, size = [], 0
    packet.append(item)
    size += count
if packet:
    packets.append(packet)
for i, packet in enumerate(packets):
    (directory / f"packet-{i:02d}.json").write_text(json.dumps(packet))
(directory / "index.json").write_text(json.dumps({"packets": len(packets), "files": len(files), "status": status}, indent=2))
print(json.dumps({"packets": len(packets), "files": len(files), "status": status["status"]}))
