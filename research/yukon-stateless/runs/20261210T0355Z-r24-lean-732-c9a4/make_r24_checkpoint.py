#!/usr/bin/env python3
"""Snapshot the exact #732 candidate without copying the unchanged baseline."""
from pathlib import Path
import datetime, hashlib, json

root = Path(__file__).resolve().parent
run = "research/yukon-stateless/runs/20261210T0355Z-r24-lean-732-c9a4"
records, hashes = [], []

def add(source, name):
    data = (root / source).read_bytes()
    records.append({"path": run + "/" + name, "mode": "100644", "type": "blob", "content": data.decode()})
    hashes.append({"path": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})

for p in sorted((root / "retarget732").iterdir()):
    if p.is_file():
        add(p.relative_to(root), "candidate/" + p.name)
for p in sorted((root / "retarget732/inputs").rglob("*")):
    if p.is_file():
        add(p.relative_to(root), "candidate/" + str(p.relative_to(root / "retarget732")))
for name in ["Solution.lean", "claim.json"]:
    add("retarget732/submission/" + name, "candidate/exports/" + name)
for source, target in [
    ("decoder/retarget732_vf_boot.py", "derivation/retarget732_vf_boot.py"),
    ("retarget729/optimize_tail.py", "derivation/optimize_tail.py"),
    ("retarget729/tail-optimization.json", "derivation/tail-optimization.json"),
    ("decoder/RETARGET_TAIL_PROOF_REPORT.md", "TAIL-PROOF-REPORT.md"),
    ("toolchain/retarget729-taillz-success.json", "evidence/taillz-success.json"),
    ("decoder/RetargetTailAxioms.lean", "evidence/RetargetTailAxioms.lean"),
    ("decoder/RetargetTailAxioms.build.json", "evidence/RetargetTailAxioms.build.json"),
    ("decoder/RetargetTailAxioms.build.log", "evidence/RetargetTailAxioms.build.log"),
    ("toolchain/reuse-replay-status.json", "evidence/shared-build-status.json"),
    ("toolchain/environment-evidence.json", "evidence/environment-evidence.json"),
    ("r23-checkpoint-packets/automation-update.json", "evidence/automation-update.json"),
    ("make_r24_checkpoint.py", "make_r24_checkpoint.py")
]:
    add(source, target)

status = json.loads((root / "retarget732/status.json").read_text())
status.update({
    "run_id": run.rsplit("/", 1)[-1],
    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "phase": "full_lean_qualification_in_progress",
    "active_partition": "Full pinned Lean qualification and compatible runtime transfer",
    "full_solution_checked": False,
    "latest_observed_verified": {
        "pr": 732, "S": 2760, "A": 23741, "C": 552000,
        "score": 185220488381, "verified": True,
        "head": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "contractCommit": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "receipt": "https://github.com/Layr-Labs/shrincs.golf/pull/732#issuecomment-7574202016"
    },
    "pending_risks": "Smaller pending submissions are not accepted results. Refresh official receipts before submitting; preserve reusable proofs if overtaken.",
    "next_step": "Build exact Match.SkelSolution and Match.Machine.USearch endpoints, then exact Solution, its full axiom audit and policy check. Refresh verified floor and publish a qualified improvement through normal Yukon/GitHub submission.",
    "publication_access": "Research GitHub connector writes work. No existing sidhujag/syscoin shrincs.golf fork found; fork creation absent from connector. Local browser unavailable; cloud GitHub page visibly signed out. Yukon CLI installed without authenticated session. Finish concrete proof package before asking user to complete sign-in if necessary.",
    "local_root": str(root), "restartable": True,
    "previous_run": "runs/20261210T0348Z-r23-lean-combined-c9a4"
})
report = """# R24: exact #732 verifier candidate and active Lean qualification

**S = 2,760; A = 23,676; C = 552,000. Full certificate and official verification pending.**

The latest observed accepted result is #732 at A23,741. This candidate retains its keygen and signer byte for byte and ports the #729 Q startup plus the already checked prefix-dictionary decoder into its shorter verifier core. The nominal improvement is 65 bytes: 64 from composing the earlier Q approach with #732 and one from the new119-byte stream. This is a program-byte tiebreak improvement, with no signature-size reduction.

The full generic decoder and its axiom audit passed. The new relocated caller still requires compilation. The full common security build is running against unchanged sources; only #732's runtime certificate adapter differs outside the Machine directory. Exact source policy and independent full reconstruction passed. See candidate/README.md for code/data accounting, exact PCs, source hashes, proof status and reconstruction commands.

Do not call this candidate verified or upload it as proof-complete yet. Continue the whole Solution build and transitive axiom audit. The hourly task has been updated to the live-record goal and the active qualification work. Preserve concurrent research and use an expected-head update when publishing checkpoints.

The source package includes all changed files and exact baseline/hash instructions. The unchanged accepted baseline stays upstream. Pending #736/#742/#745/#746 are tracked only as pending submissions, not verified records. If one is accepted, transfer compatible checked work instead of claiming an obsolete score beats the live record.
"""
for name, content in [("REPORT.md", report), ("progress.json", json.dumps(status, indent=2)+"\n"), ("SOURCE-MANIFEST.json", json.dumps(hashes, indent=2)+"\n")]:
    records.append({"path": run + "/" + name, "mode": "100644", "type": "blob", "content": content})

out = root / "r24-checkpoint-packets"
out.mkdir(exist_ok=True)
packets, current, size = [], [], 0
for item in records:
    n = len(json.dumps(item))
    if current and n + size > 100000:
        packets.append(current)
        current, size = [], 0
    current.append(item)
    size += n
if current:
    packets.append(current)
for i, packet in enumerate(packets):
    (out / f"packet-{i:02d}.json").write_text(json.dumps(packet))
(out / "index.json").write_text(json.dumps({"packets": len(packets), "files": len(records), "run": run}, indent=2))
print(json.dumps({"packets": len(packets), "files": len(records), "run": run}))
