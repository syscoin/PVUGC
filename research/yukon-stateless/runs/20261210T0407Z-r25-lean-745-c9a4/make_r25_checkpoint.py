#!/usr/bin/env python3
"""Preserve the selected #745-based Lean qualification snapshot."""
from pathlib import Path
import datetime, hashlib, json

root = Path(__file__).resolve().parent
run = "research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4"
items, manifest = [], []

def add(source, destination):
    data = (root / source).read_bytes()
    items.append({"path": run + "/" + destination, "mode": "100644", "type": "blob", "content": data.decode()})
    manifest.append({"path": destination, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})

for p in sorted((root / "retarget745").iterdir()):
    if p.is_file() and p.suffix in [".py", ".json", ".md"]:
        add(p.relative_to(root), "candidate/" + p.name)
for p in sorted((root / "retarget745/inputs").rglob("*")):
    if p.is_file():
        add(p.relative_to(root), "candidate/" + str(p.relative_to(root / "retarget745")))
for name in ["Solution.lean", "claim.json"]:
    add("retarget745/submission/" + name, "candidate/exports/" + name)
for source, destination in [
    ("decoder/RETARGET745_CALLER_REVIEW.json", "evidence/RETARGET745_CALLER_REVIEW.json"),
    ("decoder/RETARGET_TAIL_PROOF_REPORT.md", "TAIL-PROOF-REPORT.md"),
    ("retarget729/optimize_tail.py", "derivation/optimize_tail.py"),
    ("retarget729/tail-optimization.json", "derivation/tail-optimization.json"),
    ("toolchain/retarget729-taillz-success.json", "evidence/taillz-success.json"),
    ("decoder/RetargetTailAxioms.lean", "evidence/RetargetTailAxioms.lean"),
    ("decoder/RetargetTailAxioms.build.json", "evidence/RetargetTailAxioms.build.json"),
    ("decoder/RetargetTailAxioms.build.log", "evidence/RetargetTailAxioms.build.log"),
    ("toolchain/reuse-replay-status.json", "evidence/shared-build-status.json"),
    ("toolchain/environment-evidence.json", "evidence/environment-evidence.json"),
    ("toolchain/run_shared_build.py", "build-tools/run_shared_build.py"),
    ("make_r25_checkpoint.py", "make_r25_checkpoint.py")
]:
    add(source, destination)

status = json.loads((root / "retarget745/status.json").read_text())
status.update({
    "run_id": run.rsplit("/", 1)[-1],
    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "phase": "selected_candidate_full_lean_build_in_progress",
    "active_partition": "Complete pinned Lean qualification and upstream submission",
    "candidate_claim": status["draft_claim"],
    "full_solution_checked": False,
    "officially_verified": False,
    "latest_observed_verified": {
        "pr": 732, "S": 2760, "A": 23741, "C": 552000,
        "score": 185220488381, "verified": True,
        "head": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "contractCommit": "7fc93e1a61bb11674d343c3af63389b54a3a3fa7",
        "receipt": "https://github.com/Layr-Labs/shrincs.golf/pull/732#issuecomment-7574202016"
    },
    "nominal_reduction_from_observed_verified": 323,
    "own_stream_reduction_from_pending_base": 2,
    "next_step": "Finish exact VfBoot, SignBoot, SkelSolution and USearch builds; compile exact Solution and audit its permitted axioms; refresh the live verified record; submit only after the full qualification gate passes.",
    "build_strategy": "Two workers with a continuous 1.5GiB available-memory floor; reduce concurrency for heavy modules. Reuse all 754 unchanged common security sources.",
    "publication_access": "Normal Yukon CLI is installed, trace/telemetry disabled in isolated configuration. Device sign-in requested from user; authentication success not yet observed. Do not preserve session credentials or device code in research artifacts.",
    "local_root": str(root),
    "restartable": True,
    "previous_run": "runs/20261210T0355Z-r24-lean-732-c9a4"
})
report = """# R25: selected #745-based candidate; full Lean qualification underway

**S = 2,760; A = 23,418; C = 552,000. The full certificate and official result are pending.**

The selected candidate uses the exact pending #745 source and the already checked 119-byte prefix-dictionary stream. It saves one byte in each of the two images that embed that stream, without changing any instruction word or code address. This is a two-byte improvement over #745's claimed 23,420 bytes and a nominal 323-byte improvement over the latest observed verified #732 result of 23,741 bytes. The larger inherited savings belong to the upstream authors; our new encoding saves two bytes in this combined package.

Keygen is 5,036 bytes; signing is 12,391; verification is 5,991. The generic decoder has passed pinned Lean and an allowed-axiom audit. Both changed callers received independent source review; the full caller and certificate builds are now selected and running, not yet passed. Source policy and fresh exact reconstruction pass. See candidate/README.md for the detailed byte accounting, exact pins, source hashes, cycle calculations, provenance and recovery commands.

The pending upstream base combines the code savings from #732, #736, #742 and #729. It has not yet received an accepting receipt at this snapshot. Selecting it for our own complete verification avoids repeatedly rebuilding older runtime layouts as queued results arrive; it does not treat another author's claim as an accepted result. All 754 common security-source hashes match the ongoing build after the same four narrow import headers. No security argument, instruction semantics, contract, checker or dependency pin is changed.

The prior heavy CodeWMeanLawO and CodeWMeanG checks passed without source changes. The full graph now uses two workers with a continuously monitored memory floor. Exact runtime and certificate results must still be recorded before submission. No complete-Solution success or official acceptance is claimed here.

The existing hourly task follows the latest live verified record and the current remote checkpoint. Preserve the active full-build partition, avoid duplicate expensive jobs, and use expected-head Git updates. Normal Yukon device authentication has been requested while the build continues; its credentials and codes are deliberately excluded from this public evidence.
"""
for name, text in [("REPORT.md", report), ("progress.json", json.dumps(status, indent=2)+"\n"), ("SOURCE-MANIFEST.json", json.dumps(manifest, indent=2)+"\n")]:
    items.append({"path": run + "/" + name, "mode": "100644", "type": "blob", "content": text})

folder = root / "r25-checkpoint-packets"
folder.mkdir(exist_ok=True)
packets, packet, size = [], [], 0
for item in items:
    n = len(json.dumps(item))
    if packet and size + n > 100000:
        packets.append(packet)
        packet, size = [], 0
    packet.append(item)
    size += n
if packet:
    packets.append(packet)
for i, packet in enumerate(packets):
    (folder / f"packet-{i:02d}.json").write_text(json.dumps(packet))
(folder / "index.json").write_text(json.dumps({"packets": len(packets), "files": len(items), "run": run}, indent=2))
print(json.dumps({"packets": len(packets), "files": len(items), "run": run}))
