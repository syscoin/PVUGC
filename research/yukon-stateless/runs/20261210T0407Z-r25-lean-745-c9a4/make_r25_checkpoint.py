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
    ("toolchain/retarget745-runtime-success.json", "evidence/retarget745-runtime-success.json"),
    ("submit745-staging-receipt.json", "evidence/submit745-staging-receipt.json"),
    ("toolchain/combined-two-worker-memory-stop.json", "evidence/combined-two-worker-memory-stop.json"),
    ("toolchain/download-archive-prune-receipt.json", "evidence/download-archive-prune-receipt.json"),
    ("decoder/RetargetTailAxioms.lean", "evidence/RetargetTailAxioms.lean"),
    ("decoder/RetargetTailAxioms.build.json", "evidence/RetargetTailAxioms.build.json"),
    ("decoder/RetargetTailAxioms.build.log", "evidence/RetargetTailAxioms.build.log"),
    ("decoder/Retarget745FinalAxioms.lean", "audit/Retarget745FinalAxioms.lean"),
    ("decoder/run_final_axiom_audit.py", "audit/run_final_axiom_audit.py"),
    ("decoder/FINAL_CERTIFICATE_AUDIT.md", "audit/FINAL_CERTIFICATE_AUDIT.md"),
    ("decoder/Retarget745FinalAxioms.prepared.json", "audit/Retarget745FinalAxioms.prepared.json"),
    ("transport/pr749/PORTABILITY.md", "comparison-pr749/PORTABILITY.md"),
    ("transport/pr749/portability-report.json", "comparison-pr749/portability-report.json"),
    ("transport/pr749/BYTE_ONLY_PROPOSAL.md", "comparison-pr749/BYTE_ONLY_PROPOSAL.md"),
    ("transport/pr749/byte_only_scan.py", "comparison-pr749/byte_only_scan.py"),
    ("transport/pr749/byte-only-scan-results.json", "comparison-pr749/byte-only-scan-results.json"),
    ("r25-checkpoint-packets/automation-runtime-update.json", "evidence/automation-runtime-update.json"),
    ("toolchain/reuse-replay-status.json", "evidence/shared-build-status.json"),
    ("toolchain/shared-build-processes.json", "evidence/shared-build-processes.json"),
    ("toolchain/serial-build-interruption-20261210T0447Z.json", "evidence/serial-build-interruption-20261210T0447Z.json"),
    ("toolchain/agent-state.json", "evidence/build-owner-state.json"),
    ("toolchain/environment-evidence.json", "evidence/environment-evidence.json"),
    ("toolchain/run_shared_build.py", "build-tools/run_shared_build.py"),
    ("toolchain/build_final_solution.py", "build-tools/build_final_solution.py"),
    ("make_r25_checkpoint.py", "make_r25_checkpoint.py")
]:
    add(source, destination)

status = json.loads((root / "retarget745/status.json").read_text())
baseline = json.loads((root / "retarget745/verified-baseline.json").read_text())
assert baseline["verified"] is True
same_signature_size = baseline["S"] == status["draft_claim"]["S"]
record_delta = baseline["A"] - status["draft_claim"]["A"] if same_signature_size else None
candidate_score = (status["draft_claim"]["S"] << 26) | status["draft_claim"]["A"]
runtime = json.loads((root / "toolchain/retarget745-runtime-success.json").read_text())
assert runtime["source_tree_sha256"] == status["candidate_source_tree_sha256"]
for module in runtime["checked_modules"]:
    path = root / "retarget745/submission" / (module["module"].replace(".", "/") + ".lean")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == module["source_sha256"], str(path)
assert {"ShrincsGolfCandidate.Match.Machine.VfBoot", "ShrincsGolfCandidate.Match.Machine.SignBoot"} <= {m["module"] for m in runtime["checked_modules"]}
status.update({
    "run_id": run.rsplit("/", 1)[-1],
    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "phase": "selected_candidate_full_lean_build_in_progress",
    "active_partition": "Complete pinned Lean qualification and upstream submission",
    "candidate_claim": status["draft_claim"],
    "full_solution_checked": False,
    "officially_verified": False,
    "runtime_caller_proofs_checked_in_this_environment": True,
    "checked_runtime_modules": len(runtime["checked_modules"]),
    "runtime_receipt": "evidence/retarget745-runtime-success.json",
    "latest_observed_verified": baseline,
    "nominal_reduction_from_observed_verified": record_delta,
    "candidate_claim_beats_observed_verified": candidate_score < baseline["score"],
    "own_stream_reduction_from_pending_base": 2,
    "next_step": "The exact VfBoot and SignBoot now pass. Finish SkelSolution and USearch; compile exact Solution and audit its permitted axioms; refresh the live verified record; submit only after the full qualification gate passes.",
    "build_strategy": "One worker for the remaining heavy arithmetic after the continuous 1.5GiB available-memory floor guard stopped a two-worker overlap. Successful artifacts are retained. Reuse all 754 unchanged common security sources.",
    "publication_access": "Normal Yukon CLI is installed, trace/telemetry disabled in isolated configuration. Device sign-in expired without approval; there is no authenticated session. A fresh sign-in will be required for submission. Do not preserve session credentials or device codes in research artifacts.",
    "local_root": str(root),
    "restartable": True,
    "previous_run": "runs/20261210T0355Z-r24-lean-732-c9a4"
})
record_comparison = (
    f"The nominal program-size difference from the latest observed verified #{baseline['pr']} "
    f"result (S={baseline['S']}, A={baseline['A']}) is {record_delta} bytes at the same signature size."
    if same_signature_size else
    f"The latest observed verified #{baseline['pr']} has S={baseline['S']}, A={baseline['A']}; "
    f"signature sizes differ, so compare the exact scores. Candidate claim wins: {candidate_score < baseline['score']}."
)
report = f"""# R25: selected #745-based candidate; full Lean qualification underway

**S = 2,760; A = 23,418; C = 552,000. The full certificate and official result are pending.**

The selected candidate uses the exact pending #745 source and the already checked 119-byte prefix-dictionary stream. It saves one byte in each of the two images that embed that stream, without changing any instruction word or code address. This is a two-byte improvement over #745's claimed 23,420 bytes. {record_comparison} The larger inherited savings belong to the upstream authors; our new encoding saves two bytes in this combined package.

Keygen is 5,036 bytes; signing is 12,391; verification is 5,991. The generic decoder has passed pinned Lean and an allowed-axiom audit. Both changed callers received independent source review and now PASS Lean against the exact selected source: VfBoot in 9.3 seconds, SignBoot in 14 seconds, and the rebuilt TailLZ in 84 seconds. All fourteen runtime prerequisite modules passed. The complete certificate and its final axiom audit remain pending. Source policy and fresh exact reconstruction pass. See candidate/README.md and evidence/retarget745-runtime-success.json for source hashes, commands, byte accounting, cycle calculations and recovery commands.

The pending upstream base combines the code savings from #732, #736, #742 and #729. It has not yet received an accepting receipt at this snapshot. Selecting it for our own complete verification avoids repeatedly rebuilding older runtime layouts as queued results arrive; it does not treat another author's claim as an accepted result. All 754 common security-source hashes match the ongoing build after the same four narrow import headers. No security argument, instruction semantics, contract, checker or dependency pin is changed.

The prior heavy CodeWMeanLawO and CodeWMeanG checks passed without source changes. The full graph now uses one worker for the remaining heavy arithmetic, after the continuous 1.5GiB available-memory guard stopped a two-worker overlap. Successful artifacts were retained; this resource stop was not a theorem failure. The exact runtime startup results are recorded; the complete certificate and final axiom audit must still finish before submission. No complete-Solution success or official acceptance is claimed here.

An isolated upstream submission checkout has also been prepared. Its 978 candidate files match the frozen source digest, its 37 tracked files outside submission match the trusted base, and its source policy and git diff whitespace check pass. The staging receipt is preserved with this checkpoint. No upstream upload has occurred.

The existing hourly task follows the latest live verified record and the current remote checkpoint. Preserve the active full-build partition, avoid duplicate expensive jobs, and use expected-head Git updates. Normal Yukon device authentication expired without approval while the build continued; a fresh sign-in is required for submission. Credentials and device codes are excluded from this public evidence.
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
