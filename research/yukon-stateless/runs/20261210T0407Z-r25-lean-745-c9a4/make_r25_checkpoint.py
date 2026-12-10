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
    ("toolchain/serial-pairej3-memory-stop.json", "evidence/serial-pairej3-memory-stop.json"),
    ("toolchain/pairlaw-header-fix.json", "evidence/pairlaw-header-fix.json"),
    ("toolchain/pairlaw-header-pass.json", "evidence/pairlaw-header-pass.json"),
    ("toolchain/paireval-header-fix.json", "evidence/paireval-header-fix.json"),
    ("toolchain/paireval-header-pass.json", "evidence/paireval-header-pass.json"),
    ("toolchain/pairej3-bounded-adoption.json", "evidence/pairej3-bounded-adoption.json"),
    ("toolchain/pairej3-selected-lake-pass.json", "evidence/pairej3-selected-lake-pass.json"),
    ("toolchain/pairej3-selected-lake-pass.log", "evidence/pairej3-selected-lake-pass.log"),
    ("toolchain/inactive-nonproof-prune.json", "evidence/inactive-nonproof-prune.json"),
    ("toolchain/shadow-output-retirement.json", "evidence/shadow-output-retirement.json"),
    ("toolchain/serial-post-pairej3-memory-stop.json", "evidence/serial-post-pairej3-memory-stop.json"),
    ("toolchain/serial-post-pairej3-memory-stop.log", "evidence/serial-post-pairej3-memory-stop.log"),
    ("toolchain/bounded-runtime-batch-success.json", "evidence/bounded-runtime-batch-success.json"),
    ("toolchain/bounded-runtime-batch-success.log", "evidence/bounded-runtime-batch-success.log"),
    ("toolchain/static-linker-retirement.json", "evidence/static-linker-retirement.json"),
    ("toolchain/static-linker-archive-inventory.json", "evidence/static-linker-archive-inventory.json"),
    ("toolchain/native-link-source-closure-summary.json", "evidence/native-link-source-closure-summary.json"),
    ("cache-checkpoints/lean4331-static-linker-inputs-20261210T064448Z.receipt.json", "cache-recovery/lean4331-static-linker-inputs.receipt.json"),
    ("cache-checkpoints/lean4331-static-linker-inputs-20261210T064448Z.manifest.json", "cache-recovery/lean4331-static-linker-inputs.manifest.json"),
    ("cache-checkpoints/lean4331-static-linker-inputs-20261210T064448Z.RECOVERY.md", "cache-recovery/lean4331-static-linker-inputs.RECOVERY.md"),
    ("cache-checkpoints/pairej3-shadow-outputs-20261210T063404Z.receipt.json", "cache-recovery/pairej3-shadow-outputs.receipt.json"),
    ("cache-checkpoints/pairej3-shadow-outputs-20261210T063404Z.manifest.json", "cache-recovery/pairej3-shadow-outputs.manifest.json"),
    ("cache-checkpoints/pairej3-shadow-outputs-20261210T063404Z.RECOVERY.md", "cache-recovery/pairej3-shadow-outputs.RECOVERY.md"),
    ("transport/live-refresh-20261210T0611Z.json", "evidence/live-refresh-20261210T0611Z.json"),
    ("toolchain/check_pairej3_direct.py", "build-tools/check_pairej3_direct.py"),
    ("toolchain/isolated/PairEJ3-direct.build.json", "evidence/PairEJ3-direct.build.json"),
    ("toolchain/isolated/PairEJ3-direct.build.log", "evidence/PairEJ3-direct.build.log"),
    ("toolchain/bounded-light-batch-first.json", "evidence/bounded-light-batch-first.json"),
    ("toolchain/bounded-light-batch-second.json", "evidence/bounded-light-batch-second.json"),
    ("toolchain/bounded-light-batch-success.json", "evidence/bounded-light-batch-success.json"),
    ("toolchain/bounded-light-batch-success.log", "evidence/bounded-light-batch-success.log"),
    ("toolchain/endpoint-build-progress.json", "evidence/endpoint-build-progress.json"),
    ("toolchain/heavy-table-progress.json", "evidence/heavy-table-progress.json"),
    ("cache-checkpoints/PUBLIC-CACHE-RECEIPT.json", "cache-recovery/PUBLIC-CACHE-RECEIPT.json"),
    ("cache-checkpoints/RECOVERY.md", "cache-recovery/RECOVERY.md"),
    ("cache-checkpoints/SOURCE-HASHES.json", "cache-recovery/SOURCE-HASHES.json"),
    ("toolchain/agent-state.json", "evidence/build-owner-state.json"),
    ("toolchain/environment-evidence.json", "evidence/environment-evidence.json"),
    ("toolchain/run_shared_build.py", "build-tools/run_shared_build.py"),
    ("toolchain/build_final_solution.py", "build-tools/build_final_solution.py"),
    ("make_r25_checkpoint.py", "make_r25_checkpoint.py")
]:
    add(source, destination)

# Preserve checked proof source and receipts, never the shadow artifact overlay.
shadow = root / "decoder/pairej3-bounded"
for directory in [shadow, shadow / "ShrincsGolfCandidate/S2795"]:
    for p in sorted(directory.iterdir()):
        if p.is_file() and p.suffix in [".lean", ".py", ".json", ".md", ".log", ".sha256"]:
            add(p.relative_to(root), "bounded-pairej3/" + str(p.relative_to(shadow)))
for name in ["prepare_candidate.py", "yukon-r25-verify.yml", "README.md", "request.json", "local-preflight-receipt.json", "github-ci-push-receipt.json", "bounded-github-ci-push-receipt.json", "workflow-observation.json"]:
    add("ci-r25/" + name, "ci-prepared/" + name)

status = json.loads((root / "retarget745/status.json").read_text())
source_report = json.loads((root / "retarget745/changed-files.json").read_text())
ci = json.loads((root / "ci-r25/workflow-observation.json").read_text())
ci_matches_source = ci["exact_candidate_source_tree_sha256"] == status["candidate_source_tree_sha256"]
baseline = json.loads((root / "retarget745/verified-baseline.json").read_text())
assert baseline["verified"] is True
same_signature_size = baseline["S"] == status["draft_claim"]["S"]
record_delta = baseline["A"] - status["draft_claim"]["A"] if same_signature_size else None
candidate_score = (status["draft_claim"]["S"] << 26) | status["draft_claim"]["A"]
runtime = json.loads((root / "toolchain/retarget745-runtime-success.json").read_text())
if runtime["source_tree_sha256"] != status["candidate_source_tree_sha256"]:
    continuity = json.loads((root / "retarget745/runtime-source-continuity.json").read_text())
    assert continuity.get("runtime_receipt_source_tree_sha256", continuity["previous_source_tree_sha256"]) == runtime["source_tree_sha256"]
    assert continuity["current_source_tree_sha256"] == status["candidate_source_tree_sha256"]
    assert continuity["runtime_receipt_sha256"] == hashlib.sha256((root / "toolchain/retarget745-runtime-success.json").read_bytes()).hexdigest()
    assert continuity["runtime_candidate_dependency_closure_unchanged"] is True
    assert continuity["archive_candidate_dependency_closure_unchanged"] is True
for module in runtime["checked_modules"]:
    path = root / "retarget745/submission" / (module["module"].replace(".", "/") + ".lean")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == module["source_sha256"], str(path)
assert {"ShrincsGolfCandidate.Match.Machine.VfBoot", "ShrincsGolfCandidate.Match.Machine.SignBoot"} <= {m["module"] for m in runtime["checked_modules"]}
status.update({
    "run_id": run.rsplit("/", 1)[-1],
    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "phase": "selected_candidate_full_lean_build_in_progress" if candidate_score < baseline["score"] else "candidate_overtaken_preserve_reusable_proof_and_check_transfer",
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
    "next_step": "The exact VfBoot and SignBoot now pass. Finish SkelSolution and USearch; compile exact Solution and audit its permitted axioms; refresh the live verified record; submit only after the full qualification gate passes." if candidate_score < baseline["score"] else "The live verified record has overtaken this candidate. Preserve reusable checked proofs, compare the exact newly accepted source, and transfer a concrete improvement before completing its full certificate and normal submission.",
    "build_strategy": "Keep one worker for heavy finite checks, the continuous 1536MiB available-memory guard and 512MiB free-disk guard. All 78 CodeWP modules and CodeWPathAll passed. PairEJ3's bounded replacement passed isolated Lean and its allowed-axiom audit, then the selected-source Lake build produced genuine artifacts. Subsequent large tables through PairET3 passed. The next actual RAM stop was PairEJ2; prepare a bounded shadow proof instead of repeating its oversized calculation. The disjoint SrTwins/SignerRand/UnsentProg batch passed. The compiler owner continues independent USearch prerequisites while the repair is prepared. Preserve historical receipts and freeze any source changes coherently.",
    "publication_access": "Normal Yukon CLI is installed, trace/telemetry disabled in isolated configuration. Device sign-in expired without approval; there is no authenticated session. A fresh sign-in will be required for submission. Do not preserve session credentials or device codes in research artifacts.",
    "local_root": str(root),
    "restartable": True,
    "previous_run": "runs/20261210T0355Z-r24-lean-732-c9a4"
})
record_comparison = (
    (f"The nominal program-size improvement over the latest observed verified #{baseline['pr']} "
     f"result (S={baseline['S']}, A={baseline['A']}) is {record_delta} bytes at the same signature size."
     if record_delta is not None and record_delta > 0 else
     f"The latest observed verified #{baseline['pr']} has S={baseline['S']}, A={baseline['A']}. This candidate is {-record_delta} program bytes larger and no longer improves the verified record.")
    if same_signature_size else
    f"The latest observed verified #{baseline['pr']} has S={baseline['S']}, A={baseline['A']}; "
    f"signature sizes differ, so compare the exact scores. Candidate claim wins: {candidate_score < baseline['score']}."
)
report = f"""# R25: selected #745-based candidate; full Lean qualification underway

**S = 2,760; A = 23,418; C = 552,000. The full certificate and official result are pending.**

The selected candidate uses the exact pending #745 source and the already checked 119-byte prefix-dictionary stream. It saves one byte in each of the two images that embed that stream, without changing any instruction word or code address. This is a two-byte improvement over #745's claimed 23,420 bytes. {record_comparison} The larger inherited savings belong to the upstream authors; our new encoding saves two bytes in this combined package.

Keygen is 5,036 bytes; signing is 12,391; verification is 5,991. The generic decoder has passed pinned Lean and an allowed-axiom audit. Both changed callers received independent source review and now PASS Lean against the exact selected source: VfBoot in 9.3 seconds, SignBoot in 14 seconds, and the rebuilt TailLZ in 84 seconds. All fourteen runtime prerequisite modules passed. The complete certificate and its final axiom audit remain pending. Source policy and fresh exact reconstruction pass. See candidate/README.md and evidence/retarget745-runtime-success.json for source hashes, commands, byte accounting, cycle calculations and recovery commands.

The pending upstream base combines the code savings from #732, #736, #742 and #729. It has not yet received an accepting receipt at this snapshot. Selecting it for our own complete verification avoids repeatedly rebuilding older runtime layouts as queued results arrive; it does not treat another author's claim as an accepted result. Four earlier narrow import headers preserve their proof bodies. Two consumers, PairLaw and PairEval, now explicitly import definitions they formerly obtained through the Mathlib umbrella. Those two repaired modules passed Lean with byte-identical proof bodies. The new source identity and continuity from the historical runtime/cache receipts are recorded separately; old pass receipts were not relabeled as new executions.

All 78 classified CodeWP finite-table modules and the combining CodeWPathAll theorem passed. A subsequent serial PairEJ3 calculation reached the continuous 1536MiB available-memory floor, without emitting a logical error. The bounded seven-root light batch then found missing imports in PairLaw and PairEval; their local header repairs passed, and the complete batch exited 0. One exact-source PairEJ3 diagnostic also reached the memory guard.

The large table equality has now been proved through smaller checked stages. All five replacement/helper modules and the external seven-declaration axiom audit passed pinned Lean in 294.342 seconds total, with highest sampled RSS about 4.78 GiB. The original exported theorem type, literal calculations, machine images and claim are unchanged. Its final theorem uses only propext, Classical.choice and Quot.sound. The five checked source files were adopted; shadow objects and traces were not copied into the shared cache. The normal selected-source Lake build then independently passed in 310.16 seconds and produced genuine artifacts/traces. See bounded-pairej3/PROOF_REPORT.md and evidence/pairej3-selected-lake-pass.json. These are compiler measurements, not signature-runtime benchmarks. The complete certificate and final axiom audit must still finish before submission.

The subsequent serial build passed additional large finite calculations through PairET3, then stopped cleanly at the RAM guard inside PairEJ2 (1471 MiB available, exit 130; no logical error). A bounded replacement is being prepared separately. The disjoint SrTwins, SignerRand and UnsentProg batch passed eleven actual module builds in 52.708 seconds. Independent USearch prerequisites remain active; two observed consumer import regressions in SrBatch and SrCall will receive explicit Mathlib.Data.List.GetD imports with their proof bodies unchanged. These proposed repairs are not yet part of this frozen source.

A dependency-closed partial cache of 402 completed candidate modules has been preserved for recovery: 415798003 bytes, SHA256 4e49a7315d914d0342402e9a5f34534d0d1ef919b162ef2ff691f29430207873. Every one of its 2817 archive members was checked by size and SHA256. It contains the earlier source snapshot's genuine completed artifacts, including CodeWPathAll and both startup modules, and excludes the unfinished certificate. Public recovery metadata is in cache-recovery; private transfer locations are deliberately omitted. This is a partial development cache, not a verification certificate.

The original isolated PairEJ3 outputs have also been preserved in a verified recovery archive before retiring those inactive local copies; the genuine selected-source Lake artifacts remain. Twenty inactive static linker libraries were separately archived and verified before local retirement. Their recovery archive is 68576151 bytes with SHA256 e6041e1c0b7f52c799779a311d83f3a4e37fa3f7442e1fed07e32942aabbea02. They must be restored before any future native executable, cache-helper or other linking build. The current selected Lean module/final-audit closure does not link them. The exact inventory, source-specific analysis, integrity receipts and recovery instructions are preserved; shared proof objects, dynamic libraries, compiler binaries and sources remain intact.

An isolated upstream submission checkout has also been prepared. Its {source_report['candidate_files']} candidate files match the frozen source digest, its 37 tracked files outside submission match the trusted base, and its source policy and git diff whitespace check pass. The staging receipt is preserved with this checkpoint. No upstream upload has occurred.

The independent stock-checker CI job is {ci['status']} at {ci['run_url']} on the separate ci/yukon-r25-verify-20261210 branch. Its recorded source hash is {ci['exact_candidate_source_tree_sha256']}; exact match to this current candidate: {ci_matches_source}. The older d5 job was cancelled through normal branch concurrency before running when the current request superseded it. The workflow, observed status and history are preserved in ci-prepared/. This is not a Yukon submission or acceptance; monitor its actual outcome and keep source identities distinct.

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
