#!/usr/bin/env python3
"""Snapshot source and evidence for a reviewable research Git checkpoint."""
from pathlib import Path
import datetime
import hashlib
import json

base = Path(__file__).resolve().parent
run = "research/yukon-stateless/runs/20261210T0030Z-r20-lean-c9a4"
files = []
manifest = []

def is_checked(source, receipt, allow_legacy_receipt=False):
    src = base / source
    rec = base / receipt
    if not src.is_file() or not rec.is_file():
        return False
    data = json.loads(rec.read_text())
    recorded_hash = data.get("source_sha256")
    hash_ok = (recorded_hash == hashlib.sha256(src.read_bytes()).hexdigest()
               or (allow_legacy_receipt and recorded_hash is None))
    return (data.get("exit_code") == 0
            and hash_ok
            and data.get("source_unchanged", True))

def add(src, dst, status="checkpoint_component"):
    p = base / src
    if not p.is_file():
        return
    data = p.read_bytes()
    content = data.decode()
    files.append({"path": f"{run}/{dst}", "mode": "100644", "type": "blob", "content": content})
    manifest.append({"path": dst, "sha256": hashlib.sha256(data).hexdigest(),
                     "bytes": len(data), "status": status})

for name in ["FiniteMemory", "MemoryBridge", "DecoderData", "DecoderTrace", "SparseTrace", "SparseSignProbe"]:
    add(f"decoder/{name}.lean", f"proofs/{name}.lean", "kernel_checked_component")
for name in ["LoadingBridge", "ConcreteLoading", "LoadingStateCore", "LoadingState",
             "WordPacking", "FiniteAll", "ZeroPrefix", "PackedDataSplits",
             "PartialWord", "WordReversalChecks", "SignMemoryChecks", "PackedMemoryChecks", "ActualLoading",
             "ActualLoadingAudit", "CandidateImages", "CandidatePrefix", "RunProof", "ProgramCorrect", "Certificate", "CertificateAudit", "Solution"]:
    checked = is_checked(f"integration/{name}.lean", f"integration/{name}.build.json")
    add(f"integration/{name}.lean", f"proofs/{name}.lean",
        "kernel_checked_component" if checked else "work_in_progress")
    add(f"integration/{name}.build.json", f"evidence/{name}.build.json")

checked_sign = []
for i in range(16):
    name = f"SparseSign{i:02d}"
    checked = is_checked(f"decoder/{name}.lean", f"decoder/{name}.status.json", allow_legacy_receipt=True)
    if checked:
        checked_sign.append(i)
    receipt = json.loads((base / f"decoder/{name}.status.json").read_text())
    checked_status = ("kernel_checked_component" if receipt.get("source_sha256")
                      else "kernel_checked_component_legacy_receipt_without_source_hash")
    add(f"decoder/{name}.lean", f"proofs/{name}.lean",
        checked_status if checked else "work_in_progress")
    add(f"decoder/{name}.status.json", f"evidence/{name}.status.json")

coverage_report = json.loads((base / "transport/coverage-verification-status.json").read_text())
coverage_checks = {Path(item["source"]).stem: item for item in coverage_report["checks"]}
for name in [f"SignCoverage{i:02d}" for i in range(16)]:
    record = coverage_checks[name]
    source_hash = hashlib.sha256((base / f"decoder/{name}.lean").read_bytes()).hexdigest()
    checked = record["exit_code"] == 0 and source_hash == record.get("source_sha256", record.get("current_source_sha256"))
    checked_status = ("kernel_checked_component" if record.get("source_sha256")
                      else "kernel_checked_component_legacy_receipt_without_source_hash")
    add(f"decoder/{name}.lean", f"proofs/{name}.lean",
        checked_status if checked else "component_status_in_coverage_report")

for name in ["SignValues", "SignTrace", "SignAxioms"]:
    checked = is_checked(f"decoder/{name}.lean", f"decoder/{name}.status.json")
    add(f"decoder/{name}.lean", f"proofs/{name}.lean",
        "kernel_checked_component" if checked else "work_in_progress")
    add(f"decoder/{name}.status.json", f"evidence/{name}.status.json")
add("decoder/DECODER_PROOF_REPORT.md", "DECODER_PROOF_REPORT.md", "checked_component_report")

for p in sorted((base / "transport/ShrincsGolfCandidate/R19").glob("*.lean")):
    add(str(p.relative_to(base)), f"proofs/ShrincsGolfCandidate/R19/{p.name}")
for name in ["LocalOverlay", "LocalCoverage", "SignCoverageRange", "MemoryReversal", "WordReversal", "AgreementChunks"]:
    add(f"transport/{name}.lean", f"proofs/{name}.lean")
for name in ["generate_sparse_sign.py", "generate_sparse_modules.py", "generate_sign_restoration.py", "run_sparse_sign.py"]:
    add(f"decoder/{name}", f"decoder-tools/{name}")
add("transport/generate_replay.py", "generate_replay.py")
add("decoder/run_lean.py", "decoder-tools/run_lean.py")
add("decoder/CheckedAxioms.lean", "proofs/CheckedAxioms.lean", "kernel_checked_component")
add("decoder/CheckedAxioms.status.json", "evidence/CheckedAxioms.status.json")
add("decoder/SparseSignProbe.status.json", "evidence/SparseSignProbe.status.json")
add("run_lean.py", "run_lean.py")
add("make_checkpoint.py", "make_checkpoint.py")
add("integration/claim.json", "claim.wip.json", "work_in_progress")
add("toolchain/stage_submission.py", "stage_submission.py")
add("toolchain/staging-groups.json", "staging-groups.json")
for name in ["SearchChernoff", "SearchProb", "SearchNode"]:
    checked = is_checked(f"transport/narrow/{name}.lean", f"transport/narrow/{name}.build.json")
    add(f"transport/narrow/{name}.lean", f"narrow-imports/{name}.lean",
        "kernel_checked_isolated_import_copy" if checked else "work_in_progress")
    add(f"transport/narrow/{name}.build.json", f"narrow-imports/{name}.build.json")
    add(f"transport/narrow/{name}.build.log", f"narrow-imports/{name}.build.log")
for name in ["manifest.json", "consumer-manifest.json", "import-counts.json", "run_check.py"]:
    add(f"transport/narrow/{name}", f"narrow-imports/{name}")
add("transport/narrow/adoption/SearchNode.lean", "narrow-imports/adoption/SearchNode.lean",
    "qualified_import_paths_pending_shared_rebuild")
for src, dst in [
    ("decoder/checked-axioms.log", "keygen-axiom-audit.log"),
    ("integration/LoadingAudit.build.log", "loading-axiom-audit.log"),
    ("integration/ActualLoadingAudit.build.log", "actual-loading-axiom-audit.log"),
    ("decoder/sign-restoration.log", "sign-restoration.log"),
    ("decoder/sign-axioms.log", "sign-axioms.log"),
    ("decoder/restoration-generator-check.json", "restoration-generator-check.json"),
    ("transport/axiom-audit.log", "transport-axiom-audit.log"),
    ("transport/reversal-and-range-axioms.log", "reversal-and-range-axioms.log"),
    ("transport/late-transport-axioms.log", "late-transport-axioms.log"),
    ("transport/verification-status.json", "transport-verification-status.json"),
    ("transport/coverage-verification-status.json", "coverage-verification-status.json"),
    ("transport/replay-runtime-closure-analysis.json", "replay-runtime-closure-analysis.json"),
    ("toolchain/environment-evidence.json", "environment-evidence.json"),
    ("toolchain/reuse-replay-status.json", "reuse-replay-status.json"),
    ("toolchain/submission-closure-estimate.json", "submission-closure-estimate.json"),
    ("toolchain/yukon-readiness.json", "yukon-readiness.json"),
    ("staging/latest.json", "staging-policy-check.json")]:
    add(src, f"evidence/{dst}")

now = datetime.datetime.now(datetime.timezone.utc).isoformat()
status = {"run_id": run.rsplit("/", 1)[-1], "updated_at": now,
          "status": "superseded_research_checkpoint", "qualified": False,
          "superseded_by": {"pr": 727, "head": "76fb85aa91eaba8a74a7193580a086f97002123e",
                            "S": 2760, "A": 24468, "C": 552000, "officially_verified": True},
          "upstream_head": "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2",
          "contract_commit": "1785b8a1da698f29da26d57e739bf09e8d9227c8",
          "candidate_claim": {"S": 2760, "A": 27859, "C": 552000, "qualified": False},
          "keygen_prefix_steps_checked": 7490,
          "sign_decoder_steps_checked": 60271,
          "sign_restoration_checked": is_checked("decoder/SignTrace.lean", "decoder/SignTrace.status.json"),
          "actual_loading_checked": is_checked("integration/ActualLoading.lean", "integration/ActualLoading.build.json"),
          "actual_image_checks_passed": is_checked("integration/CandidateImages.lean", "integration/CandidateImages.build.json"),
          "sign_trace_batches_checked": checked_sign,
          "full_certificate_checked": False, "officially_verified": False}
report = f"""# R20: checked R19 components; record target superseded

Updated: {now}.

The candidate remains **unqualified**: no complete Solution certificate or official verifier receipt exists yet.

The record target changed while these components were being checked. PR #729 received an official verified result with S=2760, A=24532, C=552000; PR #727 subsequently improved this to A24468 at accepted head76fb85aa91eaba8a74a7193580a086f97002123e. R19's A27859 no longer improves the verified best. Its full certificate work is paused, and active qualification combines #727's keygen/sign improvements with the improved #729 verifier and a new prefix-dictionary compression step. Official receipts: https://github.com/Layr-Labs/shrincs.golf/pull/729#issuecomment-7573491469 and https://github.com/Layr-Labs/shrincs.golf/pull/727#issuecomment-7573796038 .

Both concrete startup decoders are kernel checked: key generation takes 7489 instructions/cycles and signing takes 60271 before the entry jump. The generic entry-jump adapters add one step each. Signing trace batches checked at this snapshot: {checked_sign}. The final signing theorem proves exact restoration of all target values, cleared scratch, registers, and arbitrary untouched memory. See DECODER_PROOF_REPORT.md for checked theorem statements and measured compiler results.

The byte-loader bridge, word packing, zero-prefix elimination, packed-data splits, partial final-word padding, table-key uniqueness, all four concrete keygen/sign memory checks, and all six full loading-state equalities are kernel checked. The loading theorems quantify over arbitrary key and message inputs. The actual image module also passed: compressed image byte counts, raw data correspondence, loader placement, entry fetches, and admission are checked. The complete certificate source is drafted; prefix composition and full program/certificate compilation remain in progress. Individual source status is recorded in SOURCE-MANIFEST.json and checked against receipt source hashes where recorded. Legacy receipts without compile-time source hashes are labeled explicitly. Work-in-progress modules must not be treated as checked proofs.

The unchanged upstream cryptographic proofs and replayed keygen/sign continuations are building under the pinned Lean 4.33.1 compiler. The replay images have compiled. Removing unused security imports from the runtime wrappers reduced the early runtime closure by 644 modules; the final certificate still includes the required full security proof. The decoder, loading, and generic transport axiom audits use only propext, Classical.choice, and Quot.sound. The full submitted certificate still needs its own transitive audit.

Two candidate modules imported all of Mathlib, causing a minimal import-only check to take 623.753 seconds on this loaded host. Isolated copies of SearchChernoff and SearchProb now pass with explicit narrow imports, and their direct SearchNode consumer passes with one explicit compatibility import. Every proof-body byte is unchanged; source/body hashes and compiler receipts are in narrow-imports. These three source-header changes are being adopted into the shared candidate build and final staging. No trusted contract, verifier, build pin, proof obligation, or axiom policy is changed.

Historical R19 claim: S=2760, A=27859, C=552000. Compared with pinned upstream 3b7c5ade (A=31804), this saves 3945 image bytes. It does not beat the newer verified A24532 result and must not be submitted as the current record.

The checked decoder, memory, image, and generic transport components are retained for reuse. The complete R19 staging draft passes the submission source-policy limits, but has not passed its full certificate build. Active work now targets A24407 by combining #727 keygen/sign with a6395-byte verifier. The verifier extends #729's existing byte-decoder proof to use the already decoded prefix. The finite90-token witness, exact3864-cycle sum and full178-word byte relation passed the pinned kernel in an isolated diagnostic; the complete instruction proof and full candidate certificate are still being checked. An ordinary GitHub pull request invokes the same official verifier job; automatic Yukon registration/promotion has not been assumed.
"""
for name, content in [("REPORT.md", report), ("checkpoint.json", json.dumps(status, indent=2)+"\n"),
                      ("SOURCE-MANIFEST.json", json.dumps(manifest, indent=2)+"\n")]:
    files.append({"path": f"{run}/{name}", "mode": "100644", "type": "blob", "content": content})

packet_dir = base / "checkpoint-packets"
packet_dir.mkdir(exist_ok=True)
packets = []
packet = []
size = 0
for item in files:
    n = len(json.dumps(item))
    if packet and size + n > 100000:
        packets.append(packet)
        packet, size = [], 0
    packet.append(item)
    size += n
if packet:
    packets.append(packet)
for i, packet in enumerate(packets):
    (packet_dir / f"packet-{i:02d}.json").write_text(json.dumps(packet))
(packet_dir / "index.json").write_text(json.dumps({"packets": len(packets), "files": len(files), "status": status}, indent=2))
print(json.dumps({"packets": len(packets), "files": len(files), "sign_batches_checked": checked_sign}))
