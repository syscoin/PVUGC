#!/usr/bin/env python3
"""Publish reproducible source and exact evidence for the accepted-#738 composition."""
from pathlib import Path
import datetime
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parent
PACKAGE = ROOT / "retarget738"
RUN = "research/yukon-stateless/runs/20261210T0700Z-r25-738-composition-c9a4"
PREVIOUS = "research/yukon-stateless/runs/20261210T0407Z-r25-lean-745-c9a4"
DESTINATION = ROOT / "r25-738-checkpoint-packets"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_json(path):
    return json.loads((ROOT / path).read_text())

status = read_json("retarget738/status.json")
recorded = read_json("retarget738/all-source-hashes.json")
actual = {
    str(p.relative_to(PACKAGE / "submission")): digest(p.read_bytes())
    for p in (PACKAGE / "submission").rglob("*") if p.is_file()
}
assert actual == recorded, "Candidate differs from its frozen source hashes"
tree = digest("".join(f"{p}\0{h}\n" for p,h in sorted(actual.items())).encode())
assert tree == status["candidate_source_tree_sha256"]
assert status["claim"]["A"] == 23356
assert status["claim"]["S"] == 2760
assert status["claim"]["C"] == 552000

entries, manifest = [], []
def add(path, destination, optional=False):
    source = ROOT / path
    if optional and not source.exists():
        return
    data = source.read_bytes()
    text = data.decode()
    assert ".private." not in str(path)
    assert re.search(r"libfile_fde3_f-[0-9a-f]{32}", text) is None, path
    entries.append({"path": RUN + "/" + destination, "mode": "100644", "type": "blob", "content": text})
    manifest.append({"path": destination, "bytes": len(data), "sha256": digest(data)})

for p in sorted(PACKAGE.iterdir()):
    if p.is_file() and p.suffix in {".json", ".md", ".py", ".log"}:
        add(p.relative_to(ROOT), "candidate/" + p.name)
for p in sorted((PACKAGE / "inputs").rglob("*")):
    if p.is_file():
        add(p.relative_to(ROOT), "candidate/" + str(p.relative_to(PACKAGE)))
for name in ("Solution.lean", "claim.json"):
    add("retarget738/submission/" + name, "candidate/exports/" + name)

for source, destination in [
    ("transport/pr738/snapshot.json", "comparison/accepted-source-snapshot.json"),
    ("transport/pr738/all-source-hashes.json", "comparison/accepted-source-hashes.json"),
    ("transport/pr738/analyze_hybrid.py", "comparison/analyze_hybrid.py"),
    ("transport/pr738/hybrid-comparison.json", "comparison/hybrid-comparison.json"),
    ("transport/live-refresh-20261210T064947Z.json", "comparison/live-refresh-20261210T064947Z.json"),
    ("toolchain/agent-state.json", "evidence/build-owner-state.json"),
    ("toolchain/endpoint-build-progress.json", "evidence/endpoint-build-progress.json"),
    ("toolchain/heavy-table-progress.json", "evidence/heavy-table-progress.json"),
    ("toolchain/common-symbolic-batch-plan.json", "evidence/common-symbolic-batch-plan.json"),
    ("toolchain/common-symbolic-batch-success.json", "evidence/common-symbolic-batch-success.json"),
    ("toolchain/common-symbolic-batch-success.log", "evidence/common-symbolic-batch-success.log"),
    ("toolchain/run_shared_build.py", "build-tools/run_shared_build.py"),
    ("make_r25_738_checkpoint.py", "make_r25_738_checkpoint.py"),
]:
    add(source, destination)

proposal = ROOT / "toolchain/usearch-import-proposals"
for p in sorted(proposal.rglob("*")):
    if p.is_file() and p.suffix in {".lean", ".py", ".json", ".log"} and "artifacts" not in p.parts:
        add(p.relative_to(ROOT), "import-repairs/" + str(p.relative_to(proposal)))

for source, destination in [
    ("toolchain/build_final_solution738.py", "build-tools/build_final_solution738.py"),
    ("toolchain/retarget738-overlay-copy.json", "evidence/retarget738-overlay-copy.json"),
    ("toolchain/retarget738-runtime-success.json", "evidence/retarget738-runtime-success.json"),
    ("toolchain/retarget738-runtime-success.log", "evidence/retarget738-runtime-success.log"),
    ("toolchain/final-solution738-build.json", "evidence/final-solution738-build.json"),
    ("toolchain/final-dependencies738-success.json", "evidence/final-dependencies738-success.json"),
    ("decoder/Retarget738FinalAxioms.lean", "audit/Retarget738FinalAxioms.lean"),
    ("decoder/run_retarget738_final_axiom_audit.py", "audit/run_retarget738_final_axiom_audit.py"),
    ("decoder/Retarget738FinalAxioms.prepared.json", "audit/Retarget738FinalAxioms.prepared.json"),
    ("decoder/RETARGET738_FINAL_CERTIFICATE_AUDIT.md", "audit/RETARGET738_FINAL_CERTIFICATE_AUDIT.md"),
    ("ci-r25/request.json", "ci/request.json"),
    ("ci-r25/workflow-observation.json", "ci/workflow-observation.json"),
    ("ci-r25/prepare_candidate.py", "ci/prepare_candidate.py"),
    ("ci-r25/yukon-r25-verify.yml", "ci/yukon-r25-verify.yml"),
    ("ci-r25/local-preflight738-receipt.json", "ci/local-preflight738-receipt.json"),
    ("ci-r25/local-preflight738-request.json", "ci/local-preflight738-request.json"),
    ("ci-r25/local-preflight738.log", "ci/local-preflight738.log"),
]:
    add(source, destination, optional=True)

claim = status["claim"]
runtime_path = ROOT / "toolchain/retarget738-runtime-success.json"
runtime = json.loads(runtime_path.read_text()) if runtime_path.exists() else None
runtime_current = bool(runtime and runtime.get("status") == "passed" and runtime.get("source_tree_sha256") == tree)
runtime_note = "The exact combined startup/runtime group remains pending."
if runtime_current:
    build = runtime["actual_build_status"]
    assert build["exit_code"] == 0
    runtime_note = (f"The exact selected-source startup/runtime group passed normal pinned Lake in {build['elapsed_seconds']:.3f} seconds, "
                    f"with {build['minimum_available_memory_mib']} MiB minimum available RAM. Its eleven requested targets cover the three images, "
                    "keygen decoder and initialization, both startup callers and the four import consumers. Exact source and artifact hashes "
                    "are in evidence/retarget738-runtime-success.json. This group pass is separate from the complete security certificate.")
report = f"""# R25: combine the accepted key generator with the smaller signer and verifier

**Claim: S={claim['S']}, A={claim['A']}, C={claim['C']}. The complete combined certificate is still being checked.**

This candidate is based on accepted upstream #738 at 8ff2aff450a5394148651e617c124ec061a68ff8. The latest observed official record is S=2760, A=23394, C=552000, score185220488034, confirmed by its [accepting receipt](https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885). The new candidate's exact image lengths total23356 bytes, a claimed38-byte program improvement at the same signature size. Recheck the live record before submission.

The candidate uses five unchanged keygen modules from that accepted result. Its keygen machine bytes exactly match #738:4724 code bytes plus250 data bytes. Its signer and verifier machine bytes exactly match the earlier R25 candidate:12391 and5991 bytes. All cross-image shared instruction lists and raw table values match. The source/image comparison is reproducible from comparison/analyze_hybrid.py and its exact-hash receipt. These source checks establish the byte composition; they do not replace a combined Lean certificate.

Our prefix-dictionary encoding contributes two program bytes. The remaining savings are inherited from upstream authors. The new keygen is62 bytes smaller than R25's previous keygen; R25's signer and verifier together are38 bytes smaller than #738's. The complete attribution and exact source lineage are in [candidate/README.md](candidate/README.md) and the prepared upstream note.

The source identity is {tree}, with {len(actual)} regular files. Reconstruction from the exact accepted base, frozen source overrides and the recorded deletion must reproduce every published source hash. The original source-policy checker remains unchanged. Historical source packages and proof receipts retain their original identities.

The bounded PairEJ3 theorem, its component axiom audit and genuine selected-source Lake rebuild are already recorded in [the preceding R25 checkpoint](../20261210T0407Z-r25-lean-745-c9a4/REPORT.md). Four explicit Mathlib.Data.List.GetD consumer imports passed pinned Lean with all existing proof bodies unchanged and are included here. Their isolated receipts are preserved. The larger PairEJ2 calculation still needs bounded prefix staging; an owner-pair-only split hit the RAM guard and is not a completed proof.

The new keygen and four import changes affect dependent Lean modules. Exact source continuity is recorded in candidate/source-continuity.json. The previous startup pass receipts must not be relabeled as new executions. Normal Lake hash checks will rebuild affected dependencies; the final Solution compile and all-five-export axiom audit remain mandatory.

{runtime_note}

The independent GitHub workflow's request and observation, when included, carry their own exact source identity. A queued job is not a verification pass. Full local certificate checking, the isolated stock verifier, and official Yukon acceptance are separate milestones. No official acceptance or upstream upload is claimed by this checkpoint.
"""
# Improve readability without altering identifiers.
for before,after in [
    ("score185220488034", "score 185220488034"),
    ("total23356", "total 23,356"),
    ("claimed38-byte", "claimed 38-byte"),
    ("#738:4724", "#738: 4,724"),
    ("plus250", "plus 250"),
    (":12391 and5991", ": 12,391 and 5,991"),
    ("is62 bytes", "is 62 bytes"),
    ("are38 bytes", "are 38 bytes"),
]:
    report = report.replace(before,after)

progress = {
    "updated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "run": RUN,
    "source_tree_sha256": tree,
    "claim": claim,
    "candidate_source_files": len(actual),
    "previous_run": PREVIOUS,
    "base_verified": True,
    "base_head": status["base_head"],
    "candidate_full_certificate_checked": False,
    "runtime_group_checked_for_current_source": runtime_current,
    "official_yukon_acceptance": False,
    "upstream_uploaded": False,
    "note": "Read exact receipts for executed component results; claim remains unqualified until the complete certificate and official checker finish.",
}
for name,content in [
    ("REPORT.md",report),
    ("progress.json",json.dumps(progress,indent=2)+"\n"),
    ("SOURCE-MANIFEST.json",json.dumps(manifest,indent=2)+"\n"),
]:
    entries.append({"path":RUN+"/"+name,"mode":"100644","type":"blob","content":content})

DESTINATION.mkdir(exist_ok=True)
assert len({entry["path"] for entry in entries}) == len(entries), "Duplicate publication path"
packets, packet, size = [], [], 0
for entry in entries:
    count=len(json.dumps(entry))
    if packet and size+count>100000:
        packets.append(packet)
        packet,size=[],0
    packet.append(entry)
    size+=count
if packet:
    packets.append(packet)
for index,packet in enumerate(packets):
    (DESTINATION/f"packet-{index:02d}.json").write_text(json.dumps(packet))
index={"run":RUN,"packets":len(packets),"files":len(entries),"candidate_source_tree_sha256":tree}
(DESTINATION/"index.json").write_text(json.dumps(index,indent=2)+"\n")
print(json.dumps(index))
