#!/usr/bin/env python3
"""Freeze the authorized #738-keygen/R25-sign+verify composition, without Lean.

This script owns only retarget738. It never edits retarget745 or the shared
checkout. Additional explicit imports require a real passing receipt argument.
"""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CURRENT = ROOT / "retarget745/submission"
ACCEPTED = ROOT / "transport/pr738/source"
BASE = "ShrincsGolfCandidate/Match/Machine/"
OLD_TREE = "43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8"
HEAD = "8ff2aff450a5394148651e617c124ec061a68ff8"
REPLACEMENTS = [BASE + n + ".lean" for n in
                ["ImgKeygen", "KgDec", "RodInit", "KeygenTop", "TreeAllAt"]]
HEADER_PROPOSALS = ROOT / "toolchain/usearch-import-proposals/manifest.json"

def sha(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()

def read_files(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}

def tree(files):
    return sha("".join(f"{p}\0{sha(b)}\n" for p,b in sorted(files.items())))

def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")

def graph(files):
    paths = {p[:-5].replace("/", "."): p for p in files if p.endswith(".lean")}
    edges = {}
    for mod, path in paths.items():
        edges[mod] = [dep for line in files[path].decode().splitlines() if line.startswith("import ")
                      for dep in line[7:].split() if dep in paths]
    return paths, edges

def closure(edges, roots):
    seen, todo = set(), list(roots)
    while todo:
        mod = todo.pop()
        if mod not in seen:
            seen.add(mod)
            todo.extend(edges[mod])
    return seen

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--header-pass-receipt", type=Path,
                    help="Complete actual pass receipt for the four isolated GetD repairs")
    args = ap.parse_args()
    if args.header_pass_receipt:
        args.header_pass_receipt = args.header_pass_receipt.resolve()
    assert not (HERE / "submission").exists(), "Draft already exists; do not silently refreeze"
    current, accepted = read_files(CURRENT), read_files(ACCEPTED)
    assert tree(current) == OLD_TREE
    comparison_path = ROOT / "transport/pr738/hybrid-comparison.json"
    comparison = json.loads(comparison_path.read_text())
    snapshot = json.loads((ROOT / "transport/pr738/snapshot.json").read_text())
    assert tree(accepted) == snapshot["source_tree_sha256"]
    assert comparison["proposed_claim"]["A"] == 23356
    files = dict(current)
    for path in REPLACEMENTS:
        files[path] = accepted[path]
    header_fixes = []
    if args.header_pass_receipt:
        receipt = json.loads(args.header_pass_receipt.read_text())
        proposals = json.loads(HEADER_PROPOSALS.read_text())
        assert receipt.get("status") == "four_isolated_header_proofs_passed", receipt
        assert receipt["original_proposal_manifest_sha256"] == sha(HEADER_PROPOSALS.read_bytes())
        assert len(receipt["files"]) == 4
        for item in proposals["files"]:
            path = item["path"]
            data = (ROOT / item["proposal_source"]).read_bytes()
            assert sha(files[path]) == item["original_sha256"]
            assert sha(data) == item["proposed_sha256"]
            assert data == b"import Mathlib.Data.List.GetD\n" + files[path]
            validation = next(x for x in receipt["files"] if x["path"] == path)
            check_path = Path(validation["validation_receipt"])
            assert sha(check_path.read_bytes()) == validation["validation_receipt_sha256"]
            check = json.loads(check_path.read_text())
            assert check["status"] == "passed" and check["exit_code"] == 0
            assert check["source_sha256"] == item["proposed_sha256"]
            assert check["source_and_original_unchanged"] and check["direct_imports_unchanged"]
            files[path] = data
            header_fixes.append(dict(item, pass_receipt=str(args.header_pass_receipt.relative_to(ROOT)),
                                     pass_receipt_sha256=sha(args.header_pass_receipt.read_bytes())))
    solution = files["Solution.lean"].decode()
    assert solution.count("= 23418 := by decide +kernel") == 1
    solution = solution.replace("= 23418 := by decide +kernel", "= 23356 := by decide +kernel")
    marker = "namespace ShrincsGolf.Challenge"
    credit = ("/- This composition additionally uses jerryfane's accepted whole-stream keygen\n"
              "   from fd546e0c-8d00-48e9-bfc3-8cc4bdf0f704 (PR #738, exact 8ff2aff450a5394148651e617c124ec061a68ff8).\n"
              "   Its five keygen image/proof modules are retained exactly. The signer and verifier\n"
              "   retain the R25 two-byte prefix-dictionary saving, developed from ercw's #729 proof. -/\n\n")
    solution = solution.replace(marker, credit + marker, 1)
    files["Solution.lean"] = solution.encode()
    claim = json.loads(files["claim.json"])
    assert claim["A"] == 23418 and claim["S"] == 2760 and claim["C"] == 552000
    claim["A"] = 23356
    files["claim.json"] = (json.dumps(claim, separators=(",", ":")) + "\n").encode()
    identity = tree(files)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for path, data in files.items():
        out = HERE / "submission" / path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    overrides, deleted, changed = [], [], []
    for path in sorted(set(files) | set(accepted)):
        before, after = accepted.get(path), files.get(path)
        if before == after:
            continue
        item = {"path": path, "base_sha256": sha(before) if before is not None else None,
                "candidate_sha256": sha(after) if after is not None else None,
                "change": "added" if before is None else "removed" if after is None else "modified"}
        changed.append(item)
        if after is None:
            deleted.append({"path": path, "base_sha256": sha(before),
                            "reason": "Accepted decoder implementation is unused by the retained R25 signer/verifier."})
            continue
        out = HERE / "inputs" / path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(after)
        fix = next((x for x in header_fixes if x["path"] == path), None)
        origin = ("Four isolated checked body-preserving GetD header repairs" if fix else
                  "Hybrid claim/provenance only" if path in ["Solution.lean", "claim.json"] else
                  "Exact retained R25 frozen source")
        overrides.append({"target": path, "snapshot": "inputs/" + path,
                          "snapshot_sha256": sha(after), "base_sha256": item["base_sha256"],
                          "origin": origin, "previous_frozen_sha256": sha(current[path]) if path in current else None,
                          "previous_frozen_source_tree_sha256": OLD_TREE,
                          "source_receipt": fix["pass_receipt"] if fix else None})
    manifest = {"created_utc": now, "base_head": HEAD,
                "base_submission_git_tree": snapshot["submission_git_tree"],
                "base_source_tree_sha256": tree(accepted), "base_officially_verified": True,
                "base_receipt_url": comparison["accepted_receipt"],
                "previous_frozen_source_tree_sha256": OLD_TREE,
                "candidate_source_tree_sha256": identity,
                "overrides": overrides, "removed_base_files": deleted,
                "exact_accepted_keygen_paths": REPLACEMENTS,
                "getd_header_repairs": header_fixes}
    write_json(HERE / "inputs-manifest.json", manifest)
    write_json(HERE / "all-source-hashes.json", {p: sha(b) for p,b in sorted(files.items())})
    write_json(HERE / "changed-files.json", changed)
    changed_old = [{"path": p, "previous_sha256": sha(current[p]) if p in current else None,
                    "candidate_sha256": sha(files[p]) if p in files else None}
                   for p in sorted(set(files) | set(current)) if files.get(p) != current.get(p)]
    write_json(HERE / "changes-from-r25.json", changed_old)
    for name in ["hybrid-comparison.json", "snapshot.json"]:
        shutil.copyfile(ROOT / "transport/pr738" / name, HERE / name)
    paths, edges = graph(files)
    _, old_edges = graph(current)
    security = closure(edges, ["ShrincsGolfCandidate.Match.TopP", "ShrincsGolfCandidate.Match.SearchP6"])
    full = closure(edges, ["Solution"])
    changed_modules = {p[:-5].replace("/", ".") for p in set(files)|set(current)
                       if p.endswith(".lean") and files.get(p) != current.get(p)}
    affected = sorted(m for m in full if closure(edges, [m]) & changed_modules)
    security_changed = [paths[m] for m in sorted(security) if files[paths[m]] != current.get(paths[m])]
    assert security_changed in [[], ["ShrincsGolfCandidate/Match/BudCode.lean"]], security_changed
    runtime_path = ROOT / "toolchain/retarget745-runtime-success.json"
    runtime = json.loads(runtime_path.read_text())
    runtime_rows = []
    for item in runtime["checked_modules"]:
        mod = item["module"]
        dep_changes = sorted(paths[m] for m in closure(edges, [mod])
                             if files[paths[m]] != current.get(paths[m]))
        runtime_rows.append({"module": mod,
                             "source_unchanged": sha(files[paths[mod]]) == item["source_sha256"],
                             "candidate_dependency_closure_unchanged": not dep_changes,
                             "changed_dependency_paths": dep_changes})
    continuity = {"checked_utc": now, "previous_source_tree_sha256": OLD_TREE,
                  "current_source_tree_sha256": identity,
                  "historical_runtime_receipt_source_tree_sha256": runtime["source_tree_sha256"],
                  "runtime_receipt_sha256": sha(runtime_path.read_bytes()),
                  "runtime_receipt_preserved": True,
                  "historical_runtime_rows": runtime_rows,
                  "runtime_candidate_dependency_closure_unchanged": all(r["candidate_dependency_closure_unchanged"] for r in runtime_rows),
                  "security_closure_count": len(security),
                  "security_changed_sources": security_changed,
                  "full_solution_closure_count": len(full),
                  "affected_candidate_modules": affected,
                  "affected_candidate_module_count": len(affected),
                  "archive_identity_and_prior_receipts_not_rewritten": True,
                  "normal_lake_hash_checks_required": True,
                  "full_certificate_checked": False}
    write_json(HERE / "source-continuity.json", continuity)
    pins = {n: {"contents": (ROOT/"checkout"/n).read_text(),
                "sha256": sha((ROOT/"checkout"/n).read_bytes())}
            for n in ["lean-toolchain", "lake-manifest.json"]}
    write_json(HERE / "pins.json", {"contract_commit": "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2",
                                     "accepted_source_commit": HEAD, "pins": pins})
    policy = subprocess.run(["python3", str(ROOT/"checkout/verifier/check_submission.py"),
                             str(HERE/"submission")], capture_output=True, text=True)
    (HERE / "source-policy.log").write_text(policy.stdout + policy.stderr)
    assert policy.returncode == 0, policy.stdout + policy.stderr
    policy_json = json.loads(policy.stdout)
    assert policy_json["ok"] is True
    write_json(HERE / "source-policy.json", policy_json)
    status = {"created_utc": now, "status": "Separate draft; ready for selected-source review, not submitted or fully checked",
              "base_head": HEAD, "base_officially_verified": True,
              "candidate_source_tree_sha256": identity, "previous_r25_tree_preserved": OLD_TREE,
              "claim": claim, "image_bytes": {p: comparison["image_byte_comparison"]["hypothetical_hybrid"][p]["total_bytes"]
                                                for p in ["keygen", "sign", "verify"]},
              "improvement_vs_accepted_record_bytes": 38, "own_prefix_dictionary_contribution_bytes": 2,
              "inherited_accepted_keygen_saving_vs_r25_bytes": 62,
              "source_policy": policy_json, "source_file_count": len(files),
              "source_bytes": sum(map(len, files.values())),
              "exact_accepted_replacements": REPLACEMENTS,
              "getd_header_repairs_checked_and_included": len(header_fixes),
              "bounded_pairEJ3_preserved": True, "pending_pairEJ2_not_included": True,
              "shared_checkout_adopted": False, "hybrid_runtime_checked": False,
              "full_certificate_checked": False, "final_certificate_axiom_audit_checked": False,
              "official_verifier_accepted": False,
              "historical_component_receipts_preserved_with_original_identity": True}
    write_json(HERE / "status.json", status)
    print(json.dumps({"tree": identity, "files": len(files), "source_policy": policy_json,
                      "changes_from_r25": len(changed_old), "overrides_from_accepted": len(overrides),
                      "removed_from_accepted": len(deleted), "full_closure": len(full),
                      "security_closure": len(security), "security_changed": security_changed}, indent=2))

if __name__ == "__main__":
    main()
