#!/usr/bin/env python3
"""Check exact types and axioms only after an exact, genuine whole Solution build."""
from pathlib import Path
import argparse
import json
import re
import subprocess
import sys
from final_qualification_common import (ROOT, ALLOWED, REQUIRED, audit_source,
    check_project_sources, contract_binding, expected_types, parse_axioms, sha, source_snapshot,
    toolchain_pins, verify_guard_receipt, write_json)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    assert re.fullmatch(r"[a-z0-9_-]+", args.label)
    build = json.loads(args.build_receipt.read_text())
    assert build["status"] == "exact_full_solution_build_passed" and build["exit_code"] == 0
    request_path = Path(build["request_file"])
    assert sha(request_path) == build["request_sha256"]
    frozen = json.loads(request_path.read_text())
    project = Path(frozen["project"])
    assert contract_binding(frozen["trusted_source_root"], build["contract_head"]) == build["contract_binding"]
    current = source_snapshot(frozen["candidate_source_root"])
    assert current["candidate_source_tree_sha256"] == build["candidate_source_tree_sha256"]
    check_project_sources(project, current)
    assert toolchain_pins(project) == build["toolchain_dependency_pins"]
    for row in build["solution_artifacts"] + build["actual_import_artifacts"]:
        assert sha(row["path"]) == row["sha256"], row["path"]
    for key, digest in [("log_file", "log_sha256"), ("stdout_file", "stdout_sha256"),
                        ("stderr_file", "stderr_sha256")]:
        assert sha(build[key]) == build[digest]
    destination = ROOT / args.label
    destination.mkdir()
    source = destination / "FinalCertificateAudit.lean"
    source.write_text(audit_source(build["claim"]))
    prepared = {"status": "prepared_only_actual_audit_not_yet_run",
                "source": str(source), "source_sha256": sha(source),
                "build_receipt": str(args.build_receipt.resolve()),
                "build_receipt_sha256": sha(args.build_receipt),
                "candidate_source_tree_sha256": build["candidate_source_tree_sha256"],
                "expected_declarations": [{"name": name, "expected_type": expected}
                    for name, expected in zip(REQUIRED, expected_types(build["claim"]))]}
    write_json(destination / "prepared.json", prepared)
    exit_code = subprocess.call([sys.executable, str(ROOT / "run_guarded.py"),
        "--cwd", str(project), "--label", args.label + "-build", "--split-logs", "--",
        "lake", "env", "lean", "-DautoImplicit=false", str(source)])
    receipt = {"status": "final_exact_type_axiom_audit_failed", "exit_code": exit_code,
        "candidate_source_tree_sha256": build["candidate_source_tree_sha256"],
        "contract_head": build["contract_head"], "claim": build["claim"],
        "audit_source_sha256": prepared["source_sha256"], "not_official_acceptance": True}
    if exit_code == 0:
        guard = verify_guard_receipt(ROOT / (args.label + "-build.json"))
        assert sha(source) == prepared["source_sha256"]
        assert source_snapshot(current["candidate_source_root"]) == current
        check_project_sources(project, current)
        assert toolchain_pins(project) == build["toolchain_dependency_pins"]
        assert contract_binding(frozen["trusted_source_root"], build["contract_head"]) == build["contract_binding"]
        for row in build["solution_artifacts"] + build["actual_import_artifacts"]:
            assert sha(row["path"]) == row["sha256"], row["path"]
        log_text = Path(guard["log"]).read_text()
        assert re.findall(r"R50_EXACT_TYPE (ShrincsGolf\.Challenge\.[A-Za-z_]+)", log_text) == REQUIRED
        audited = parse_axioms(log_text)
        assert [name for name, _ in audited] == REQUIRED, audited
        assert all(set(values) <= ALLOWED for _, values in audited), audited
        declarations = [{"name": name, "expected_type": expected,
                         "exact_type_checked": True, "axioms_checked": True,
                         "dependencies": values}
            for (name, values), expected in zip(audited, expected_types(build["claim"]))]
        receipt.update({"status": "exact_final_type_and_allowed_axiom_audit_passed",
            "all_required_declarations_checked": True, "declarations": declarations,
            "dependencies": sorted({axiom for _, values in audited for axiom in values}),
            "guard_receipt": guard, "toolchain_dependency_pins": build["toolchain_dependency_pins"],
            "contract_binding": build["contract_binding"],
            "build_receipt_sha256": prepared["build_receipt_sha256"],
            "log_file": guard["log"], "log_sha256": guard["log_sha256"],
            "stdout_file": guard["stdout_file"], "stdout_sha256": guard["stdout_sha256"],
            "stderr_file": guard["stderr_file"], "stderr_sha256": guard["stderr_sha256"]})
    write_json(destination / "final-axiom-audit.json", receipt)
    print(json.dumps({key: value for key, value in receipt.items() if key != "guard_receipt"}, indent=2))
    return exit_code

if __name__ == "__main__":
    sys.exit(main())
