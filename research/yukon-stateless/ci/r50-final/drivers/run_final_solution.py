#!/usr/bin/env python3
"""Run a genuine exact-source whole Solution build and write its immutable receipt."""
from pathlib import Path
import argparse
import json
import re
import subprocess
import sys
from final_qualification_common import (ROOT, check_project_sources,
    check_trusted_sources, contract_binding, sha, solution_artifacts, source_snapshot,
    toolchain_pins, verify_guard_receipt, write_json)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--trusted", type=Path, required=True)
    parser.add_argument("--contract-head", required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    assert re.fullmatch(r"[a-z0-9_-]+", args.label)
    assert re.fullmatch(r"[0-9a-f]{40}", args.contract_head)
    destination = ROOT / args.label
    destination.mkdir()
    frozen = source_snapshot(args.candidate)
    check_project_sources(args.project, frozen)
    trusted = check_trusted_sources(args.project, args.trusted)
    pins = toolchain_pins(args.project)
    binding = contract_binding(args.trusted, args.contract_head)
    request = {**frozen, "contract_head": args.contract_head,
               "project": str(args.project.resolve()),
               "trusted_source_root": str(args.trusted.resolve()),
               "trusted_source_files": trusted, "toolchain_dependency_pins": pins,
               "contract_binding": binding,
               "trusted_source_policy_sha256": sha(args.trusted / "verifier/check_submission.py"),
               "status": "frozen_before_actual_full_solution_build"}
    write_json(destination / "request.json", request)
    command = [sys.executable, str(ROOT / "run_guarded.py"),
               "--cwd", str(args.project.resolve()), "--label", args.label + "-build",
               "--split-logs", "--", "lake", "build", "Solution"]
    exit_code = subprocess.call(command)
    receipt = {"status": "full_solution_build_failed", "exit_code": exit_code,
               "candidate_source_tree_sha256": frozen["candidate_source_tree_sha256"],
               "claim": frozen["claim"], "contract_head": args.contract_head,
               "request_file": str(destination / "request.json"),
               "request_sha256": sha(destination / "request.json"),
               "not_official_acceptance": True}
    if exit_code == 0:
        assert source_snapshot(args.candidate) == frozen
        check_project_sources(args.project, frozen)
        assert check_trusted_sources(args.project, args.trusted) == trusted
        assert contract_binding(args.trusted, args.contract_head) == binding
        assert sha(args.trusted / "verifier/check_submission.py") == request["trusted_source_policy_sha256"]
        assert toolchain_pins(args.project) == pins
        guard = verify_guard_receipt(ROOT / (args.label + "-build.json"),
                                     ["taskset", "-c", "0", "lake", "build", "Solution"])
        receipt.update({"status": "exact_full_solution_build_passed", **solution_artifacts(args.project),
                        "contract_binding": binding,
                        "toolchain_dependency_pins": pins, "guard_receipt": guard,
                        "log_file": guard["log"], "log_sha256": guard["log_sha256"],
                        "stdout_file": guard["stdout_file"], "stdout_sha256": guard["stdout_sha256"],
                        "stderr_file": guard["stderr_file"], "stderr_sha256": guard["stderr_sha256"]})
    write_json(destination / "full-solution-build.json", receipt)
    print(json.dumps({key: value for key, value in receipt.items()
                      if key not in ["actual_import_artifacts", "solution_artifacts", "guard_receipt"]}, indent=2))
    return exit_code

if __name__ == "__main__":
    sys.exit(main())
