#!/usr/bin/env python3
"""Reconstruct an exact recorded candidate before running the unchanged checker."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def run(command: list[str], cwd: Path | None = None) -> str:
    return subprocess.check_output(command, cwd=cwd, text=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--staging", type=Path, required=True)
    args = parser.parse_args()
    request = json.loads(args.request.read_text())
    for field in ("contract_head", "candidate_base_head"):
        if not re.fullmatch(r"[0-9a-f]{40}", request[field]):
            raise ValueError("Invalid pinned Git commit")
    if not re.fullmatch(r"[0-9a-f]{64}", request["candidate_source_tree_sha256"]):
        raise ValueError("Invalid source-tree digest")
    research = args.research_root.resolve()
    contract = args.contract.resolve()
    candidate = (research / request["candidate_directory"]).resolve()
    if not candidate.is_relative_to(research):
        raise ValueError("Candidate directory must be inside the research checkout")
    if run(["git", "rev-parse", "HEAD"], contract).strip() != request["contract_head"]:
        raise ValueError("Wrong trusted contract revision")
    run(["git", "diff", "--exit-code", "HEAD"], contract)
    base = request["candidate_base_head"]
    exists = subprocess.run(["git", "cat-file", "-e", base + "^{commit}"],
                            cwd=contract, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    if exists.returncode:
        subprocess.run(["git", "fetch", "--depth=1", "origin", base],
                       cwd=contract, check=True)
    stage = args.staging.resolve()
    if stage.exists():
        raise ValueError("Refusing to overwrite an existing staging directory")
    stage.mkdir(parents=True)
    output = stage / "submission"
    subprocess.run([sys.executable, str(candidate / "reconstruct.py"),
                    "--checkout", str(contract), "--output", str(output)], check=True)
    rebuilt = json.loads((stage / "changed-files.json").read_text())
    source_hashes = json.loads((stage / "all-source-hashes.json").read_text())
    recorded = json.loads((candidate / "all-source-hashes.json").read_text())
    if source_hashes != recorded:
        raise ValueError("Reconstruction differs from the published source hashes")
    if rebuilt["candidate_source_tree_sha256"] != request["candidate_source_tree_sha256"]:
        raise ValueError("Reconstruction has an unexpected source-tree digest")
    claim = json.loads((output / "claim.json").read_text())
    if any(claim[key] != value for key, value in request["claim"].items()):
        raise ValueError("Reconstructed claim differs from the exact requested metrics")
    policy = subprocess.run([sys.executable, str(contract / "verifier/check_submission.py"),
                             str(output)], text=True, capture_output=True)
    (stage / "source-policy.stdout.log").write_text(policy.stdout)
    (stage / "source-policy.stderr.log").write_text(policy.stderr)
    if policy.returncode:
        raise RuntimeError("The unchanged source-policy checker rejected the candidate")
    receipt = {
        "kind": "source_reconstruction_only_not_a_proof_result",
        "contract_head": request["contract_head"],
        "candidate_base_head": base,
        "candidate_source_tree_sha256": rebuilt["candidate_source_tree_sha256"],
        "candidate_source_files": len(source_hashes),
        "all_published_source_hashes_match": True,
        "source_policy_exit_code": policy.returncode,
        "request_sha256": hashlib.sha256(args.request.read_bytes()).hexdigest(),
        "claim": claim,
        "whole_certificate_checked": False,
        "official_acceptance_observed": False,
    }
    (stage / "source-reconstruction.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
