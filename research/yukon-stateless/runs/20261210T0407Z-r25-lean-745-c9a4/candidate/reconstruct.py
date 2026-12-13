#!/usr/bin/env python3
"""Reconstruct the signer/verifier prefix-dictionary candidate from exact pending PR #745 plus frozen inputs.

The destination must not already exist. This script never mutates the source Git
checkout or a remote repository. Run the unchanged official verifier separately.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
BASE = "fce6f70653e4b22ac2587a5040e8b982af950bba"
BASE_TREE = "7909c4e2cc393667a4c8e348dee395268837c67e"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def git(checkout, *args):
    return subprocess.check_output(["git", "-C", str(checkout), *args])

def tree_hash(files):
    serialized = "".join(f"{name}\0{sha(data)}\n" for name, data in sorted(files.items()))
    return sha(serialized.encode())

def reconstruct(checkout, output):
    if output.exists():
        raise ValueError(f"Refusing to overwrite existing destination: {output}")
    if output == checkout or checkout in output.parents:
        raise ValueError("Destination must be outside the shared Git checkout")
    actual_tree = git(checkout, "rev-parse", f"{BASE}:submission").decode().strip()
    if actual_tree != BASE_TREE:
        raise ValueError("Pinned baseline submission tree does not match")
    config = json.loads((HERE / "inputs-manifest.json").read_text())
    if config["base_head"] != BASE or config["base_submission_git_tree"] != BASE_TREE:
        raise ValueError("Input manifest has a different baseline")
    baseline = {}
    archive = git(checkout, "archive", f"{BASE}:submission")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
        for entry in tf:
            path = PurePosixPath(entry.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"Invalid archive path: {entry.name}")
            if entry.isdir():
                continue
            if not entry.isfile():
                raise ValueError(f"Nonregular baseline entry: {entry.name}")
            if path.parts[0] not in ["ShrincsGolfCandidate", "Solution.lean", "claim.json"]:
                raise ValueError(f"Unexpected baseline entry: {entry.name}")
            baseline[path.as_posix()] = tf.extractfile(entry).read()
    final = dict(baseline)
    provenance = {}
    for item in config["overrides"]:
        name = item["target"]
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or path.parts[0] != "ShrincsGolfCandidate":
            raise ValueError(f"Invalid override target: {name}")
        data = (HERE / item["snapshot"]).read_bytes()
        if sha(data) != item["snapshot_sha256"]:
            raise ValueError(f"Frozen source hash mismatch: {name}")
        expected_old = item.get("base_sha256")
        actual_old = sha(baseline[name]) if name in baseline else None
        if expected_old != actual_old:
            raise ValueError(f"Baseline source hash mismatch: {name}")
        final[name] = data
        provenance[name] = item
    solution = final["Solution.lean"].decode()
    if solution.count("23420") != 1:
        raise ValueError("Unexpected baseline algorithm_bytes proof")
    solution = solution.replace("23420", "23418")
    final["Solution.lean"] = solution.encode()
    claim = json.loads(final["claim.json"])
    if claim["A"] != 23420 or claim["S"] != 2760 or claim["C"] != 552000:
        raise ValueError("Unexpected baseline claim")
    claim["A"] = 23418
    final["claim.json"] = (json.dumps(claim, separators=(",", ":")) + "\n").encode()
    changes = []
    for name, data in sorted(final.items()):
        old = baseline.get(name)
        if old == data:
            continue
        changes.append({
            "path": name,
            "action": "added" if old is None else "modified",
            "base_sha256": sha(old) if old is not None else None,
            "candidate_sha256": sha(data),
            "candidate_bytes": len(data),
            "provenance": provenance.get(name, {"operation": "algorithm byte claim 23420 to 23418"}),
        })
    output.mkdir(parents=True)
    for name, data in sorted(final.items()):
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    report = {
        "base_head": BASE,
        "base_submission_git_tree": BASE_TREE,
        "base_source_tree_sha256": tree_hash(baseline),
        "candidate_source_tree_sha256": tree_hash(final),
        "tree_hash_encoding": "SHA256 of sorted relative_path + NUL + source_SHA256 + newline",
        "base_files": len(baseline),
        "candidate_files": len(final),
        "candidate_entries_including_directories": len(list(output.rglob("*"))),
        "unchanged_files": sum(final.get(name) == data for name, data in baseline.items()),
        "deleted_files": sorted(set(baseline) - set(final)),
        "changes": changes,
        "claim": claim,
        "validation_status": "pending full verification",
        "officially_verified": False,
    }
    (output.parent / "changed-files.json").write_text(json.dumps(report, indent=2) + "\n")
    (output.parent / "all-source-hashes.json").write_text(json.dumps(
        {name: sha(data) for name, data in sorted(final.items())}, indent=2) + "\n")
    return report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=HERE.parent / "checkout")
    parser.add_argument("--output", type=Path, default=HERE / "submission")
    args = parser.parse_args()
    report = reconstruct(args.checkout.resolve(), args.output.resolve())
    print(json.dumps({key: value for key, value in report.items() if key != "changes"}, indent=2))
