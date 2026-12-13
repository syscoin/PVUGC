#!/usr/bin/env python3
"""Reconstruct the frozen hybrid from accepted #738 plus checked source inputs.

No compiler, cache, authentication, or remote operation is performed. The output
directory must not already exist. Source hashes and the final tree are checked.
"""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import io
import json
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
ALLOWED_ROOTS = {"ShrincsGolfCandidate", "Solution.lean", "claim.json"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def identity(files):
    return sha("".join(f"{p}\0{sha(b)}\n" for p,b in sorted(files.items())).encode())

def relative_source(name):
    path = PurePosixPath(name)
    assert path.parts and not path.is_absolute() and ".." not in path.parts, name
    assert path.as_posix() == name and path.parts[0] in ALLOWED_ROOTS, name
    if path.parts[0] != "ShrincsGolfCandidate":
        assert len(path.parts) == 1, name
    return path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True,
                        help="Local upstream Git checkout containing the pinned accepted commit")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.checkout, args.output = args.checkout.resolve(), args.output.resolve()
    assert not args.output.exists(), "Refusing to replace an existing output directory"
    assert args.output != args.checkout and args.checkout not in args.output.parents, "Output must be outside the shared checkout"
    for name in ["changed-files.json", "all-source-hashes.json"]:
        assert not (args.output.parent / name).exists(), "Refusing to overwrite existing reconstruction metadata"
    manifest = json.loads((HERE / "inputs-manifest.json").read_text())
    head = manifest["base_head"]
    got_tree = subprocess.check_output(["git", "rev-parse", head + ":submission"], cwd=args.checkout).decode().strip()
    assert got_tree == manifest["base_submission_git_tree"], (got_tree, manifest["base_submission_git_tree"])
    packed = subprocess.check_output(["git", "archive", head + ":submission"], cwd=args.checkout)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        for member in tar:
            if member.isdir():
                continue
            path = relative_source(member.name)
            assert member.isfile(), member.name
            assert member.name not in files
            files[member.name] = tar.extractfile(member).read()
    assert identity(files) == manifest["base_source_tree_sha256"]
    baseline = dict(files)
    provenance = {}
    for item in manifest["removed_base_files"]:
        relative_source(item["path"])
        assert sha(files[item["path"]]) == item["base_sha256"]
        del files[item["path"]]
    for item in manifest["overrides"]:
        path = item["target"]
        relative_source(path)
        assert (sha(files[path]) if path in files else None) == item["base_sha256"]
        snapshot = PurePosixPath(item["snapshot"])
        assert not snapshot.is_absolute() and ".." not in snapshot.parts
        assert snapshot.parts[0] == "inputs" and snapshot.as_posix() == item["snapshot"]
        source_path = HERE / snapshot
        assert not source_path.is_symlink() and source_path.is_file()
        assert HERE.resolve() in source_path.resolve().parents
        data = source_path.read_bytes()
        assert sha(data) == item["snapshot_sha256"], path
        files[path] = data
        provenance[path] = item
    expected = json.loads((HERE / "all-source-hashes.json").read_text())
    actual = {p: sha(b) for p,b in sorted(files.items())}
    assert actual == expected, "Reconstruction does not match the frozen per-file hashes"
    got_identity = identity(files)
    assert got_identity == manifest["candidate_source_tree_sha256"]
    for name, data in files.items():
        out = args.output / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    changes = [{"path": p, "action": "added" if p not in baseline else "removed" if p not in files else "modified",
                "base_sha256": sha(baseline[p]) if p in baseline else None,
                "candidate_sha256": sha(files[p]) if p in files else None,
                "candidate_bytes": len(files[p]) if p in files else None,
                "provenance": provenance.get(p)}
               for p in sorted(set(baseline) | set(files)) if baseline.get(p) != files.get(p)]
    report = {"ok": True, "base_head": head, "base_submission_git_tree": got_tree,
              "base_source_tree_sha256": identity(baseline),
              "candidate_source_tree_sha256": got_identity,
              "tree_hash_encoding": "SHA256 of sorted relative_path + NUL + source_SHA256 + newline",
              "base_files": len(baseline), "candidate_files": len(files),
              "candidate_entries_including_directories": len(list(args.output.rglob("*"))),
              "source_bytes": sum(map(len, files.values())),
              "unchanged_files": sum(files.get(p) == b for p,b in baseline.items()),
              "deleted_files": sorted(set(baseline) - set(files)), "changes": changes,
              "claim": json.loads(files["claim.json"]),
              "validation_status": "pending full hybrid verification", "officially_verified": False}
    (args.output.parent / "changed-files.json").write_text(json.dumps(report, indent=2)+"\n")
    (args.output.parent / "all-source-hashes.json").write_text(json.dumps(actual, indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k != "changes"}, indent=2))

if __name__ == "__main__":
    main()
