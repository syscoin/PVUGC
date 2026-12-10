#!/usr/bin/env python3
"""Independent CI preparation for an immutable accepted-base WIP overlay.
No checker modification. Pin every source by Git blob ID, also record SHA256
of each reconstructed file and aggregate SHA256 before stock verification.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])

def parse_tree(data):
    result = {}
    for record in data.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, sha = meta.decode("ascii").split(" ")
        path = name.decode("utf-8")
        if path in result:
            raise ValueError("duplicate Git tree path")
        result[path] = (mode, kind, sha)
    return result

def blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()

def safe_name(name):
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or str(p) != name or not p.parts:
        raise ValueError("invalid source path: " + name)
    if name not in ("Solution.lean", "claim.json") and (
        p.parts[0] != "ShrincsGolfCandidate" or p.suffix != ".lean"
    ):
        raise ValueError("unexpected submission path: " + name)
    return p

def main():
    ap = argparse.ArgumentParser()
    for key in ("research-root", "contract", "request", "staging"):
        ap.add_argument("--" + key, type=Path, required=True)
    args = ap.parse_args()
    research = args.research_root.resolve()
    contract = args.contract.resolve()
    request = json.loads(args.request.read_text())
    for name in ("contract_head", "candidate_base_head", "source_research_commit"):
        if not re.fullmatch("[0-9a-f]{40}", request[name]):
            raise ValueError("invalid revision: " + name)
    directory = (research / request["candidate_directory"]).resolve()
    if not directory.is_relative_to(research):
        raise ValueError("candidate directory outside research")
    pins = json.loads((directory / "git-source-manifest.json").read_text())
    base = request["candidate_base_head"]
    if pins["base_head"] != base or pins["source_research_commit"] != request["source_research_commit"]:
        raise ValueError("manifest revision mismatch")
    if git(contract, "rev-parse", "HEAD").decode().strip() != request["contract_head"]:
        raise ValueError("wrong contract")
    git(contract, "diff", "--exit-code", "HEAD")
    if subprocess.run(["git", "-C", str(contract), "cat-file", "-e", base + "^{commit}"], capture_output=True).returncode:
        subprocess.run(["git", "-C", str(contract), "fetch", "--depth=1", "origin", base], check=True)
    def root_entries(rev):
        return {k: v for k, v in parse_tree(git(contract, "ls-tree", "-z", rev)).items() if k != "submission"}
    if root_entries(base) != root_entries(request["contract_head"]):
        raise ValueError("trusted non-submission tree mismatch")
    if git(contract, "rev-parse", base + ":submission").decode().strip() != pins["base_submission_tree"]:
        raise ValueError("wrong submission Git tree")
    ls = parse_tree(git(contract, "ls-tree", "-r", "-z", base + ":submission"))
    if any(v[:2] != ("100644", "blob") for v in ls.values()):
        raise ValueError("nonregular baseline source")
    if {p: v[2] for p, v in ls.items()} != pins["base_blobs"]:
        raise ValueError("baseline per-file Git identity mismatch")
    source = {}
    with tarfile.open(fileobj=io.BytesIO(git(contract, "archive", base + ":submission"))) as tf:
        for item in tf:
            if item.isdir():
                continue
            safe_name(item.name)
            if not item.isfile() or item.name in source:
                raise ValueError("unexpected archive member")
            source[item.name] = tf.extractfile(item).read()
    if {p: blob_id(b) for p, b in source.items()} != pins["base_blobs"]:
        raise ValueError("archived baseline bytes differ")
    for p, sha in pins["overlay_blobs"].items():
        safe_name(p)
        f = directory / "wip/submission" / p
        if not f.is_file() or f.is_symlink() or not f.resolve().is_relative_to(directory):
            raise ValueError("invalid overlay file: " + p)
        data = f.read_bytes()
        if blob_id(data) != sha:
            raise ValueError("overlay identity mismatch: " + p)
        source[p] = data
    if {p: blob_id(b) for p, b in source.items()} != pins["candidate_blobs"]:
        raise ValueError("candidate source identity mismatch")
    claim = json.loads(source["claim.json"])
    if claim != pins["claim"] or claim != request["claim"]:
        raise ValueError("claim mismatch")
    stage = args.staging.resolve()
    if stage.exists():
        raise ValueError("staging destination exists")
    out = stage / "submission"
    out.mkdir(parents=True)
    for p, data in source.items():
        f = out / safe_name(p)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
    shas = {p: hashlib.sha256(b).hexdigest() for p, b in sorted(source.items())}
    digest = hashlib.sha256("".join(p + "\0" + h + "\n" for p, h in shas.items()).encode()).hexdigest()
    (stage / "source-hashes.json").write_text(json.dumps(shas, indent=2) + "\n")
    (stage / "source-git-blobs.json").write_text(json.dumps(pins["candidate_blobs"], indent=2) + "\n")
    policy = subprocess.run(["python3", str(contract / "verifier/check_submission.py"), str(out)], capture_output=True, text=True)
    (stage / "source-policy.stdout.log").write_text(policy.stdout)
    (stage / "source-policy.stderr.log").write_text(policy.stderr)
    receipt = dict(kind="source_reconstruction_only_not_a_proof_result", contract_head=request["contract_head"],
        candidate_base_head=base, source_research_commit=request["source_research_commit"],
        candidate_source_tree_sha256=digest, candidate_source_files=len(source),
        all_published_git_blob_ids_match=True, source_policy_exit_code=policy.returncode,
        request_sha256=hashlib.sha256(args.request.read_bytes()).hexdigest(),
        manifest_sha256=hashlib.sha256((directory / "git-source-manifest.json").read_bytes()).hexdigest(),
        claim=claim, whole_certificate_checked=False, official_acceptance_observed=False)
    (stage / "source-reconstruction.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))
    if policy.returncode:
        raise RuntimeError("unchanged source policy rejected exact candidate")

if __name__ == "__main__":
    main()

