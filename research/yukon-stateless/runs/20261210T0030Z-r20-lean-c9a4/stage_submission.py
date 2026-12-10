#!/usr/bin/env python3
"""Stage Solution's import closure without modifying trusted sources.

This packages sources; it does not establish Lean or verifier acceptance.
Selected new modules are grouped to fit the entry limit. Declaration bodies
and namespaces are retained exactly; only import headers are rewritten.
"""
from __future__ import annotations
import argparse
from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
CHECKOUT = ROOT / "checkout"
VERIFIER = CHECKOUT / "verifier"
sys.path.insert(0, str(VERIFIER))
spec = importlib.util.spec_from_file_location("frozen_submission_policy", VERIFIER / "check_submission.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
CANDIDATE_OVERRIDES = {}

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def trusted(module: str) -> bool:
    return module in policy.ALLOWED_CONTRACT or any(
        module == name or module.startswith(name + ".")
        for name in policy.ALLOWED_LIBRARIES)

def source_path(module: str) -> Path:
    if module in CANDIDATE_OVERRIDES:
        return CANDIDATE_OVERRIDES[module]
    relative = Path(module.replace(".", "/") + ".lean")
    if module.startswith("ShrincsGolfCandidate.R19.Replay."):
        roots = [ROOT / "transport/replay"]
    elif module.startswith("ShrincsGolfCandidate.R19."):
        roots = [ROOT / "transport", ROOT / "integration", ROOT / "decoder"]
    elif module.startswith("ShrincsGolfCandidate."):
        roots = [CHECKOUT / "submission"]
    else:
        roots = [ROOT / "integration", ROOT / "decoder", ROOT / "transport"]
    candidates = [root / relative for root in roots if (root / relative).is_file()]
    if not candidates:
        raise ValueError(f"No allowed source for module {module}")
    if len(candidates) > 1:
        raise ValueError(f"Ambiguous source for {module}: {candidates}")
    return candidates[0]

def masked_comments(source: str) -> str:
    """Keep character offsets while hiding nested comments in import headers."""
    out = list(source)
    depth = 0
    i = 0
    while i < len(source):
        if source.startswith("/-", i):
            depth += 1
            out[i:i + 2] = [" ", " "]
            i += 2
        elif depth and source.startswith("-/", i):
            depth -= 1
            out[i:i + 2] = [" ", " "]
            i += 2
        elif depth:
            if source[i] != "\n": out[i] = " "
            i += 1
        elif source.startswith("--", i):
            end = source.find("\n", i)
            end = len(source) if end == -1 else end
            out[i:end] = [" "] * (end - i)
            i = end
        else:
            i += 1
    if depth: raise ValueError("Unclosed block comment")
    return "".join(out)

def split_imports(source: str) -> tuple[list[str], str]:
    expected = policy.imports(source)
    found, spans = [], []
    start = 0
    for line in masked_comments(source).splitlines(keepends=True):
        text = line.strip().lstrip("\ufeff")
        if text:
            match = re.fullmatch(r"import\s+([A-Za-z_][A-Za-z0-9_'.]*)", text)
            if not match: break
            found.append(match.group(1))
            spans.append((start, start + len(line)))
        start += len(line)
    if found != expected:
        raise ValueError("Header scanner disagrees with unmodified policy parser")
    pieces, start = [], 0
    for left, right in spans:
        pieces.append(source[start:left])
        start = right
    pieces.append(source[start:])
    return found, "".join(pieces)

def load_candidate_overrides() -> dict:
    manifest = ROOT / "toolchain/candidate-overrides.json"
    if not manifest.exists():
        return {}
    records = json.loads(manifest.read_text())["overrides"]
    allowed_root = (ROOT / "toolchain/candidate-overrides").resolve()
    for module, record in records.items():
        if not module.startswith("ShrincsGolfCandidate.") or not policy.MODULE.fullmatch(module):
            raise ValueError(f"Only candidate helper headers may be overridden: {module}")
        path = (ROOT / record["source"]).resolve()
        if not path.is_relative_to(allowed_root):
            raise ValueError(f"Override outside its isolated source directory: {path}")
        original = CHECKOUT / "submission" / (module.replace(".", "/") + ".lean")
        old_data, new_data = original.read_bytes(), path.read_bytes()
        if sha256(old_data) != record["original_source_sha256"] or sha256(new_data) != record["source_sha256"]:
            raise ValueError(f"Override snapshot hash changed: {module}")
        old_body = split_imports(old_data.decode())[1].lstrip("\r\n")
        new_body = split_imports(new_data.decode())[1].lstrip("\r\n")
        if old_body != new_body or sha256(old_body.encode()) != record["body_sha256"]:
            raise ValueError(f"Header override changes an original proof body: {module}")
        CANDIDATE_OVERRIDES[module] = path
    return records

def topological(graph: dict[str, list[str]]) -> list[str]:
    done, active, result = set(), [], []
    def visit(node: str):
        if node in done: return
        if node in active:
            raise ValueError("Import cycle after grouping: " + " -> ".join(active + [node]))
        active.append(node)
        for dependency in graph[node]:
            if dependency in graph: visit(dependency)
        active.pop()
        done.add(node)
        result.append(node)
    for node in graph: visit(node)
    return result

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=ROOT / "toolchain/staging-groups.json")
    parser.add_argument("--analyze", action="store_true")
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text())
    overrides = load_candidate_overrides()
    records = OrderedDict()
    def visit(module: str):
        if trusted(module) or module in records: return
        path = source_path(module)
        data = path.read_bytes()
        imports, body = split_imports(data.decode("utf-8"))
        records[module] = {
            "path": path, "data": data, "imports": imports, "body": body,
            "source_sha256": sha256(data), "body_sha256": sha256(body.encode())}
        for dependency in imports: visit(dependency)
    visit("Solution")
    source_order = topological({module: row["imports"] for module, row in records.items()})
    mapped = {
        module: module if module == "Solution" or module.startswith("ShrincsGolfCandidate.")
        else "ShrincsGolfCandidate.R19." + module for module in records}
    grouped, unused_plan_members = set(), []
    for destination, members in plan.items():
        if not destination.startswith("ShrincsGolfCandidate.R19.") or not policy.MODULE.fullmatch(destination):
            raise ValueError(f"Invalid new group module: {destination}")
        if destination in records and destination not in members:
            raise ValueError(f"Group name collides with an unselected source module: {destination}")
        for module in members:
            if module in grouped: raise ValueError(f"Module appears in two groups: {module}")
            grouped.add(module)
            if module not in records:
                unused_plan_members.append(module)
                continue
            if module == "Solution" or (module.startswith("ShrincsGolfCandidate.") and
                (not module.startswith("ShrincsGolfCandidate.R19.") or ".Replay." in module)):
                raise ValueError(f"Grouping is restricted to new helper modules: {module}")
            mapped[module] = destination
    groups = OrderedDict()
    for module in source_order: groups.setdefault(mapped[module], []).append(module)
    graph = {}
    for destination, members in groups.items():
        dependencies = []
        for module in members:
            for imported in records[module]["imports"]:
                rewritten = mapped.get(imported, imported)
                if rewritten != destination and rewritten not in dependencies:
                    dependencies.append(rewritten)
        graph[destination] = dependencies
    output_order = topological(graph)
    outputs = OrderedDict()
    for destination in output_order:
        members = groups[destination]
        if len(members) == 1 and graph[destination] == records[members[0]]["imports"]:
            data = records[members[0]]["data"]
        else:
            header = "".join(f"import {module}\n" for module in graph[destination]) + "\n"
            bodies = []
            for module in members:
                row = records[module]
                marker = f"/- Source body: {module}; SHA-256 {row['body_sha256']} -/\n"
                bodies.append(marker + row["body"] + "\n")
            data = (header + "\n".join(bodies)).encode()
        outputs[Path(destination.replace(".", "/") + ".lean")] = data
    claim_path = ROOT / "integration/claim.json"
    claim_data = claim_path.read_bytes()
    outputs[Path("claim.json")] = claim_data
    directories = {parent for path in outputs for parent in path.parents if parent != Path(".")}
    fingerprint = sha256(b"".join(str(path).encode() + b"\0" + data + b"\0"
        for path, data in sorted(outputs.items())))
    summary = {
        "source_modules": len(records), "staged_lean_modules": len(outputs) - 1,
        "directories": len(directories), "entries": len(outputs) + len(directories),
        "total_bytes": sum(map(len, outputs.values())),
        "largest_file_bytes": max(map(len, outputs.values())),
        "source_tree_sha256": fingerprint,
        "groups": {name: members for name, members in groups.items() if len(members) > 1},
        "unused_plan_members": unused_plan_members,
        "candidate_header_overrides": overrides,
        "lean_certificate_checked": False, "official_verifier_accepted": False}
    if args.analyze:
        print(json.dumps(summary, indent=2))
        return 0
    for module, row in records.items():
        if row["path"].read_bytes() != row["data"]:
            raise ValueError(f"Source changed during snapshot; rerun: {module}")
    if claim_path.read_bytes() != claim_data: raise ValueError("Claim changed during snapshot; rerun")
    staging = ROOT / "staging"
    staging.mkdir(exist_ok=True)
    destination = staging / ("r19-" + fingerprint[:16])
    if destination.exists():
        existing = {path.relative_to(destination): path.read_bytes()
                    for path in destination.rglob("*") if path.is_file()}
        if existing != outputs:
            raise ValueError(f"Refusing to overwrite nonidentical staging tree {destination}")
    else:
        destination.mkdir()
        for relative, data in outputs.items():
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    command = [sys.executable, str(VERIFIER / "check_submission.py"), str(destination)]
    checked = subprocess.run(command, capture_output=True, text=True)
    if checked.stderr: print(checked.stderr, file=sys.stderr)
    result = json.loads(checked.stdout)
    summary.update({
        "staged_at_utc": datetime.now(timezone.utc).isoformat(),
        "submission_directory": str(destination), "policy_check_command": command,
        "policy_check_exit_code": checked.returncode, "policy_check": result,
        "policy_script_sha256": sha256((VERIFIER / "check_submission.py").read_bytes()),
        "sources": {module: {"path": str(row["path"]), "source_sha256": row["source_sha256"],
                    "body_sha256": row["body_sha256"], "staged_module": mapped[module]}
                    for module, row in records.items()},
        "outputs": {str(path): {"bytes": len(data), "sha256": sha256(data)}
                    for path, data in outputs.items()}})
    manifest = staging / (destination.name + ".manifest.json")
    manifest.write_text(json.dumps(summary, indent=2) + "\n")
    (staging / "latest.json").write_text(json.dumps({
        "submission_directory": str(destination), "manifest": str(manifest),
        "source_tree_sha256": fingerprint, "policy_check": result,
        "lean_certificate_checked": False, "official_verifier_accepted": False}, indent=2) + "\n")
    print(json.dumps({key: value for key, value in summary.items()
                      if key not in {"sources", "outputs"}}, indent=2))
    return checked.returncode

if __name__ == "__main__":
    raise SystemExit(main())
