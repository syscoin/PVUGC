"""Evidence helpers for a real final build, not a qualification result."""
from pathlib import Path
import hashlib
import json
import re
import subprocess

ROOT = Path(__file__).resolve().parent
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
REQUIRED = ["ShrincsGolf.Challenge." + name for name in
            ["submission", "signature_bytes", "layout_offsets", "algorithm_bytes", "certificate"]]
EXPECTED_LEAN = "e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550"
EXPECTED_LAKE = "60330ab6f07dce20f3fa9ebb08e8b984ea9549eac172afeb15d9d2227060e2b3"
EXPECTED_MANIFEST = "3bbb50606968c610615139c0f11a8f4609737ab74429ce52b05c571179d4b996"
EXPECTED_TOOLCHAIN_FILE = "3aac669c7a910ec2389f4e4f921b605adf6ebf2d1e0c9b9cd0be4d33f3f5db71"

def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def write_json(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")

def source_snapshot(candidate):
    candidate = Path(candidate).resolve()
    files = []
    for path in sorted(candidate.rglob("*")):
        assert not path.is_symlink(), path
        if path.is_file():
            files.append({"path": path.relative_to(candidate).as_posix(),
                          "bytes": path.stat().st_size, "sha256": sha(path)})
        else:
            assert path.is_dir(), path
    assert any(row["path"] == "Solution.lean" for row in files)
    assert any(row["path"] == "claim.json" for row in files)
    digest = hashlib.sha256("".join(row["path"] + "\0" + row["sha256"] + "\n"
                                   for row in files).encode()).hexdigest()
    return {"candidate_source_root": str(candidate),
            "candidate_source_tree_sha256": digest,
            "source_tree_hash_definition": "SHA256 of sorted relative path, NUL, file SHA256, newline for each regular file",
            "files": files, "claim": json.loads((candidate / "claim.json").read_text())}

def check_project_sources(project, frozen):
    project = Path(project).resolve()
    expected = {row["path"]: row["sha256"] for row in frozen["files"]
                if row["path"].endswith(".lean")}
    actual = {"Solution.lean": sha(project / "Solution.lean")}
    for path in (project / "ShrincsGolfCandidate").rglob("*.lean"):
        assert not path.is_symlink(), path
        actual[path.relative_to(project).as_posix()] = sha(path)
    assert actual == expected, "Project sources differ from the exact frozen candidate"

def check_trusted_sources(project, trusted):
    project, trusted = Path(project).resolve(), Path(trusted).resolve()
    status = subprocess.run(["git", "-C", str(trusted), "status", "--porcelain=v1",
                             "--untracked-files=no"], check=True,
                            capture_output=True, text=True).stdout
    assert status == "", ("Trusted checkout tracked source is not clean", status)
    required = [trusted / name for name in
                ["lean-toolchain", "lake-manifest.json", "ShrincsGolf.lean"]]
    required += sorted((trusted / "ShrincsGolf").rglob("*.lean"))
    records = []
    for path in required:
        relative = path.relative_to(trusted)
        if relative.as_posix() == "ShrincsGolf/Challenge.lean":
            continue  # The official verifier generates this claim-specific module.
        assert sha(project / relative) == sha(path), relative
        records.append({"path": relative.as_posix(), "sha256": sha(path)})
    expected = (trusted / "lakefile.lean").read_bytes() + b"\nlean_lib Solution\n"
    assert (project / "lakefile.lean").read_bytes() == expected, (
        "Final project must use the stock verifier's sole lakefile addition: lean_lib Solution")
    return records

def toolchain_pins(project):
    project = Path(project).resolve()
    lean = sha(ROOT / "lean-4.33.1-linux/bin/lean")
    lake = sha(ROOT / "lean-4.33.1-linux/bin/lake")
    manifest_sha = sha(project / "lake-manifest.json")
    toolchain_sha = sha(project / "lean-toolchain")
    assert lean == EXPECTED_LEAN, "Unexpected Lean binary"
    assert lake == EXPECTED_LAKE, "Unexpected Lake binary"
    assert manifest_sha == EXPECTED_MANIFEST, "Unexpected pinned dependency manifest"
    assert toolchain_sha == EXPECTED_TOOLCHAIN_FILE, "Unexpected Lean toolchain declaration"
    manifest = json.loads((project / "lake-manifest.json").read_text())
    assert len(manifest["packages"]) == 15
    packages = []
    for item in manifest["packages"]:
        assert item["type"] == "git" and re.fullmatch(r"[0-9a-f]{40}", item["rev"])
        name = item["name"].removeprefix("«").removesuffix("»")
        assert re.fullmatch(r"[A-Za-z0-9_-]+", name), name
        folder = project / manifest["packagesDir"] / name
        actual = subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"],
                                check=True, capture_output=True, text=True).stdout.strip()
        assert actual == item["rev"], (name, actual, item["rev"])
        status = subprocess.run(["git", "-C", str(folder), "status", "--porcelain=v1",
                                 "--untracked-files=no"], check=True,
                                capture_output=True, text=True).stdout
        assert status == "", ("Dependency tracked source is not clean", name, status)
        packages.append({"name": name, "revision": actual,
                         "manifest_name": item["name"], "tracked_sources_clean": True})
    return {"lean_sha256": lean,
            "lake_sha256": lake,
            "lean_toolchain_sha256": toolchain_sha,
            "lake_manifest_sha256": manifest_sha,
            "lakefile_sha256": sha(Path(project) / "lakefile.lean"),
            "actual_dependency_revisions": packages}

def contract_binding(trusted, requested_head):
    """Bind a current official pin to actual Git objects and identical trusted trees.

    No fetch or ref update occurs here. If the newer commit is absent, the
    caller must retrieve that public commit normally before qualification.
    """
    trusted = Path(trusted).resolve()
    assert re.fullmatch(r"[0-9a-f]{40}", requested_head)
    actual = subprocess.run(["git", "-C", str(trusted), "rev-parse", "HEAD"],
                            check=True, capture_output=True, text=True).stdout.strip()
    trees = {}
    for head in [actual, requested_head]:
        subprocess.run(["git", "-C", str(trusted), "cat-file", "-e", head + "^{commit}"],
                       check=True, capture_output=True, text=True)
        result = subprocess.run(["git", "-C", str(trusted), "ls-tree", "-z", head],
                                check=True, capture_output=True).stdout
        entries = {}
        for record in result.split(b"\0"):
            if not record:
                continue
            metadata, name = record.split(b"\t", 1)
            if name != b"submission":
                entries[name.decode()] = metadata.decode()
        trees[head] = entries
    assert trees[actual] == trees[requested_head], "Requested contract has different trusted root entries"
    return {"actual_trusted_checkout_commit": actual, "requested_contract_commit": requested_head,
            "verified_trusted_root_entries": trees[actual],
            "excluded_path": "submission", "trusted_tree_identity_verified": True}

def verify_guard_receipt(path, expected_command=None):
    value = json.loads(Path(path).read_text())
    assert value.get("complete") is True and value.get("exit_code") == 0, path
    assert value.get("stopped_by") is None, path
    assert value["manifest_sha256_before"] == value["manifest_sha256_after"]
    if expected_command is not None:
        assert value["command"] == expected_command
    for key, digest in [("log", "log_sha256"), ("stdout_file", "stdout_sha256"),
                        ("stderr_file", "stderr_sha256")]:
        assert key in value, "A final gate must preserve both original output streams"
        assert sha(value[key]) == value[digest], (path, key)
    return value

def solution_artifacts(project):
    project = Path(project).resolve()
    records = []
    for folder in [project / ".lake/build/lib/lean", project / ".lake/build/ir"]:
        for path in sorted(folder.glob("Solution.*")):
            if path.is_file():
                records.append({"path": str(path), "sha256": sha(path),
                                "bytes": path.stat().st_size})
    assert any(Path(row["path"]).name == "Solution.olean" for row in records)
    assert any(Path(row["path"]).name == "Solution.trace" for row in records)
    setup = project / ".lake/build/ir/Solution.setup.json"
    assert setup.is_file(), "Preserve the full normal-Lake build's actual import setup"
    inputs = json.loads(setup.read_text())["importArts"]
    imports = []
    missing_optional = []
    for name, groups in sorted(inputs.items()):
        assert any(path.endswith(".olean") for group in groups for path in group)
        for group in groups:
            for spelling in group:
                path = Path(spelling)
                if not path.is_absolute():
                    path = project / path
                if path.is_file():
                    imports.append({"module": name, "path": str(path.resolve()),
                                    "artifact_name": path.name, "sha256": sha(path)})
                else:
                    assert not spelling.endswith(".olean"), (name, path)
                    missing_optional.append({"module": name, "path": str(path),
                                             "absent_in_actual_completed_setup": True})
    return {"solution_artifacts": records, "actual_import_artifacts": imports,
            "optional_setup_artifacts_absent": missing_optional,
            "actual_setup_file": str(setup), "actual_setup_sha256": sha(setup)}

def parse_axioms(text):
    rows = []
    for match in re.finditer(r"'([^']+)' depends on axioms:\s*\[([^\]]*)\]", text):
        rows.append((match.start(), match[1], [value.strip() for value in match[2].split(",") if value.strip()]))
    for match in re.finditer(r"'([^']+)' does not depend on any axioms", text):
        rows.append((match.start(), match[1], []))
    return [(name, values) for _, name, values in sorted(rows)]

def expected_types(claim):
    prefix = "ShrincsGolf.Challenge."
    layout = claim["layout"]
    return ["ShrincsGolf.Submission",
            f"{prefix}submission.sizes.signature = {claim['S']}",
            f"{prefix}submission.layout = {{ message := {layout['message']}, secretKey := {layout['secret_key']}, publicKey := {layout['public_key']}, signature := {layout['signature']} }}",
            f"({prefix}submission.image .keygen).byteSize + ({prefix}submission.image .sign).byteSize + ({prefix}submission.image .verify).byteSize = {claim['A']}",
            f"ShrincsGolf.Certificate {prefix}submission {claim['C']}"]

def audit_source(claim):
    lines = ["import Solution", "import Lean", "", "set_option autoImplicit false", "",
             "open Lean Elab Command Term Meta", "",
             "-- Inspect the constant's own type without inserting arguments or coercions.",
             'elab "#require_exact_type " name:ident " : " type:term : command => do',
             "  liftTermElabM do",
             "    let info ← getConstInfo name.getId",
             "    let expected ← elabType type",
             "    synthesizeSyntheticMVarsNoPostponing",
             "    let expected ← instantiateMVars expected",
             '    if expected.hasMVar then throwError "Expected type contains an unresolved metavariable"',
             '    unless info.levelParams.isEmpty do throwError "Unexpected universe parameters on final export"',
             '    unless (← isDefEq info.type expected) do throwError "Final export has a different type"',
             '    logInfo ("R50_EXACT_TYPE " ++ name.getId.toString)', "",
             "-- The assignments also cause ordinary kernel type checks."]
    for name, expected in zip(REQUIRED, expected_types(claim)):
        lines += [f"#require_exact_type {name} : {expected}",
                  f"example : {expected} := @{name}",
                  f"#check @{name}", f"#print axioms {name}", ""]
    return "\n".join(lines)
