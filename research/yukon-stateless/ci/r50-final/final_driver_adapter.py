#!/usr/bin/env python3
"""Exact R50 source/driver adapter; compilation belongs to unchanged drivers.

This adapter never imports a development VM object into the final bundle.  It
does not download anything, access credentials, edit traces, relax the official
source policy, or claim official acceptance.  The caller supplies independently
validated component artifacts and the actual pinned Git checkouts.
"""
from pathlib import Path, PurePosixPath
import argparse
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

PUBLIC = "54398711633e6cc4ed9c821c6c32f5474100f076"
TRUSTED = "4ec66126dec5d108f3a2cd3862802d3bc6b7131d"
EXPECTED = "24334fb5b8904e3149fae2529a6d93886fc619e2de97d68620f8f794a0bca06e"
NATIVE = "63f716d838451a6bcd289b55f20bc4eac1c39ebccc4f3a966c26b06befb25b32"
CLAIM = {"S": 2758, "C": 551600, "A": 19300,
         "layout": {"message": 48, "secret_key": 0, "public_key": 32, "signature": 80}}
DRIVERS = {
    "run_guarded.py": "013746ebdd06b22a7321907ebf3d8a3e7be37e7d4fe99978a2f25ddc2be6631b",
    "final_qualification_common.py": "86cd8687f3f17a864b8c9996b540684846307dfed55b9c26f474c81f1a3b8b7c",
    "run_final_solution.py": "ba4f2be6b3bea6c125e01da58189bf3c90e25ab213ead2351277b6e2e5671c47",
    "run_final_axiom_audit.py": "6a26ac50489e66f7d235667ad4c6f08954b112d078b00d9a62d5758dee91ba7d",
    "assemble_final_qualification.py": "79adc7ad009b62b991e074fd218a1cfc7773f35ecbfc4af0ec3be8afbb7c00a6",
}


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text())


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as out:
        json.dump(value, out, indent=2)
        out.write("\n")


def safe_name(name):
    need(isinstance(name, str) and bool(name), "Empty archive/source path")
    path = PurePosixPath(name)
    need(not path.is_absolute() and ".." not in path.parts and "." not in path.parts,
         "Unsafe archive/source path")
    need(str(path) == name and "\\" not in name and "\0" not in name,
         "Noncanonical archive/source path")
    return Path(*path.parts)


def exact_file(path, row):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "Missing/nonregular file: " + str(path))
    before = path.stat()
    need(before.st_size == row["bytes"] and sha(path) == row["sha256"],
         "File identity differs: " + str(path))
    after = path.stat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
         "File changed while checking: " + str(path))


def proof_env(toolchain=None, temporary=None):
    bins = str(Path(toolchain) / "bin") + ":" if toolchain else ""
    env = {"PATH": bins + "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "LEAN_NUM_THREADS": "1", "MIMALLOC_PURGE_DELAY": "0", "GIT_OPTIONAL_LOCKS": "0"}
    if temporary is not None:
        env["TMPDIR"] = str(Path(temporary).resolve())
    return env


def cpu_gate(affinity=None):
    cpus = set(os.sched_getaffinity(0) if affinity is None else affinity)
    need(0 in cpus and min(cpus) == 0,
         "The unchanged final build driver requires CPU0 in the actual affinity set")
    return sorted(cpus)


def bounded_command_bytes(command, limit):
    with tempfile.TemporaryFile() as error:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=error,
                                env=proof_env())
        chunks, count = [], 0
        try:
            while True:
                chunk = proc.stdout.read(min(1024 * 1024, limit + 1 - count))
                if not chunk:
                    break
                count += len(chunk)
                need(count <= limit, "Bounded source transport exceeds its limit")
                chunks.append(chunk)
            need(proc.wait(timeout=60) == 0, "Source transport command failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        return b"".join(chunks)


def archive_files(raw, expected, limit):
    """Parse only exact regular members; no extraction links or path traversal."""
    records = {row["path"]: row for row in expected}
    need(len(records) == len(expected), "Duplicate declared archive member")
    result, count = {}, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            if member.isdir():
                safe_name(member.name.rstrip("/"))
                continue
            name = str(safe_name(member.name)).replace(os.sep, "/")
            need(member.isfile() and not member.issym() and not member.islnk(),
                 "Archive contains a nonregular member")
            need(name in records and name not in result, "Unexpected/duplicate archive member")
            row = records[name]
            count += member.size
            need(member.size == row["bytes"] and count <= limit, "Archive member size differs")
            data = archive.extractfile(member).read(member.size + 1)
            need(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"],
                 "Archive member hash differs: " + name)
            if "git_blob" in row:
                need(blob(data) == row["git_blob"], "Archive Git blob differs: " + name)
            result[name] = data
    need(set(result) == set(records), "Archive members do not match the exact manifest")
    return result


def selected_manifest(package):
    package = Path(package)
    manifest = read_json(package / "FINAL-SOURCE-MANIFEST.json")
    need(manifest["candidate_source_tree_sha256"] == EXPECTED, "Final source pin differs")
    need(manifest["claim"] == CLAIM, "Final claim differs")
    need(manifest["regular_files"] == 989 and manifest["source_bytes"] == 17042274,
         "Final manifest size/count differs")
    rows = manifest["files"]
    names = [row["path"] for row in rows]
    need(names == sorted(set(names)) and len(names) == 989, "Final source names differ")
    for name in names:
        safe_name(name)
    digest = hashlib.sha256("".join(row["path"] + "\0" + row["sha256"] + "\n" for row in rows).encode()).hexdigest()
    need(digest == EXPECTED, "Final manifest does not produce the required source identity")
    return manifest


def check_candidate(package, candidate):
    manifest = selected_manifest(package)
    candidate = Path(candidate).resolve()
    actual = []
    for path in sorted(candidate.rglob("*")):
        need(not path.is_symlink(), "Candidate contains a symlink")
        if path.is_dir():
            continue
        need(path.is_file(), "Candidate contains a special file")
        actual.append(path.relative_to(candidate).as_posix())
    need(actual == [row["path"] for row in manifest["files"]], "Candidate file set differs")
    for row in manifest["files"]:
        exact_file(candidate / safe_name(row["path"]), row)
        need(blob((candidate / row["path"]).read_bytes()) == row["git_blob"], "Candidate Git blob differs")
    need(read_json(candidate / "claim.json") == CLAIM, "Candidate claim differs")
    return manifest


def reconstruct(args):
    package, native, public = args.package.resolve(), args.native_package.resolve(), args.public_source.resolve()
    output = args.output.absolute()
    need(not output.exists(), "Source output must be a fresh path")
    need(output.resolve(strict=False) == output, "Source output has a symlink ancestor")
    manifest = selected_manifest(package)
    overlay = read_json(package / "FINAL-SOURCE-OVERLAY.json")
    need(overlay["public_base"] == PUBLIC and overlay["native_source_manifest_sha256"] == NATIVE,
         "Final overlay base/selected native source differs")
    need(overlay["candidate_source_tree_sha256"] == EXPECTED and len(overlay["files"]) == 8,
         "Final overlay identity/scope differs")
    need(sha(native / "CLOSURE-NATIVE.json") == NATIVE, "Selected native closure differs")
    native_overlay = read_json(native / "SOURCE-OVERLAY.json")
    native_request = read_json(native / "REQUEST.json")
    need(native_overlay["public_base"] == PUBLIC and native_overlay["source_manifest_sha256"] == NATIVE,
         "Selected native overlay provenance differs")
    need(len(native_overlay["files"]) == 79, "Selected native overlay scope differs")
    head = subprocess.check_output(["git", "-C", str(public), "rev-parse", "HEAD"], env=proof_env(), text=True).strip()
    need(head == PUBLIC, "Public checkout HEAD differs")
    raw_tree = subprocess.check_output(["git", "-C", str(public), "ls-tree", "-r", "-z", PUBLIC + ":submission"], env=proof_env())
    public_rows = []
    for record in raw_tree.split(b"\0"):
        if not record:
            continue
        metadata, name = record.split(b"\t", 1)
        mode, kind, git_hash = metadata.split()
        need(mode in (b"100644", b"100755") and kind == b"blob", "Public source contains nonregular entry")
        public_rows.append({"path": name.decode(), "git_blob": git_hash.decode()})
    # Git archive reads the actual pinned tree, never a dirty working copy.
    public_raw = bounded_command_bytes(["git", "-C", str(public), "archive", "--format=tar", PUBLIC + ":submission"], 32 * 1024**2)
    public_by_name = {row["path"]: row for row in public_rows}
    public_data = {}
    with tarfile.open(fileobj=io.BytesIO(public_raw), mode="r:") as archive:
        for member in archive:
            if member.isdir():
                safe_name(member.name.rstrip("/"))
                continue
            name = str(safe_name(member.name)).replace(os.sep, "/")
            need(member.isfile() and name in public_by_name and name not in public_data,
                 "Public Git archive member differs")
            data = archive.extractfile(member).read()
            need(blob(data) == public_by_name[name]["git_blob"], "Public Git archive blob differs")
            public_data[name] = data
    need(set(public_data) == set(public_by_name), "Public Git archive omitted a pinned member")
    native_archive = native / "native-source-overlay.tar.zst"
    exact_file(native_archive, native_request["file_pins"]["native-source-overlay.tar.zst"])
    nraw = bounded_command_bytes(["zstd", "-q", "-dc", str(native_archive)], 9 * 1024**2)
    nfiles = archive_files(nraw, native_overlay["files"], 8 * 1024**2)
    final_archive = package / safe_name(overlay["archive"]["path"])
    exact_file(final_archive, overlay["archive"])
    fraw = bounded_command_bytes(["zstd", "-q", "-dc", str(final_archive)], 2 * 1024**2)
    ffiles = archive_files(fraw, overlay["files"], 2 * 1024**2)
    complete = {**public_data, **nfiles, **ffiles}
    expected = {row["path"]: row for row in manifest["files"]}
    need(set(complete) == set(expected), "Reconstructed source member set differs")
    for name, data in complete.items():
        row = expected[name]
        need(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"]
             and blob(data) == row["git_blob"], "Reconstructed source differs: " + name)
    closure = read_json(native / "CLOSURE-NATIVE.json")
    need(len(closure["source_modules"]) == 978, "Native/source partition differs")
    for row in closure["source_modules"].values():
        need(hashlib.sha256(complete[row["path"]]).hexdigest() == row["sha256"],
             "A hydrated component would have a different final source")
    output.mkdir(parents=True)
    for name, data in complete.items():
        path = output / safe_name(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as target:
            target.write(data)
    check_candidate(package, output)
    receipt = {"kind": "ACTUAL_EXACT_AE01_SOURCE_RECONSTRUCTION", "exit_code": 0,
               "candidate_source_tree_sha256": EXPECTED, "candidate": str(output),
               "regular_files": len(complete), "source_bytes": sum(map(len, complete.values())),
               "public_commit": PUBLIC, "public_source_mode": "actual Git tree archive; working copy ignored",
               "native_source_manifest_sha256": NATIVE, "native_overlap_exact": 978,
               "final_source_manifest_sha256": sha(package / "FINAL-SOURCE-MANIFEST.json"),
               "final_overlay_sha256": sha(final_archive), "native_overlay_sha256": sha(native_archive),
               "compiler_executed": False, "full_certificate": False, "official_acceptance": False}
    save(args.receipt, receipt)
    print(json.dumps(receipt, indent=2))


def driver_check(package, driver_root, toolchain):
    package, driver_root, toolchain = Path(package), Path(driver_root), Path(toolchain).resolve()
    declared = read_json(package / "FINAL-DRIVERS.json")
    need({Path(row["path"]).name: row["sha256"] for row in declared} == DRIVERS,
         "Driver manifest differs from the reviewed five immutable drivers")
    for row in declared:
        need(row.get("unchanged") is True, "A final driver was changed")
        exact_file(package / safe_name(row["path"]), row)
        exact_file(driver_root / Path(row["path"]).name, row)
    need((driver_root / "lean-4.33.1-linux").resolve(strict=True) == toolchain,
         "Driver sibling toolchain is not the explicitly selected toolchain")
    spec = importlib.util.spec_from_file_location("reviewed_final_qualification_common", driver_root / "final_qualification_common.py")
    common = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(common)
    return common


def challenge_bytes(trusted, claim):
    challenge = (Path(trusted) / "verifier/Challenge.lean.in").read_text()
    placeholders = {key: claim[key] for key in ("S", "C", "A")}
    placeholders.update({key.upper(): value for key, value in claim["layout"].items()})
    for key, value in placeholders.items():
        challenge = challenge.replace("{{" + key + "}}", str(value))
    need("{{" not in challenge and "}}" not in challenge, "Unexpanded official Challenge template")
    return challenge.encode()


def context_check(args, configured=True):
    package, candidate, project = args.package.resolve(), args.candidate.resolve(), args.project.resolve()
    trusted, runtime, toolchain = args.trusted.resolve(), args.driver_root.resolve(), args.toolchain.resolve()
    need(candidate != project and candidate not in project.parents and project not in candidate.parents,
         "Frozen source and mutable build project must be separate")
    manifest = check_candidate(package, candidate)
    common = driver_check(package, runtime, toolchain)
    cpus = cpu_gate()
    actual = subprocess.check_output(["git", "-C", str(trusted), "rev-parse", "HEAD"], env=proof_env(), text=True).strip()
    need(actual == TRUSTED, "Actual trusted checkout commit differs")
    pins = common.toolchain_pins(project)
    binding = common.contract_binding(trusted, args.contract_head)
    if configured:
        common.check_project_sources(project, common.source_snapshot(candidate))
        checked = common.check_trusted_sources(project, trusted)
        need((project / "ShrincsGolf/Challenge.lean").read_bytes() == challenge_bytes(trusted, CLAIM),
             "Generated Challenge differs from the unchanged official template")
    else:
        checked = []
        expected = {row["path"]: row for row in manifest["files"] if row["path"].endswith(".lean")}
        for path in (project / "ShrincsGolfCandidate").rglob("*"):
            need(not path.is_symlink(), "Active candidate source contains a symlink")
            if path.is_dir():
                continue
            relative = path.relative_to(project).as_posix()
            need(relative in expected, "Unexpected pre-existing candidate source")
            exact_file(path, expected[relative])
        if (project / "Solution.lean").exists():
            exact_file(project / "Solution.lean", expected["Solution.lean"])
        trusted_lake = (trusted / "lakefile.lean").read_bytes()
        need((project / "lakefile.lean").read_bytes() in
             (trusted_lake, trusted_lake + b"\nlean_lib Solution\n"),
             "Pre-existing lakefile is not stock")
        for name in ("lean-toolchain", "lake-manifest.json", "ShrincsGolf.lean"):
            need((project / name).read_bytes() == (trusted / name).read_bytes(), "Trusted root source differs")
        for path in (trusted / "ShrincsGolf").rglob("*.lean"):
            if path.name == "Challenge.lean":
                continue
            need((project / path.relative_to(trusted)).read_bytes() == path.read_bytes(), "Trusted source differs")
    return {"candidate_source_tree_sha256": EXPECTED, "claim": CLAIM,
            "toolchain_dependency_pins": pins, "contract_binding": binding,
            "driver_sha256": DRIVERS, "cpu_affinity": cpus,
            "source_policy_sha256": sha(trusted / "verifier/check_submission.py"),
            "trusted_source_files": checked, "configured": configured}


def configure(args):
    args.evidence.mkdir(parents=True, exist_ok=True)
    log_root = args.evidence / "configuration"
    need(not log_root.exists(), "Configuration receipt directory already exists")
    log_root.mkdir()
    with (args.driver_root / "shared-build.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = context_check(args, configured=False)
        need(shutil.disk_usage(args.project).free >= 640 * 1024**2, "Insufficient configure disk reserve")
        save(log_root / "before.json", before)
        (log_root / "lakefile.before.lean").write_bytes((args.project / "lakefile.lean").read_bytes())
        manifest = selected_manifest(args.package)
        installed = []
        for row in manifest["files"]:
            if not row["path"].endswith(".lean"):
                continue
            destination = args.project / safe_name(row["path"])
            if destination.exists():
                exact_file(destination, row)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as out:
                out.write((args.candidate / row["path"]).read_bytes())
            exact_file(destination, row)
            installed.append(row)
        stock_lake = (args.trusted / "lakefile.lean").read_bytes() + b"\nlean_lib Solution\n"
        (args.project / "lakefile.lean").write_bytes(stock_lake)
        challenge = args.project / "ShrincsGolf/Challenge.lean"
        if challenge.exists():
            (log_root / "Challenge.before.lean").write_bytes(challenge.read_bytes())
        challenge.write_bytes(challenge_bytes(args.trusted, CLAIM))
        checked = context_check(args)
        command = ["/usr/bin/python3", str(args.trusted / "verifier/check_submission.py"), str(args.candidate)]
        result = subprocess.run(command, cwd=args.trusted, env=proof_env(args.toolchain), capture_output=True)
        (log_root / "source-policy.stdout.log").write_bytes(result.stdout)
        (log_root / "source-policy.stderr.log").write_bytes(result.stderr)
        save(log_root / "source-policy.json", {"command": command, "exit_code": result.returncode,
             "candidate_source_tree_sha256": EXPECTED, "checker_sha256": checked["source_policy_sha256"],
             "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
             "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(), "scope": "source preflight only"})
        need(result.returncode == 0, "Official unchanged source-policy preflight failed")
        save(log_root / "CONFIGURATION.json", {"kind": "ACTUAL_EXACT_SOURCE_AND_STOCK_CONFIGURATION",
             "exit_code": 0, **checked, "new_sources": installed,
             "stock_lakefile_suffix": "\nlean_lib Solution\n",
             "official_challenge_template_sha256": sha(args.trusted / "verifier/Challenge.lean.in"),
             "generated_challenge_sha256": sha(challenge), "compiler_executed": False,
             "artifacts_or_traces_changed": False, "full_certificate": False, "official_acceptance": False})
    print(json.dumps({"status": "configured_source_policy_preflight_passed", "candidate_sha256": EXPECTED,
                      "installed_sources": len(installed), "compiler_executed": False}))


def run_driver(command, cwd, env, stem):
    started = time.time()
    with stem.with_suffix(".stdout.log").open("xb") as stdout, stem.with_suffix(".stderr.log").open("xb") as stderr:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, (stdout, sys.stdout.buffer))
        selector.register(process.stderr, selectors.EVENT_READ, (stderr, sys.stderr.buffer))
        while selector.get_map():
            for key, _ in selector.select(timeout=5):
                data = os.read(key.fileobj.fileno(), 65536)
                if data:
                    target, display = key.data
                    target.write(data); target.flush()
                    display.write(data); display.flush()
                else:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
        code = process.wait()
    result = {"command": command, "exit_code": code, "elapsed_seconds": round(time.time() - started, 3),
              "stdout_file": str(stem.with_suffix(".stdout.log")),
              "stdout_sha256": sha(stem.with_suffix(".stdout.log")),
              "stderr_file": str(stem.with_suffix(".stderr.log")),
              "stderr_sha256": sha(stem.with_suffix(".stderr.log"))}
    save(stem.with_suffix(".json"), result)
    return result


def qualify(args):
    checked = context_check(args)
    need(re.fullmatch(r"[a-z0-9_-]+", args.label) is not None, "Invalid final label")
    evidence = args.evidence / args.label
    need(not evidence.exists(), "Use a fresh qualification label; preserve older results")
    evidence.mkdir(parents=True)
    temporary = evidence / "tmp"
    temporary.mkdir()
    env = proof_env(args.toolchain, temporary)
    runtime = args.driver_root.resolve()
    build_label, audit_label = args.label + "-solution", args.label + "-audit"
    build_receipt = runtime / build_label / "full-solution-build.json"
    audit_receipt = runtime / audit_label / "final-axiom-audit.json"
    output = evidence / "qualification"
    steps = [
        ("full-solution", ["/usr/bin/python3", str(runtime / "run_final_solution.py"),
            "--candidate", str(args.candidate), "--project", str(args.project),
            "--trusted", str(args.trusted), "--contract-head", args.contract_head, "--label", build_label]),
        ("five-export-audit", ["/usr/bin/python3", str(runtime / "run_final_axiom_audit.py"),
            "--build-receipt", str(build_receipt), "--label", audit_label]),
        ("final-policy-and-receipts", ["/usr/bin/python3", str(runtime / "assemble_final_qualification.py"),
            "--build-receipt", str(build_receipt), "--audit-receipt", str(audit_receipt),
            "--trusted", str(args.trusted), "--output", str(output), "--label", args.label + "-assemble"]),
    ]
    save(evidence / "REQUEST.json", {"kind": "HOSTED_EXACT_SOURCE_QUALIFICATION_REQUEST",
         **checked, "steps": [{"name": n, "command": c} for n, c in steps],
         "environment_keys": sorted(env), "credential_environment_values_inherited": False,
         "official_acceptance": False})
    results = []
    for name, command in steps:
        result = run_driver(command, args.project, env, evidence / name)
        results.append({"name": name, **result})
        if result["exit_code"] != 0:
            save(evidence / "RESULT.json", {"status": "ACTUAL_QUALIFICATION_STAGE_FAILED",
                 "candidate_source_tree_sha256": EXPECTED, "failed_stage": name, "steps": results,
                 "full_certificate": False, "official_acceptance": False})
            return result["exit_code"]
    qualification = read_json(output / "qualification.json")
    need(qualification["status"] == "exact_local_qualification_passed" and
         qualification["candidate_source_tree_sha256"] == EXPECTED and
         qualification["official_acceptance_observed"] is False, "Final driver qualification result differs")
    after = context_check(args)
    need(checked == after, "Qualification context changed")
    save(evidence / "RESULT.json", {"status": "ACTUAL_HOSTED_SOURCE_QUALIFICATION_PASSED",
         "candidate_source_tree_sha256": EXPECTED, "steps": results,
         "qualification_file": str(output / "qualification.json"),
         "qualification_sha256": sha(output / "qualification.json"),
         "legacy_qualification_schema_status": qualification["status"],
         "execution_environment": "GitHub Actions source qualification; not Yukon accepting verification",
         "official_acceptance": False})
    print(json.dumps({"status": "ACTUAL_HOSTED_SOURCE_QUALIFICATION_PASSED",
                      "qualification": str(output / "qualification.json"), "official_acceptance": False}))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["reconstruct", "configure", "check", "qualify"])
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--native-package", type=Path)
    parser.add_argument("--public-source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--receipt", type=Path)
    for flag in ("candidate", "project", "trusted", "driver-root", "toolchain", "evidence"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--contract-head")
    parser.add_argument("--label")
    args = parser.parse_args()
    # The proof adapter never retains the caller's metadata/download credentials.
    # None of their values is read, logged, forwarded or written to a file.
    os.environ.clear()
    os.environ.update(proof_env(args.toolchain))
    if args.mode == "reconstruct":
        need(all(getattr(args, x) is not None for x in ("native_package", "public_source", "output", "receipt")),
             "Reconstruct requires native/public sources, output and receipt")
        reconstruct(args)
        return 0
    need(all(getattr(args, x) is not None for x in ("candidate", "project", "trusted", "driver_root", "toolchain", "evidence", "contract_head")),
         "Configure/check/qualify requires all exact hosted paths and contract head")
    for name in ("package", "candidate", "project", "trusted", "driver_root", "toolchain", "evidence"):
        setattr(args, name, getattr(args, name).resolve())
    need(re.fullmatch(r"[0-9a-f]{40}", args.contract_head) is not None, "Invalid actual contract commit")
    if args.mode == "configure":
        configure(args)
    elif args.mode == "check":
        checked = context_check(args)
        need(args.receipt is not None, "Read-only check requires a fresh receipt path")
        save(args.receipt, {"kind": "ACTUAL_HOSTED_FINAL_READ_ONLY_PREFLIGHT", "exit_code": 0, **checked,
                            "compiler_executed": False, "official_acceptance": False})
        print(json.dumps({"status": "exact_context_passed", "candidate_sha256": EXPECTED, "compiler_executed": False}))
    else:
        need(args.label is not None, "Qualification requires a fresh label")
        return qualify(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
