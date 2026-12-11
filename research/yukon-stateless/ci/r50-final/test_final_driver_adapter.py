#!/usr/bin/env python3
"""Actual source/configuration preflight and bounded rejection tests; no Lean."""
from pathlib import Path
import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tarfile

PACKAGE = Path(__file__).resolve().parent
R = Path("/workspace/scratch/bb891aeb2cdd/proof-runtime-20261211")
N = Path("/tmp/yukon-r50-native-current-overlay")
spec = importlib.util.spec_from_file_location("hosted_final_adapter_test", PACKAGE / "final_driver_adapter.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
TEST = PACKAGE / "local-driver-preflight"
TEST.mkdir()
results = []


def reject(name, operation):
    try:
        operation()
    except (RuntimeError, AssertionError, KeyError, FileNotFoundError):
        results.append({"test": name, "result": "rejected"})
    else:
        raise AssertionError("Expected rejection: " + name)


def tar_bytes(name, data=b"x", kind=tarfile.REGTYPE):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as out:
        row = tarfile.TarInfo(name)
        row.type = kind
        if kind == tarfile.REGTYPE:
            row.size = len(data)
            out.addfile(row, io.BytesIO(data))
        else:
            row.linkname = "elsewhere"
            out.addfile(row)
    return buffer.getvalue()


row = {"path": "one.lean", "bytes": 1, "sha256": hashlib.sha256(b"x").hexdigest(),
       "git_blob": A.blob(b"x")}
assert A.archive_files(tar_bytes("one.lean"), [row], 1) == {"one.lean": b"x"}
results.append({"test": "exact regular member accepted", "result": "passed"})
for bad in ("../escape", "/absolute", "a/../b", "a//b", "a\\b", ""):
    reject("noncanonical path " + repr(bad), lambda bad=bad: A.safe_name(bad))
reject("symbolic link archive member", lambda: A.archive_files(tar_bytes("one.lean", kind=tarfile.SYMTYPE), [row], 1))
reject("hard link archive member", lambda: A.archive_files(tar_bytes("one.lean", kind=tarfile.LNKTYPE), [row], 1))
reject("foreign archive member", lambda: A.archive_files(tar_bytes("other.lean"), [row], 1))
reject("changed source member", lambda: A.archive_files(tar_bytes("one.lean", b"y"), [row], 1))
reject("changed source Git blob", lambda: A.archive_files(tar_bytes("one.lean"), [dict(row, git_blob="0"*40)], 1))
reject("member size exceeds bound", lambda: A.archive_files(tar_bytes("one.lean"), [row], 0))
reject("duplicate declared member", lambda: A.archive_files(tar_bytes("one.lean"), [row, row], 2))
reject("CPU0 unavailable", lambda: A.cpu_gate({1, 2}))
assert A.cpu_gate({0, 1}) == [0, 1]
environment = A.proof_env(R / "lean-4.33.1-linux", TEST)
assert set(environment) == {"PATH", "LANG", "LC_ALL", "LEAN_NUM_THREADS", "MIMALLOC_PURGE_DELAY", "GIT_OPTIONAL_LOCKS", "TMPDIR"}
assert not any("TOKEN" in key or "SECRET" in key or "AUTH" in key or key.startswith("GITHUB") for key in environment)
results.append({"test": "proof environment is explicit and excludes credential/runtime metadata", "result": "passed"})

candidate = PACKAGE / "local-source-preflight/submission"
manifest = A.check_candidate(PACKAGE, candidate)
project, runtime = TEST / "project", TEST / "runtime"
project.mkdir(); runtime.mkdir()
trusted = R / "trusted-4ec66126"
for name in ("lean-toolchain", "lake-manifest.json", "lakefile.lean", "ShrincsGolf.lean"):
    shutil.copy2(trusted / name, project / name)
shutil.copytree(trusted / "ShrincsGolf", project / "ShrincsGolf")
closure = json.loads((N / "CLOSURE-NATIVE.json").read_text())
assert len(closure["source_modules"]) == 978
for source in closure["source_modules"].values():
    destination = project / source["path"]
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(candidate / source["path"], destination)
    A.exact_file(destination, source)
# Only source/pin metadata is read through these dependency links.  There is
# deliberately no .lake/build cache, and the subprocess deny gate below blocks
# every compiler, linker or other unexpected command before it starts.
(project / ".lake").mkdir()
(project / ".lake/packages").symlink_to(trusted / ".lake/packages", target_is_directory=True)
for row in json.loads((PACKAGE / "FINAL-DRIVERS.json").read_text()):
    shutil.copy2(PACKAGE / row["path"], runtime / Path(row["path"]).name)
(runtime / "lean-4.33.1-linux").symlink_to(R / "lean-4.33.1-linux", target_is_directory=True)

original_popen = subprocess.Popen
commands = []


def restricted_popen(command, *args, **kwargs):
    need_git = (isinstance(command, (list, tuple)) and command[0] == "git" and
                any(value in command for value in ("rev-parse", "status", "ls-tree", "cat-file")))
    need_policy = (isinstance(command, (list, tuple)) and len(command) == 3 and
                   command[0] == "/usr/bin/python3" and
                   command[1] == str(trusted / "verifier/check_submission.py") and
                   command[2] == str(candidate))
    assert need_git or need_policy, "NO_COMPILER_PREFLIGHT rejected unexpected subprocess"
    commands.append(list(command))
    return original_popen(command, *args, **kwargs)


subprocess.Popen = restricted_popen
arguments = [str(PACKAGE / "final_driver_adapter.py"), "configure", "--package", str(PACKAGE),
             "--candidate", str(candidate), "--project", str(project), "--trusted", str(trusted),
             "--driver-root", str(runtime), "--toolchain", str(R / "lean-4.33.1-linux"),
             "--contract-head", A.PUBLIC, "--evidence", str(TEST / "evidence")]
sys.argv = arguments
try:
    assert A.main() == 0
finally:
    subprocess.Popen = original_popen
assert not (project / ".lake/build").exists()
assert A.check_candidate(PACKAGE, candidate) == manifest
configuration = TEST / "evidence/configuration/CONFIGURATION.json"
checked = json.loads(configuration.read_text())
assert checked["exit_code"] == 0 and checked["compiler_executed"] is False
assert checked["candidate_source_tree_sha256"] == A.EXPECTED
assert len(checked["new_sources"]) == 10
assert len(checked["toolchain_dependency_pins"]["actual_dependency_revisions"]) == 15
assert checked["contract_binding"]["requested_contract_commit"] == A.PUBLIC
results.append({"test": "actual 978-source hydrated shape configured to full exact ae01 without any compiler", "result": "passed"})
results.append({"test": "actual unchanged source policy, all15 actual dependency pins, five unchanged drivers and18-entry Git contract binding", "result": "passed"})
output = {"status": "PASS", "scope": "Source/configuration/pin/parser preflight only; compiler launches actively denied",
          "candidate_source_tree_sha256": A.EXPECTED, "adapter_sha256": A.sha(PACKAGE / "final_driver_adapter.py"),
          "tests": results, "actual_configuration": str(configuration), "configuration_sha256": A.sha(configuration),
          "actual_commands": commands, "compiler_invocations": 0,
          "local_preflight_contract": A.PUBLIC,
          "host_requested_contract_requires_actual_host_binding": "41ca6b6c3d415ea5b0849ecc56e4e9dce9b48b84",
          "qualification_created": False, "official_acceptance": False}
A.save(PACKAGE / "review/adapter-preflight.json", output)
print(json.dumps({"status": "PASS", "bounded_tests": len(results), "actual_source_policy": True,
                  "compiler_invocations": 0, "adapter_sha256": output["adapter_sha256"]}))
