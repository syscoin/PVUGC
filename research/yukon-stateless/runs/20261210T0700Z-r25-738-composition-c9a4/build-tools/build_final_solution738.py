#!/usr/bin/env python3
"""Compile the frozen Solution directly after its real Lake dependencies pass.

The trusted lakefile has no Solution library. This runner never adds one and
never manufactures a Lake trace. --preflight reads sources only and starts no
Lean or Lake process. Normal execution requires sole inherited build ownership,
records the successful dependency build, then invokes the pinned direct Lean
compiler in the clean Lake environment.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CHECKOUT = ROOT / "checkout"
PACKAGE = ROOT / "retarget738/submission"
MANIFEST = PACKAGE.parent / "all-source-hashes.json"
PIN = "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2"
TREE = "91796ded4b7c74e4ec844a21978e257e47809cdb6a2a51aef667bf223b5eb44c"
BIN = HERE / "lean-4.33.1-linux/bin"
SOURCE = CHECKOUT / "Solution.lean"
OUTPUT = CHECKOUT / ".lake/build/lib/lean/Solution.olean"
LOG = HERE / "final-solution738-build.log"
RECEIPT = HERE / "final-solution738-build.json"
DEPENDENCIES = HERE / "final-dependencies738-success.json"
BUILD_STATUS = HERE / "reuse-replay-status.json"
BUILD_LOG = HERE / "reuse-replay-build.log"
ENDPOINTS = (
    "ShrincsGolfCandidate.Match.SkelSolution",
    "ShrincsGolfCandidate.Match.Machine.USearch",
)

if not __debug__:
    raise RuntimeError("Run with Python assertions enabled, without -O")


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n")
    temporary.replace(path)


def snapshot():
    """Validate selected source bytes and every tracked non-submission file."""
    expected = json.loads(MANIFEST.read_text())
    actual_names = set()
    hashes = {}
    for path in sorted(PACKAGE.rglob("*")):
        assert not path.is_symlink(), ("unexpected candidate symlink", str(path))
        if path.is_file():
            name = path.relative_to(PACKAGE).as_posix()
            actual_names.add(name)
            data = path.read_bytes()
            hashes[name] = sha(data)
            assert hashes[name] == expected.get(name), ("candidate mismatch", name)
            assert (CHECKOUT / name).read_bytes() == data, ("overlay mismatch", name)
    assert actual_names == set(expected), "candidate file set changed"
    fingerprint = sha("".join(name + "\0" + hashes[name] + "\n"
                               for name in sorted(hashes)).encode())
    assert fingerprint == TREE, "candidate source tree changed"
    claim = json.loads((PACKAGE / "claim.json").read_text())
    assert (claim["S"], claim["A"], claim["C"]) == (2760, 23356, 552000), "claim changed"
    head = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                   cwd=CHECKOUT, text=True).strip()
    assert head == PIN, ("trusted checkout HEAD changed", head)
    tracked = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", PIN],
                                      cwd=CHECKOUT).split(b"\0")
    names = sorted(name.decode() for name in tracked if name and
                   not name.startswith(b"submission/"))
    changed = subprocess.run(["git", "diff", "--no-ext-diff", "--quiet", PIN,
                              "--", *names], cwd=CHECKOUT, check=False)
    assert changed.returncode == 0, "tracked trusted project files changed"
    trusted = {}
    for name in names:
        path = CHECKOUT / name
        assert path.is_file() and not path.is_symlink(), name
        trusted[name] = sha(path.read_bytes())
    return {"candidate_source_tree_sha256": fingerprint,
            "source_sha256": hashes["Solution.lean"],
            "candidate_source_files": len(hashes),
            "trusted_checkout_commit": PIN,
            "trusted_files_sha256": trusted}


def dependency_evidence(before):
    """Preserve an actual successful endpoint build and its exact log bytes."""
    raw_status = BUILD_STATUS.read_bytes()
    status = json.loads(raw_status)
    assert status.get("completed") is True, "dependency build is still incomplete"
    assert type(status.get("exit_code")) is int and status["exit_code"] == 0, (
        "dependency build did not succeed", status.get("exit_code"))
    assert not status.get("stop_reason"), "dependency build was interrupted"
    command = status["command"]
    assert command[0] == str(BIN / "lake") and command[1] == "build", command
    for module in ENDPOINTS:
        assert "+" + module in command, ("endpoint was not requested", module)
    artifacts = {}
    for module in ENDPOINTS:
        relative = Path(*module.split("."))
        for extension in (".olean", ".ilean", ".trace"):
            path = OUTPUT.parent / relative.with_suffix(extension)
            assert path.is_file() and not path.is_symlink(), ("missing dependency artifact", str(path))
            artifacts[str(path.relative_to(CHECKOUT))] = sha(path.read_bytes())
    raw_log = BUILD_LOG.read_bytes()
    offset = status["log_offset_bytes"]
    assert type(offset) is int and 0 <= offset <= len(raw_log)
    result = {"status": "passed", "recorded_utc": utc(), "official_acceptance": False,
              "candidate_source_tree_sha256": before["candidate_source_tree_sha256"],
              "candidate_source_files": before["candidate_source_files"],
              "trusted_checkout_commit": PIN,
              "source_snapshot_validated": True,
              "endpoint_modules": list(ENDPOINTS),
              "dependency_artifacts_sha256": artifacts,
              "original_status": status,
              "original_status_sha256": sha(raw_status),
              "log": str(BUILD_LOG), "log_sha256": sha(raw_log),
              "successful_run_log_offset_bytes": offset,
              "successful_run_log_sha256": sha(raw_log[offset:])}
    save(DEPENDENCIES, result)
    return sha(DEPENDENCIES.read_bytes())


def inherited_lock(lock, child):
    try:
        expected = os.fstat(lock.fileno())
        actual = (Path("/proc") / str(child.pid) / "fd" / str(lock.fileno())).stat()
        return {"descriptor": lock.fileno(),
                "verified_in_lake_child": (actual.st_dev, actual.st_ino) ==
                                          (expected.st_dev, expected.st_ino)}
    except OSError as exc:
        return {"descriptor": lock.fileno(), "verified_in_lake_child": False,
                "error": type(exc).__name__}


def stop(child):
    for sig, timeout in ((signal.SIGINT, 5), (signal.SIGTERM, 2)):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
        try:
            child.wait(timeout=timeout)
            break
        except subprocess.TimeoutExpired:
            pass
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--memory", type=int, default=6500)
    parser.add_argument("--memory-floor-mib", type=int, default=1536)
    args = parser.parse_args()
    if args.memory < 1 or args.memory_floor_mib < 1536:
        parser.error("memory must be positive and memory floor must be at least 1536 MiB")
    before = snapshot()
    if args.preflight:
        print(json.dumps({"status": "prepared_only", "compiler_started": False,
                          "candidate_source_tree_sha256": TREE,
                          "candidate_source_files": before["candidate_source_files"],
                          "trusted_files_checked": len(before["trusted_files_sha256"]),
                          "source_sha256": before["source_sha256"],
                          "solution_target_or_trace_required": False}, indent=2))
        return 0
    lock = (HERE / "shared-build.lock").open("a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(json.dumps({"compiler_started": False,
                          "reason": "another live build holds the inherited lock"}))
        return 75
    dependency_hash = dependency_evidence(before)
    env = dict(os.environ)
    for name in ("LEAN_PATH", "LEAN_SRC_PATH"):
        env.pop(name, None)
    env["PATH"] = str(BIN) + os.pathsep + env.get("PATH", "")
    env["LEAN_NUM_THREADS"] = "1"
    command = [str(BIN / "lake"), "env", str(BIN / "lean"), "-j1", "-M",
               str(args.memory), "-DautoImplicit=false", "--profile", "-R",
               str(CHECKOUT), "-o", str(OUTPUT), str(SOURCE)]
    record = {"status": "running", "exit_code": None, "official_acceptance": False,
              "source": str(SOURCE), "source_sha256": before["source_sha256"],
              "candidate_source_tree_sha256": TREE,
              "candidate_source_files": before["candidate_source_files"],
              "trusted_checkout_commit": PIN,
              "trusted_files_sha256": before["trusted_files_sha256"],
              "source_unchanged": False, "candidate_tree_unchanged": False,
              "trusted_files_unchanged": False,
              "dependency_build_receipt": str(DEPENDENCIES),
              "dependency_build_receipt_sha256": dependency_hash,
              "command": command, "cwd": str(CHECKOUT),
              "output": str(OUTPUT), "log": str(LOG), "started_utc": utc(),
              "memory_floor_mib": args.memory_floor_mib,
              "lean_memory_limit_mib": args.memory,
              "lake_solution_target_required": False,
              "lake_solution_trace_created": False}
    save(RECEIPT, record)
    started = time.monotonic()
    code = 130
    child = None
    try:
        with LOG.open("w") as output:
            child = subprocess.Popen(command, cwd=CHECKOUT, env=env, stdout=output,
                                     stderr=subprocess.STDOUT, start_new_session=True,
                                     pass_fds=(lock.fileno(),))
            record["pid"] = child.pid
            record["inherited_build_lock"] = inherited_lock(lock, child)
            save(RECEIPT, record)
            next_report = 0
            while child.poll() is None:
                available = next(int(line.split()[1]) // 1024
                                 for line in Path("/proc/meminfo").read_text().splitlines()
                                 if line.startswith("MemAvailable:"))
                record["minimum_available_memory_mib"] = min(
                    available, record.get("minimum_available_memory_mib", available))
                if available < args.memory_floor_mib:
                    record.update(stop_reason="available_memory_below_floor",
                                  stopped_available_memory_mib=available)
                    stop(child)
                    break
                if time.monotonic() >= next_report:
                    record["updated_utc"] = utc()
                    save(RECEIPT, record)
                    print(json.dumps({"status": "running",
                                      "elapsed_seconds": round(time.monotonic() - started, 1),
                                      "available_memory_mib": available}), flush=True)
                    next_report = time.monotonic() + 20
                time.sleep(0.5)
            if "stop_reason" not in record:
                code = child.returncode
    except KeyboardInterrupt:
        record["stop_reason"] = "operator_interrupt"
        if child is not None:
            stop(child)
    finally:
        record.update(exit_code=code, finished_utc=utc(),
                      elapsed_seconds=round(time.monotonic() - started, 3),
                      child_peak_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                      log_sha256=sha(LOG.read_bytes()))
    try:
        after = snapshot()
        record["source_unchanged"] = after["source_sha256"] == before["source_sha256"]
        record["candidate_tree_unchanged"] = after["candidate_source_tree_sha256"] == TREE
        record["trusted_files_unchanged"] = after["trusted_files_sha256"] == before["trusted_files_sha256"]
        assert code == 0 and not record.get("stop_reason"), ("Lean did not pass", code)
        assert all(record[k] is True for k in ("source_unchanged", "candidate_tree_unchanged", "trusted_files_unchanged"))
        assert OUTPUT.is_file() and not OUTPUT.is_symlink(), "missing Solution artifact"
        record["output_sha256"] = sha(OUTPUT.read_bytes())
        record["status"] = "passed"
    except (AssertionError, OSError, ValueError) as exc:
        record.update(status="failed", failure=str(exc))
    save(RECEIPT, record)
    print(json.dumps({key: record.get(key) for key in (
        "status", "exit_code", "elapsed_seconds", "source_sha256", "output_sha256",
        "candidate_source_tree_sha256", "source_unchanged", "candidate_tree_unchanged",
        "trusted_files_unchanged", "failure", "stop_reason")}, indent=2), flush=True)
    return 0 if record["status"] == "passed" else (code or 1)


if __name__ == "__main__":
    raise SystemExit(main())
