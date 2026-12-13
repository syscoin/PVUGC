#!/usr/bin/env python3
"""Audit exact final exports after a recorded direct compilation of Solution.

--preflight checks only prepared source/configuration hashes and starts no Lean
or Lake process. The normal mode runs a diagnostic, never a dependency build.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CHECKOUT = ROOT / "checkout"
PACKAGE = ROOT / "retarget738/submission"
SOURCE = HERE / "Retarget738FinalAxioms.lean"
PINS = HERE / "Retarget738FinalAxioms.prepared.json"
BIN = ROOT / "toolchain/lean-4.33.1-linux/bin"
LIB = CHECKOUT / ".lake/build/lib/lean"
LOG = SOURCE.with_suffix(".build.log")
RECEIPT = SOURCE.with_suffix(".build.json")
BUILD_LOCK = ROOT / "toolchain/shared-build.lock"

if not __debug__:
    raise RuntimeError("Run this checker with Python assertions enabled, without -O")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save_record(record):
    temporary = RECEIPT.with_suffix(RECEIPT.suffix + ".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n")
    temporary.replace(RECEIPT)


def available_memory_mib():
    return next(int(line.split()[1]) // 1024
                for line in Path("/proc/meminfo").read_text().splitlines()
                if line.startswith("MemAvailable:"))


def inherited_lock(lock, child):
    try:
        expected = os.fstat(lock.fileno())
        actual = (Path("/proc") / str(child.pid) / "fd" / str(lock.fileno())).stat()
        return {"descriptor": lock.fileno(),
                "verified_in_lean_child": (actual.st_dev, actual.st_ino) ==
                                          (expected.st_dev, expected.st_ino)}
    except OSError as error:
        return {"descriptor": lock.fileno(), "verified_in_lean_child": False,
                "error": type(error).__name__}


def stop(child):
    """Stop only this audit's new process group, including its descendants."""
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


def preflight(check_overlay=True):
    pins = json.loads(PINS.read_text())
    for relative, expected in pins["prepared_files_sha256"].items():
        assert sha((ROOT / relative).read_bytes()) == expected, relative
    hashes = {}
    for path in sorted(PACKAGE.rglob("*")):
        assert not path.is_symlink() and (path.is_file() or path.is_dir()), path
        if path.is_file():
            name = path.relative_to(PACKAGE).as_posix()
            data = path.read_bytes()
            if check_overlay:
                assert (CHECKOUT / name).read_bytes() == data, ("overlay mismatch", name)
            hashes[name] = sha(data)
    fingerprint = sha("".join(n + "\0" + hashes[n] + "\n" for n in sorted(hashes)).encode())
    assert fingerprint == pins["candidate_source_tree_sha256"], "candidate changed"
    for relative, expected in pins["trusted_files_sha256"].items():
        assert sha((CHECKOUT / relative).read_bytes()) == expected, relative
    config = json.loads((CHECKOUT / "verifier/comparator.json").read_text())
    names = config["definition_names"] + config["theorem_names"]
    assert names == pins["required_exports"]
    assert set(config["permitted_axioms"]) == set(pins["permitted_axioms"])
    printed = re.findall(r"^#print axioms (\S+)$", SOURCE.read_text(), re.M)
    assert printed == names, "audit must cover each trusted export exactly once"
    return pins, fingerprint


def read_axioms(log, required, allowed):
    pattern = re.compile(
        r"^'([^']+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s*$",
        re.M,
    )
    found = {}
    for name, raw in pattern.findall(log):
        assert name in required, ("unexpected axiom report", name)
        assert name not in found, ("duplicate axiom report", name)
        dependencies = [x.strip() for x in raw.split(",") if x.strip()]
        unexpected = sorted(set(dependencies) - set(allowed))
        assert not unexpected, ("forbidden axiom", name, unexpected)
        found[name] = dependencies
    assert set(found) == set(required), ("missing export reports", sorted(set(required) - set(found)))
    return found


def solution_build(receipt_path, pins, fingerprint):
    raw = receipt_path.read_bytes()
    build = json.loads(raw)
    assert build["status"] == "passed", "Solution build receipt is not a completed pass"
    assert type(build["exit_code"]) is int and build["exit_code"] == 0, "Solution compilation did not succeed"
    assert build["source_unchanged"] is True, "Solution source changed during compilation"
    assert build["candidate_tree_unchanged"] is True, "Candidate source tree changed during compilation"
    assert build["trusted_files_unchanged"] is True, "Trusted files changed during compilation"
    assert Path(build["source"]).resolve() == (CHECKOUT / "Solution.lean").resolve(), "wrong compiled Solution source"
    assert build["source_sha256"] == pins["solution_source_sha256"], "wrong compiled Solution source hash"
    assert build["candidate_source_tree_sha256"] == fingerprint, "wrong compiled candidate tree"
    assert Path(build["cwd"]).resolve() == CHECKOUT.resolve(), "wrong Solution build working directory"
    artifact = Path(build["output"]).resolve()
    assert artifact == (LIB / "Solution.olean").resolve(), "unexpected Solution artifact path"
    assert artifact.is_file() and not artifact.is_symlink(), "Solution.olean is missing or not a regular artifact"
    artifact_hash = sha(artifact.read_bytes())
    assert build["output_sha256"] == artifact_hash, "Solution artifact differs from its build receipt"
    assert str(BIN / "lean") in build["command"], "receipt does not record pinned direct Lean compilation"
    build_log = Path(build["log"]).resolve()
    assert build_log.is_file(), "Solution build log is missing"
    log_hash = sha(build_log.read_bytes())
    if "log_sha256" in build:
        assert log_hash == build["log_sha256"], "Solution build log mismatch"
    dependency_receipt_hash = build["dependency_build_receipt_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", dependency_receipt_hash), "missing dependency build receipt hash"
    return {"receipt": str(receipt_path), "receipt_sha256": sha(raw),
            "artifact": str(artifact), "artifact_sha256": artifact_hash,
            "log": str(build_log), "log_sha256": log_hash,
            "dependency_build_receipt_sha256": dependency_receipt_hash}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--source-only-preflight", action="store_true",
                        help="Check the separate draft and trusted pins before overlay adoption; no compiler")
    parser.add_argument("--memory", type=int, default=6500)
    parser.add_argument("--memory-floor-mib", type=int, default=1536)
    parser.add_argument("--solution-build-receipt", type=Path,
                        help="Genuine successful direct-compile receipt with source, tree, artifact and log hashes")
    args = parser.parse_args()
    if args.memory < 1 or args.memory_floor_mib < 1536:
        parser.error("memory must be positive and memory floor must be at least 1536 MiB")
    pins, fingerprint = preflight(check_overlay=not args.source_only_preflight)
    if args.preflight or args.source_only_preflight:
        print(json.dumps({"status": "prepared_only", "audit_executed": False,
                          "source_tree_sha256": fingerprint,
                          "shared_overlay_checked": not args.source_only_preflight,
                          "solution_olean_present": (LIB / "Solution.olean").is_file(),
                          "lake_trace_required": False,
                          "shared_build_lock": str(BUILD_LOCK),
                          "memory_floor_mib": args.memory_floor_mib,
                          "required_exports": pins["required_exports"]}, indent=2))
        return 0
    if args.solution_build_receipt is None:
        parser.error("--solution-build-receipt is required unless --preflight is selected")
    lock = BUILD_LOCK.open("a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(json.dumps({"audit_executed": False, "compiler_started": False,
                          "reason": "another live build holds the inherited lock"}), flush=True)
        return 75
    initial_available = available_memory_mib()
    if initial_available < args.memory_floor_mib:
        print(json.dumps({"audit_executed": False, "compiler_started": False,
                          "reason": "available_memory_below_floor_before_start",
                          "available_memory_mib": initial_available}), flush=True)
        return 75
    build_receipt = args.solution_build_receipt.resolve()
    solution_evidence = solution_build(build_receipt, pins, fingerprint)
    env = dict(os.environ)
    for variable in ("LEAN_PATH", "LEAN_SRC_PATH"):
        env.pop(variable, None)
    env["PATH"] = str(BIN) + os.pathsep + env.get("PATH", "")
    env["LEAN_NUM_THREADS"] = "1"
    raw_path = subprocess.check_output(
        [str(BIN / "lake"), "env", "printenv", "LEAN_PATH"],
        cwd=CHECKOUT, env=env, text=True, pass_fds=(lock.fileno(),),
    ).strip()
    search_path = [LIB]
    for item in raw_path.split(os.pathsep):
        if item:
            path = Path(item)
            path = path.resolve() if path.is_absolute() else (CHECKOUT / path).resolve()
            if path not in search_path:
                search_path.append(path)
    env["LEAN_PATH"] = os.pathsep.join(map(str, search_path))
    command = [str(BIN / "lean"), "-j1", "-M", str(args.memory),
               "-DautoImplicit=false", "--profile", "-R", str(HERE),
               "-o", str(SOURCE.with_suffix(".olean")), str(SOURCE)]
    record = {"status": "running", "audit_passed": False, "official_acceptance": False,
              "source": str(SOURCE), "source_sha256": sha(SOURCE.read_bytes()),
              "candidate_source_tree_sha256": fingerprint,
              "prepared_manifest_sha256": sha(PINS.read_bytes()),
              "solution_build_evidence": solution_evidence,
              "lake_trace_required": False,
              "required_exports": pins["required_exports"],
              "permitted_axioms": pins["permitted_axioms"],
              "command": command, "lean_path": list(map(str, search_path)),
              "started_utc": utc(), "audit_executed": False,
              "exit_code": None, "log": str(LOG),
              "shared_build_lock": str(BUILD_LOCK),
              "memory_floor_mib": args.memory_floor_mib,
              "lean_memory_limit_mib": args.memory,
              "minimum_available_memory_mib": initial_available,
              "precondition": "Toolchain owner must first complete the exact direct pinned-Lean Solution compilation after its dependency endpoints; this diagnostic does not build dependencies."}
    save_record(record)
    started = time.monotonic()
    exit_code = 130
    process = None
    try:
        with LOG.open("w") as output:
            process = subprocess.Popen(command, cwd=CHECKOUT, env=env,
                                       stdout=output, stderr=subprocess.STDOUT,
                                       start_new_session=True, pass_fds=(lock.fileno(),))
            record.update(pid=process.pid, audit_executed=True,
                          inherited_build_lock=inherited_lock(lock, process))
            save_record(record)
            next_report = 0
            while process.poll() is None:
                available = available_memory_mib()
                record["minimum_available_memory_mib"] = min(
                    available, record["minimum_available_memory_mib"])
                if available < args.memory_floor_mib:
                    record.update(stop_reason="available_memory_below_floor",
                                  stopped_available_memory_mib=available)
                    stop(process)
                    break
                if time.monotonic() >= next_report:
                    record["updated_utc"] = utc()
                    save_record(record)
                    print(json.dumps({"status": "running", "pid": process.pid,
                                      "elapsed_seconds": round(time.monotonic() - started, 1),
                                      "available_memory_mib": available}), flush=True)
                    next_report = time.monotonic() + 20
                time.sleep(0.5)
            if "stop_reason" not in record:
                exit_code = process.returncode
    except KeyboardInterrupt:
        record["stop_reason"] = "operator_interrupt"
        if process is not None:
            stop(process)
    except (OSError, ValueError, StopIteration) as error:
        record.update(stop_reason="audit_runner_error", runner_error=str(error))
        if process is not None:
            stop(process)
    finally:
        record.update(exit_code=exit_code, elapsed_seconds=round(time.monotonic() - started, 3),
                      finished_utc=utc(),
                      child_peak_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                      log_sha256=sha(LOG.read_bytes()) if LOG.is_file() else None)
    try:
        assert exit_code == 0 and not record.get("stop_reason"), ("Lean did not pass", exit_code)
        assert preflight()[1] == fingerprint, "source/configuration changed during audit"
        assert solution_build(build_receipt, pins, fingerprint) == solution_evidence, "Solution build evidence changed during audit"
        record["exports_axioms"] = read_axioms(LOG.read_text(), pins["required_exports"], pins["permitted_axioms"])
        record.update(status="passed", audit_passed=True, source_unchanged=True)
    except (AssertionError, OSError, ValueError) as error:
        record.update(status="failed", failure=str(error))
    save_record(record)
    print(json.dumps(record, indent=2))
    return 0 if record["audit_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
