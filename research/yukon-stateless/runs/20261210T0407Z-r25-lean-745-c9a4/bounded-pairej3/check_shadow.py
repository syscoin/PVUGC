#!/usr/bin/env python3
"""Preflight or kernel-check only the isolated bounded PairEJ3 proposal.

Default: source-only preflight.  --execute is for the toolchain owner after the
active shared build releases its inherited lock.  No candidate or shared cache
file is changed; all output lives beside this harness.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parents[1]
CHECKOUT = BASE / "checkout"
BIN = BASE / "toolchain/lean-4.33.1-linux/bin"
LOCK = BASE / "toolchain/shared-build.lock"
ARTIFACTS = ROOT / "artifacts"
PLAN = ROOT / "prepared.json"
RECEIPT = ROOT / "shadow-build.json"


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save(path, value):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)


def available():
    return next(int(x.split()[1]) // 1024 for x in Path("/proc/meminfo").read_text().splitlines()
                if x.startswith("MemAvailable:"))


def inherited(lock, child):
    try:
        a = os.fstat(lock.fileno())
        b = (Path("/proc") / str(child.pid) / "fd" / str(lock.fileno())).stat()
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    except OSError:
        return False


def stop(child):
    if child.poll() is not None:
        return
    for sig, timeout in ((signal.SIGINT, 5), (signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
        try:
            child.wait(timeout=timeout)
            break
        except subprocess.TimeoutExpired:
            pass
    child.wait()


def preflight():
    plan = json.loads(PLAN.read_text())
    assert sha(plan["original_path"]) == plan["original_sha256"], "selected original changed"
    for rel, expected in plan["sources"].items():
        source = ROOT / rel
        assert sha(source) == expected, ("proposal changed without refreshing manifest", rel)
        assert not re.search(r"\b(sorry|admit|native_decide|axiom)\b|skipKernelTC", source.read_text()), rel
    assert (BIN / "lean").is_file()
    assert (CHECKOUT / ".lake/build/lib/lean/ShrincsGolfCandidate/S2795/PairEF.olean").is_file()
    return plan


def paths():
    # Keep the shared build cache and ordinary dependency caches; no older proof overlays.
    return [ARTIFACTS, CHECKOUT / ".lake/build/lib/lean"] + sorted(
        x for x in (CHECKOUT / ".lake/packages").glob("*/.lake/build/lib/lean") if x.is_dir())


def imports(source, search):
    result = {}
    for name in re.findall(r"^import\s+([A-Za-z0-9_.]+)", source.read_text(), re.M):
        rel = Path(*name.split(".")).with_suffix(".olean")
        candidates = [p / rel for p in search]
        obj = next((p for p in candidates if p.is_file()), None)
        assert obj is not None, ("missing checked import", name)
        result[name] = {"path": str(obj), "sha256": sha(obj)}
    return result


def axiom_reports(text, plan):
    pattern = re.compile(r"^'([^']+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s*$", re.M)
    required = set(plan["required_audit_declarations"])
    allowed = set(plan["allowed_axioms"])
    found = {}
    for name, raw in pattern.findall(text):
        assert name in required and name not in found, ("unexpected/duplicate audit", name)
        deps = [x.strip() for x in raw.split(",") if x.strip()]
        assert set(deps) <= allowed, ("forbidden axiom", name, deps)
        found[name] = deps
    assert set(found) == required, ("missing axiom audit", sorted(required-set(found)))
    return found


def run_module(name, args, plan, lock, env, search):
    source = ROOT / Path(*name.split(".")).with_suffix(".lean")
    out = ARTIFACTS / source.relative_to(ROOT).with_suffix(".olean")
    ilean = out.with_suffix(".ilean")
    out.parent.mkdir(parents=True, exist_ok=True)
    assert not out.is_symlink() and not ilean.is_symlink(), "refusing to overwrite shared artifact links"
    log = source.with_suffix(".check.log")
    receipt = source.with_suffix(".check.json")
    dependency_inputs = imports(source, search)
    inputs = {"source_sha256": sha(source), "lean_sha256": sha(BIN / "lean"),
              "direct_import_artifacts": dependency_inputs}
    if receipt.exists() and out.exists() and not args.force:
        old = json.loads(receipt.read_text())
        if (old.get("status") == "passed" and old.get("inputs") == inputs
                and old.get("output_sha256") == sha(out)
                and old.get("log_sha256") == sha(log)):
            return {"module": name, "status": "reused_checked", "receipt": str(receipt),
                    "receipt_sha256": sha(receipt)}
    cmd = [str(BIN / "lean"), "-j1", "-M"+str(args.memory), "-DautoImplicit=false",
           "--profile", "-Dtrace.Elab.command=true", "-R", str(ROOT),
           "-o", str(out), "-i", str(ilean), str(source)]
    record = {"module": name, "source": str(source), "inputs": inputs,
              "status": "running", "exit_code": None, "started_utc": utc(),
              "command": cmd, "cwd": str(CHECKOUT), "log": str(log),
              "output": str(out), "memory_floor_mib": args.minimum_available_mib,
              "selected_original_sha256": plan["original_sha256"],
              "selected_candidate_mutated": False}
    save(receipt, record)
    child = None
    start = time.monotonic()
    reason = None
    minimum = available()
    peak = 0
    try:
        assert minimum >= args.minimum_available_mib, "insufficient available memory before start"
        with log.open("w") as stream:
            child = subprocess.Popen(cmd, cwd=CHECKOUT, env=env, stdout=stream,
                                     stderr=subprocess.STDOUT, start_new_session=True,
                                     pass_fds=(lock.fileno(),))
            record.update({"pid": child.pid, "inherited_build_lock": {
                "descriptor": lock.fileno(), "verified_in_lean_child": inherited(lock, child)}})
            save(receipt, record)
            last_report = time.monotonic()
            while child.poll() is None:
                avail = available()
                minimum = min(minimum, avail)
                try:
                    st = Path(f"/proc/{child.pid}/status").read_text()
                    peak = max(peak, max(int(m) for m in re.findall(r"^Vm(?:RSS|HWM):\s+(\d+) kB$", st, re.M)))
                except (OSError, ValueError):
                    pass
                if avail < args.minimum_available_mib:
                    reason = "available_memory_below_floor"
                    stop(child)
                    break
                if time.monotonic() - last_report >= 20:
                    print(json.dumps({"module": name, "elapsed_seconds": round(time.monotonic()-start,1),
                                      "peak_rss_kib": peak, "available_memory_mib": avail}), flush=True)
                    last_report = time.monotonic()
                time.sleep(0.5)
            code = child.wait()
        unchanged = sha(source) == inputs["source_sha256"]
        original_unchanged = sha(plan["original_path"]) == plan["original_sha256"]
        deps_unchanged = imports(source, search) == dependency_inputs
        success = code == 0 and reason is None and unchanged and original_unchanged and deps_unchanged and out.exists()
        record.update({"status": "passed" if success else "failed", "exit_code": code,
                       "finished_utc": utc(), "elapsed_seconds": round(time.monotonic()-start,3),
                       "source_unchanged": unchanged, "selected_original_unchanged": original_unchanged,
                       "direct_import_artifacts_unchanged": deps_unchanged,
                       "minimum_available_memory_mib": minimum, "peak_rss_kib": peak,
                       "stop_reason": reason, "log_sha256": sha(log)})
        if out.exists(): record["output_sha256"] = sha(out)
        if success and name == "Audit":
            record["axioms"] = axiom_reports(log.read_text(), plan)
        save(receipt, record)
        if not success:
            raise RuntimeError((name, record["status"], code, reason))
        return {"module": name, "status": "passed", "receipt": str(receipt),
                "receipt_sha256": sha(receipt)}
    except BaseException as error:
        if child is not None:
            stop(child)
        record.update({"status": "failed", "finished_utc": utc(),
                       "error": f"{type(error).__name__}: {error}",
                       "minimum_available_memory_mib": minimum, "peak_rss_kib": peak})
        if child is not None: record["exit_code"] = child.returncode
        if log.exists(): record["log_sha256"] = sha(log)
        save(receipt, record)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--only", choices=json.loads(PLAN.read_text())["modules"])
    parser.add_argument("--memory", type=int, default=6500)
    parser.add_argument("--minimum-available-mib", type=int, default=1536)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    assert args.minimum_available_mib >= 1536, "do not lower the shared guard"
    plan = preflight()
    modules = [args.only] if args.only else plan["modules"]
    if not args.execute:
        print(json.dumps({"status": "prepared_only", "compiler_executed": False,
                          "sources": len(plan["sources"]), "modules": modules,
                          "selected_original_sha256": plan["original_sha256"]}, indent=2))
        return 0
    run = {"status": "running", "started_utc": utc(), "plan_sha256": sha(PLAN),
           "runner_sha256": sha(__file__), "results": [], "selected_candidate_mutated": False}
    with LOCK.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"status": "blocked_by_active_build", "compiler_executed": False,
                              "lock": str(LOCK)}), flush=True)
            return 75
        env = dict(os.environ)
        env["PATH"] = str(BIN) + os.pathsep + env.get("PATH", "")
        env["LEAN_NUM_THREADS"] = "1"
        env["MIMALLOC_PURGE_DELAY"] = "0"
        env["MIMALLOC_SHOW_STATS"] = "1"
        search = paths()
        env["LEAN_PATH"] = os.pathsep.join(map(str, search))
        save(RECEIPT, run)
        try:
            for name in modules:
                result = run_module(name, args, plan, lock, env, search)
                run["results"].append(result)
                save(RECEIPT, run)
            preflight()
            run.update({"status": "passed", "finished_utc": utc(),
                        "full_proposal_and_audit": args.only is None})
            save(RECEIPT, run)
        except BaseException as error:
            run.update({"status": "failed", "finished_utc": utc(),
                        "error": f"{type(error).__name__}: {error}"})
            save(RECEIPT, run)
            raise
    print(json.dumps(run, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
