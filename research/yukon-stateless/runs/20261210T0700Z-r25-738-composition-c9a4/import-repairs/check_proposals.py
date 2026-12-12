#!/usr/bin/env python3
"""Check only isolated import-header proposals; never write selected sources/cache."""
from pathlib import Path
import datetime
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CHECKOUT = ROOT / "checkout"
LEAN = ROOT / "toolchain/lean-4.33.1-linux/bin/lean"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def memory():
    return next(int(x.split()[1]) // 1024 for x in Path("/proc/meminfo").read_text().splitlines()
                if x.startswith("MemAvailable:"))


def stop(child):
    for sig, wait in [(signal.SIGINT, 5), (signal.SIGTERM, 2), (signal.SIGKILL, 2)]:
        if child.poll() is not None:
            return
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            return
        try:
            child.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            continue


plan = json.loads((HERE / "manifest.json").read_text())
search = [CHECKOUT / ".lake/build/lib/lean"] + sorted(
    p for p in (CHECKOUT / ".lake/packages").glob("*/.lake/build/lib/lean") if p.is_dir())
env = dict(os.environ)
env.update(LEAN_PATH=os.pathsep.join(map(str, search)), LEAN_NUM_THREADS="1", MIMALLOC_PURGE_DELAY="0")
report = {"started_utc": utc(), "status": "running", "selected_sources_modified": False,
          "plan_sha256": sha(HERE / "manifest.json"), "runner_sha256": sha(Path(__file__)),
          "compiler_sha256": sha(LEAN), "results": []}
with (ROOT / "toolchain/shared-build.lock").open("a+") as lock:
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another compiler owns the shared lock; no check started")
    save(HERE / "build.json", report)
    for entry in plan["files"]:
        rel = Path(entry["path"])
        source = HERE / rel
        original = CHECKOUT / rel
        assert sha(source) == entry["proposed_sha256"]
        assert sha(original) == entry["original_sha256"]
        assert source.read_bytes() == b"import Mathlib.Data.List.GetD\n" + original.read_bytes()
        output = HERE / "artifacts" / rel.with_suffix(".olean")
        output.parent.mkdir(parents=True, exist_ok=True)
        assert not output.is_symlink() and not output.with_suffix(".ilean").is_symlink()
        direct = {}
        for name in re.findall(r"^import\s+([A-Za-z0-9_.]+)", source.read_text(), re.M):
            mod = Path(*name.split(".")).with_suffix(".olean")
            obj = next(p / mod for p in search if (p / mod).is_file())
            direct[name] = {"path": str(obj), "sha256": sha(obj)}
        log = source.with_suffix(".check.log")
        receipt = source.with_suffix(".check.json")
        if receipt.is_file() and output.is_file():
            old = json.loads(receipt.read_text())
            if (old.get("status") == "passed" and old.get("exit_code") == 0 and
                    old.get("source_sha256") == sha(source) and
                    old.get("original_source_sha256") == sha(original) and
                    old.get("direct_imports") == direct and
                    old.get("output_sha256") == sha(output) and
                    log.is_file() and old.get("log_sha256") == sha(log)):
                report["results"].append({"source": entry["path"], "status": "passed",
                    "reused_checked": True, "receipt": str(receipt), "receipt_sha256": sha(receipt)})
                save(HERE / "build.json", report)
                continue
        command = [str(LEAN), "-j1", "-M6500", "-DautoImplicit=false", "--profile",
                   "-R", str(HERE), "-o", str(output), "-i", str(output.with_suffix(".ilean")), str(source)]
        record = {"status": "running", "started_utc": utc(), "source": str(source),
                  "source_sha256": sha(source), "original_source_sha256": sha(original),
                  "direct_imports": direct, "command": command, "cwd": str(CHECKOUT),
                  "output": str(output), "log": str(log), "memory_floor_mib": 1536,
                  "disk_floor_mib": 512, "selected_sources_modified": False}
        start = time.monotonic()
        child = None
        reason = None
        minimum_memory = memory()
        minimum_disk = shutil.disk_usage(ROOT).free // 1048576
        peak = 0
        with log.open("w") as stream:
            try:
                child = subprocess.Popen(command, cwd=CHECKOUT, env=env, stdout=stream,
                                         stderr=subprocess.STDOUT, start_new_session=True,
                                         pass_fds=(lock.fileno(),))
                own = os.fstat(lock.fileno())
                inherited = (Path("/proc") / str(child.pid) / "fd" / str(lock.fileno())).stat()
                record["inherited_build_lock"] = {"descriptor": lock.fileno(),
                    "verified_in_lean_child": (own.st_dev, own.st_ino) == (inherited.st_dev, inherited.st_ino)}
                assert record["inherited_build_lock"]["verified_in_lean_child"]
                save(receipt, record)
                while child.poll() is None:
                    mem = memory()
                    disk = shutil.disk_usage(ROOT).free // 1048576
                    minimum_memory = min(minimum_memory, mem)
                    minimum_disk = min(minimum_disk, disk)
                    try:
                        lines = (Path("/proc") / str(child.pid) / "status").read_text().splitlines()
                        peak = max([peak] + [int(x.split()[1]) for x in lines if x.startswith("VmHWM:")])
                    except (FileNotFoundError, ValueError):
                        pass
                    if mem < 1536 or disk < 512:
                        reason = "memory_guard" if mem < 1536 else "disk_guard"
                        stop(child)
                        break
                    time.sleep(0.5)
                code = child.wait()
            except BaseException:
                if child is not None:
                    stop(child)
                raise
        unchanged = sha(source) == entry["proposed_sha256"] and sha(original) == entry["original_sha256"]
        imports_unchanged = all(sha(Path(v["path"])) == v["sha256"] for v in direct.values())
        passed = code == 0 and reason is None and unchanged and imports_unchanged and output.is_file()
        record.update(status="passed" if passed else "failed", exit_code=code, stop_reason=reason,
                      finished_utc=utc(), elapsed_seconds=round(time.monotonic()-start, 3),
                      source_and_original_unchanged=unchanged, direct_imports_unchanged=imports_unchanged,
                      minimum_available_memory_mib=minimum_memory, minimum_disk_available_mib=minimum_disk,
                      peak_rss_kib=peak, log_sha256=sha(log))
        if passed:
            record["output_sha256"] = sha(output)
        save(receipt, record)
        report["results"].append({"source": entry["path"], "status": record["status"],
                                  "receipt": str(receipt), "receipt_sha256": sha(receipt)})
        save(HERE / "build.json", report)
        print(json.dumps({"source": entry["path"], "status": record["status"],
                          "elapsed_seconds": record["elapsed_seconds"]}), flush=True)
        if reason is not None:
            break
report.update(finished_utc=utc(), status="passed" if len(report["results"]) == 4 and
              all(r["status"] == "passed" for r in report["results"]) else "failed")
save(HERE / "build.json", report)
raise SystemExit(0 if report["status"] == "passed" else 1)
