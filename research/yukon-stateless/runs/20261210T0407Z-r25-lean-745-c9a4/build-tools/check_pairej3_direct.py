#!/usr/bin/env python3
"""One guarded exact-source diagnostic, without a resident Lake process.

Uses the real generated Lake setup and the pinned compiler. Outputs are isolated;
no shared artifact or success trace is written. Prompt mimalloc purging only
changes release of freed memory, not Lean's kernel or proof options.
"""
from pathlib import Path
import fcntl
import json
import os
import resource
import subprocess
import time

from build_final_solution import BIN, CHECKOUT, HERE, ROOT, inherited_lock, save, sha, stop, utc

SOURCE = CHECKOUT / "ShrincsGolfCandidate/S2795/PairEJ3.lean"
SETUP = CHECKOUT / ".lake/build/ir/ShrincsGolfCandidate/S2795/PairEJ3.setup.json"
DEST = HERE / "isolated"
DEST.mkdir(exist_ok=True)
OUTPUT = DEST / "PairEJ3.olean"
LOG = DEST / "PairEJ3-direct.build.log"
RECEIPT = DEST / "PairEJ3-direct.build.json"
LOCK = HERE / "shared-build.lock"
FLOOR = 1536


def available():
    return next(int(line.split()[1]) // 1024
                for line in Path("/proc/meminfo").read_text().splitlines()
                if line.startswith("MemAvailable:"))


def observe(process):
    try:
        fields = (Path("/proc") / str(process.pid) / "stat").read_text().rsplit(") ", 1)[1].split()
        return {"cpu_seconds": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
                "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE")}
    except (OSError, ValueError, IndexError):
        return {}


def main():
    lock = LOCK.open("a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(json.dumps({"compiler_started": False, "reason": "shared build lock held"}), flush=True)
        return 75
    assert available() >= FLOOR
    before = SOURCE.read_bytes()
    setup = SETUP.read_bytes()
    parsed = json.loads(setup)
    assert parsed["name"] == "ShrincsGolfCandidate.S2795.PairEJ3", parsed["name"]
    assert parsed["options"] == {"autoImplicit": False}
    paths = [CHECKOUT / ".lake/build/lib/lean"]
    for entry in (HERE / "lean-path.txt").read_text().strip().split(os.pathsep):
        path = Path(entry).resolve()
        if path.is_relative_to(CHECKOUT) and path.is_dir() and path not in paths:
            paths.append(path)
    env = dict(os.environ)
    env.pop("LEAN_SRC_PATH", None)
    env["PATH"] = str(BIN) + os.pathsep + env.get("PATH", "")
    env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
    env["LEAN_NUM_THREADS"] = "1"
    env["MIMALLOC_PURGE_DELAY"] = "0"
    command = [str(BIN / "lean"), str(SOURCE), "-j1", "--profile",
               "-Dtrace.Elab.command=true", "-R", str(CHECKOUT),
               "-o", str(OUTPUT), "-i", str(DEST / "PairEJ3.ilean"),
               "-c", str(DEST / "PairEJ3.c"), "--setup", str(SETUP)]
    record = {"status": "running", "compiler_started": False,
              "source": str(SOURCE), "source_sha256": sha(before),
              "source_unchanged": False, "setup": str(SETUP), "setup_sha256": sha(setup),
              "command": command, "cwd": str(CHECKOUT), "lean_path": list(map(str, paths)),
              "environment_overrides": {"LEAN_NUM_THREADS": "1", "MIMALLOC_PURGE_DELAY": "0"},
              "lean_memory_limit": "none; host MemAvailable guard only",
              "memory_floor_mib": FLOOR, "minimum_available_memory_mib": available(),
              "started_utc": utc(), "log": str(LOG), "output": str(OUTPUT),
              "shared_cache_mutated": False, "lake_success_trace_created": False,
              "official_acceptance": False, "full_certificate_checked": False}
    save(RECEIPT, record)
    process = None
    code = 130
    started = time.monotonic()
    try:
        with LOG.open("w") as log:
            process = subprocess.Popen(command, cwd=CHECKOUT, env=env, stdout=log,
                                       stderr=subprocess.STDOUT, start_new_session=True,
                                       pass_fds=(lock.fileno(),))
            record.update(compiler_started=True, pid=process.pid,
                          inherited_build_lock=inherited_lock(lock, process))
            save(RECEIPT, record)
            next_report = 0
            while process.poll() is None:
                memory = available()
                record["minimum_available_memory_mib"] = min(memory, record["minimum_available_memory_mib"])
                sample = observe(process)
                if sample:
                    record["last_process_sample"] = sample
                    record["observed_peak_rss_bytes"] = max(sample["rss_bytes"], record.get("observed_peak_rss_bytes", 0))
                if memory < FLOOR:
                    record.update(stop_reason="available_memory_below_floor", stopped_available_memory_mib=memory)
                    stop(process)
                    break
                if time.monotonic() >= next_report:
                    record["updated_utc"] = utc()
                    save(RECEIPT, record)
                    print(json.dumps({"status": "running", "elapsed_seconds": round(time.monotonic() - started, 1),
                                      "available_mib": memory, **sample}), flush=True)
                    next_report = time.monotonic() + 20
                time.sleep(0.5)
            if "stop_reason" not in record:
                code = process.returncode
    except KeyboardInterrupt:
        record["stop_reason"] = "operator_interrupt"
        if process is not None:
            stop(process)
    except (OSError, ValueError, StopIteration) as exc:
        record.update(stop_reason="runner_error", runner_error=str(exc))
        if process is not None:
            stop(process)
    finally:
        record.update(exit_code=code, finished_utc=utc(),
                      elapsed_seconds=round(time.monotonic() - started, 3),
                      child_peak_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                      source_unchanged=SOURCE.read_bytes() == before,
                      setup_unchanged=SETUP.read_bytes() == setup,
                      log_sha256=sha(LOG.read_bytes()) if LOG.exists() else None)
    passed = code == 0 and not record.get("stop_reason") and record["source_unchanged"] and record["setup_unchanged"]
    record["status"] = "passed" if passed else ("stopped" if record.get("stop_reason") else "failed")
    if passed:
        record["output_sha256"] = sha(OUTPUT.read_bytes())
    save(RECEIPT, record)
    print(json.dumps(record, indent=2), flush=True)
    return 0 if passed else (code or 1)


if __name__ == "__main__":
    raise SystemExit(main())
