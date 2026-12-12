#!/usr/bin/env python3
"""Run the shared pinned Lean build and retain durable status/log evidence."""

from pathlib import Path
from datetime import datetime, timezone
import argparse
import fcntl
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--threads", type=int, default=2)
parser.add_argument("--memory-floor-mib", type=int, default=1536)
parser.add_argument("--disk-floor-mib", type=int, default=512)
parser.add_argument("targets", nargs="*")
args = parser.parse_args()
if args.threads < 1:
    parser.error("--threads must be positive")

toolchain = Path(__file__).resolve().parent
checkout = toolchain.parent / "checkout"
build_lock = (toolchain / "shared-build.lock").open("a+")
try:
    fcntl.flock(build_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(json.dumps({"build_not_started": True,
                      "reason": "another live shared build holds the inherited lock"}), flush=True)
    sys.exit(75)
targets = args.targets or [
    "+ShrincsGolfCandidate.Match.Machine.VfBoot",
    "+ShrincsGolfCandidate.Match.TopP",
    "+ShrincsGolfCandidate.Match.SearchP6",
    "+ShrincsGolfCandidate.Match.SkelSolution",
    "+ShrincsGolfCandidate.Match.Machine.USearch",
]
command = [str(toolchain / "lean-4.33.1-linux/bin/lake"), "build", *targets]
env = os.environ.copy()
env["PATH"] = str(toolchain / "lean-4.33.1-linux/bin") + ":" + env["PATH"]
env["LEAN_NUM_THREADS"] = str(args.threads)
status_path = toolchain / "reuse-replay-status.json"
status = {
    "started_utc": datetime.now(timezone.utc).isoformat(),
    "command": command,
    "lean_num_threads": args.threads,
    "visible_cpu_count": os.cpu_count(),
    "affinity_cpu_count": len(os.sched_getaffinity(0)),
    "completed": False,
    "memory_floor_mib": args.memory_floor_mib,
    "disk_floor_mib": args.disk_floor_mib,
    "mimalloc_purge_delay": env.get("MIMALLOC_PURGE_DELAY"),
    "log_offset_bytes": (toolchain / "reuse-replay-build.log").stat().st_size
        if (toolchain / "reuse-replay-build.log").exists() else 0,
}


def save_status():
    temporary = status_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(status, indent=2) + "\n")
    temporary.replace(status_path)


def inherited_lock_state(build_pid):
    """Check the actual Lake descriptor from this runner's PID namespace."""
    descriptor = build_lock.fileno()
    try:
        expected = os.fstat(descriptor)
        actual = (Path("/proc") / str(build_pid) / "fd" / str(descriptor)).stat()
        return {"descriptor": descriptor,
                "verified_in_lake_child": (actual.st_dev, actual.st_ino) ==
                                          (expected.st_dev, expected.st_ino)}
    except OSError as exc:
        return {"descriptor": descriptor, "verified_in_lake_child": False,
                "error": type(exc).__name__}


def save_process_snapshot(build_pid):
    """Observe only this build's descendants inside its own PID namespace."""
    stats = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            fields = (path / "stat").read_text().rsplit(") ", 1)[1].split()
            stats[int(path.name)] = fields
        except (OSError, ValueError, IndexError):
            continue
    selected = {build_pid}
    while True:
        expanded = selected | {pid for pid, fields in stats.items() if int(fields[1]) in selected}
        if expanded == selected:
            break
        selected = expanded
    processes = []
    for pid in sorted(selected):
        if pid not in stats:
            continue
        try:
            fields = stats[pid]
            args = (Path("/proc") / str(pid) / "cmdline").read_bytes().decode(errors="replace").split("\0")
            module = next((arg for arg in args if arg.endswith(".lean")), None)
            processes.append({
                "pid": pid, "program": Path(args[0]).name, "module": module,
                "cpu_seconds": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
                "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
            })
        except (OSError, ValueError, IndexError):
            continue
    snapshot = {
        "updated_utc": datetime.now(timezone.utc).isoformat(),
        "build_pid": build_pid, "lean_num_threads": args_threads,
        "inherited_build_lock": inherited_lock_state(build_pid),
        "processes": processes,
    }
    temporary = toolchain / "shared-build-processes.tmp"
    temporary.write_text(json.dumps(snapshot, indent=2) + "\n")
    temporary.replace(toolchain / "shared-build-processes.json")


save_status()
started = time.monotonic()
args_threads = args.threads
code = 130
process = None


def stop_build():
    """Stop only this runner's new process group, including Lean descendants."""
    if process is None:
        return
    for sig, timeout in [(signal.SIGINT, 5), (signal.SIGTERM, 2)]:
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            process.wait(timeout=timeout)
            break
        except subprocess.TimeoutExpired:
            pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


try:
    with (toolchain / "reuse-replay-build.log").open("a") as log:
        process = subprocess.Popen(
            command, cwd=checkout, env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True, pass_fds=(build_lock.fileno(),),
        )
        status["inherited_build_lock"] = inherited_lock_state(process.pid)
        save_status()
        next_snapshot = 0
        while process.poll() is None:
            available = next(int(line.split()[1]) // 1024
                             for line in Path("/proc/meminfo").read_text().splitlines()
                             if line.startswith("MemAvailable:"))
            status["minimum_available_memory_mib"] = min(
                available, status.get("minimum_available_memory_mib", available)
            )
            free_disk = shutil.disk_usage(checkout).free // (1024 * 1024)
            status["minimum_available_disk_mib"] = min(
                free_disk, status.get("minimum_available_disk_mib", free_disk)
            )
            if free_disk < args.disk_floor_mib:
                status["stop_reason"] = "available_disk_below_floor"
                status["stopped_available_disk_mib"] = free_disk
                print(json.dumps({"disk_guard_stopped_build": True,
                                  "available_mib": free_disk}), flush=True)
                stop_build()
                break
            if available < args.memory_floor_mib:
                status["stop_reason"] = "available_memory_below_floor"
                status["stopped_available_memory_mib"] = available
                print(json.dumps({"memory_guard_stopped_build": True,
                                  "available_mib": available}), flush=True)
                stop_build()
                break
            if time.monotonic() >= next_snapshot:
                try:
                    save_process_snapshot(process.pid)
                except OSError:
                    pass  # Optional telemetry must never abort compilation.
                next_snapshot = time.monotonic() + 5
            time.sleep(0.5)
        if "stop_reason" not in status:
            code = process.returncode
except KeyboardInterrupt:
    status["stop_reason"] = "operator_interrupt"
    stop_build()
    code = 130
finally:
    status.update(
        completed=True,
        finished_utc=datetime.now(timezone.utc).isoformat(),
        exit_code=code,
        elapsed_seconds=time.monotonic() - started,
        child_peak_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    )
    save_status()
print(json.dumps(status), flush=True)
sys.exit(code)
