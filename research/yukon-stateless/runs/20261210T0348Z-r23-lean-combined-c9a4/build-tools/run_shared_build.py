#!/usr/bin/env python3
"""Run the shared pinned Lean build and retain durable status/log evidence."""

from pathlib import Path
from datetime import datetime, timezone
import argparse
import json
import os
import resource
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--threads", type=int, default=2)
parser.add_argument("targets", nargs="*")
args = parser.parse_args()
if args.threads < 1:
    parser.error("--threads must be positive")

toolchain = Path(__file__).resolve().parent
checkout = toolchain.parent / "checkout"
targets = args.targets or [
    "+ShrincsGolfCandidate.R19.Replay.KeygenTop",
    "+ShrincsGolfCandidate.R19.Replay.SignTop",
    "+ShrincsGolfCandidate.R19.BudgetRoom",
    "+ShrincsGolfCandidate.Match.TopP",
    "+ShrincsGolfCandidate.Match.SearchP6",
    "+ShrincsGolfCandidate.R19.Replay.KeygenTopOk",
    "+ShrincsGolfCandidate.R19.Replay.SignAll",
    "+ShrincsGolfCandidate.R19.Replay.USearch",
    "+ShrincsGolfCandidate.Match.Machine.VerifyOk",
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
    "log_offset_bytes": (toolchain / "reuse-replay-build.log").stat().st_size
        if (toolchain / "reuse-replay-build.log").exists() else 0,
}


def save_status():
    temporary = status_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(status, indent=2) + "\n")
    temporary.replace(status_path)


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
        "processes": processes,
    }
    temporary = toolchain / "shared-build-processes.tmp"
    temporary.write_text(json.dumps(snapshot, indent=2) + "\n")
    temporary.replace(toolchain / "shared-build-processes.json")


save_status()
started = time.monotonic()
args_threads = args.threads
code = 130
try:
    with (toolchain / "reuse-replay-build.log").open("a") as log:
        process = subprocess.Popen(
            command, cwd=checkout, env=env, stdout=log, stderr=subprocess.STDOUT
        )
        while process.poll() is None:
            try:
                save_process_snapshot(process.pid)
            except OSError:
                pass  # Optional telemetry must never abort compilation.
            time.sleep(5)
        code = process.returncode
except KeyboardInterrupt:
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
