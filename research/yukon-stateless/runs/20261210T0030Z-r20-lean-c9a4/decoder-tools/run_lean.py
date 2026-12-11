"""Run a local decoder module with the pinned upstream import path."""
from pathlib import Path
import os
import subprocess
import resource
import json
import hashlib
import signal
import sys
import time

root = Path(__file__).resolve().parent
toolchain = root.parent / "toolchain"
env = os.environ.copy()
env["LEAN_PATH"] = str(root) + ":" + str(root.parent / "transport") + ":" + (toolchain / "lean-path.txt").read_text().strip()
env["LEAN_NUM_THREADS"] = "1"
lean = toolchain / "lean-4.33.1-linux/bin/lean"
source = root / sys.argv[1]
started = time.monotonic()
source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
status_path = source.with_suffix(".status.json")
status_path.write_text(json.dumps({"source": str(source), "source_sha256": source_hash, "status": "running", "pid": os.getpid(), "started_unix": time.time()}, indent=2)+"\n")
result = subprocess.Popen(
    [str(lean), "-j", "1", "-M", "6000", "-R", str(root), "-o",
     str(source.with_suffix(".olean")), str(source)],
    env=env,
    cwd=root,
)
try:
    while True:
        try:
            result.wait(timeout=20)
            break
        except subprocess.TimeoutExpired:
            stat = Path(f"/proc/{result.pid}/stat").read_text().split()
            rss = int(Path(f"/proc/{result.pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1024
            cpu = (int(stat[13]) + int(stat[14])) / os.sysconf("SC_CLK_TCK")
            elapsed = time.monotonic() - started
            print(f"progress: {source.name}, elapsed={elapsed:.1f}s, cpu={cpu:.1f}s, RSS={rss}KiB", flush=True)
            status_path.write_text(json.dumps({"source": str(source), "source_sha256": source_hash, "status": "running", "pid": os.getpid(), "seconds": elapsed, "cpu_seconds": cpu, "rss_kib": rss}, indent=2)+"\n")
except KeyboardInterrupt:
    if result.poll() is None:
        result.send_signal(signal.SIGINT)
        try:
            result.wait(timeout=5)
        except subprocess.TimeoutExpired:
            result.kill()
            result.wait()
    result.returncode = 130
if hashlib.sha256(source.read_bytes()).hexdigest() != source_hash:
    print("Source changed during checking; this run is invalidated.", flush=True)
    result.returncode = 125
print(f"{source.name}: exit={result.returncode}, seconds={time.monotonic() - started:.3f}", flush=True)
print(f"maximum child RSS (KiB): {resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}", flush=True)
status_path.write_text(json.dumps({"source": str(source), "source_sha256": source_hash, "status": "finished", "exit_code": result.returncode, "seconds": time.monotonic()-started, "max_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}, indent=2)+"\n")
sys.exit(result.returncode)
