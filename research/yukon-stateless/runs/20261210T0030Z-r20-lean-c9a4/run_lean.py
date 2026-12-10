#!/usr/bin/env python3
"""Run one pinned Lean module with durable stdout and exit-status evidence."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument("source", type=Path)
parser.add_argument("--memory", type=int, default=5000)
args = parser.parse_args()
base = Path(__file__).resolve().parent
checkout = base / "checkout"
bin_dir = base / "toolchain/lean-4.33.1-linux/bin"
source = args.source.resolve()
env = dict(os.environ)
env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
env["LEAN_NUM_THREADS"] = "1"
lake_path = subprocess.check_output(
    [str(bin_dir / "lake"), "env", "printenv", "LEAN_PATH"],
    cwd=checkout, env=env, text=True,
).strip()
extra = [base / "integration", base / "decoder", checkout / ".lake/build/lib/lean",
         base / "transport", base / "toolchain/imports"]
env["LEAN_PATH"] = os.pathsep.join(map(str, extra)) + os.pathsep + lake_path
log = source.with_suffix(".build.log")
receipt = source.with_suffix(".build.json")
cmd = [str(bin_dir / "lean"), "-j1", "-M", str(args.memory), "-R", str(source.parent),
       "-o", str(source.with_suffix(".olean")), str(source)]
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
record = {"source": str(source), "source_sha256": source_sha256,
          "started_at": started, "status": "running", "exit_code": None,
          "command": cmd, "log": str(log)}
receipt.write_text(json.dumps(record, indent=2) + "\n")
t0 = time.monotonic()
with log.open("w") as output:
    result = subprocess.run(cmd, cwd=checkout, env=env, stdout=output, stderr=subprocess.STDOUT)
record.update({"duration_seconds": round(time.monotonic() - t0, 3),
               "status": "finished", "exit_code": result.returncode,
               "source_unchanged": source_sha256 == hashlib.sha256(source.read_bytes()).hexdigest()})
receipt.write_text(json.dumps(record, indent=2) + "\n")
print(json.dumps(record))
raise SystemExit(result.returncode)
