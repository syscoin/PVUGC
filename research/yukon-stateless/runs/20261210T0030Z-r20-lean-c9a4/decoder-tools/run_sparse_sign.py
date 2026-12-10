"""Resume small-overlay proofs at the first unfinished Lean module."""
from pathlib import Path
import json
import subprocess
import shutil
import sys
import time

root = Path(__file__).resolve().parent
modules = ["SparseTrace", "SparseSignProbe"] + [f"SparseSign{i:02d}" for i in range(16)]
progress = root / "sparse-sign-progress.json"
for module in modules:
    source = root / f"{module}.lean"
    olean = source.with_suffix(".olean")
    status = source.with_suffix(".status.json")
    old = json.loads(status.read_text()) if status.exists() else {}
    if old.get("exit_code") == 0 and olean.exists() and olean.stat().st_mtime >= source.stat().st_mtime:
        print(f"already checked {module}", flush=True)
        continue
    if status.exists():
        archive = root / "attempts"
        archive.mkdir(exist_ok=True)
        tag = str(int(time.time()))
        shutil.copyfile(status, archive / f"{module}-{tag}.status.json")
        prior_log = root / f"{module}.log"
        if prior_log.exists():
            shutil.copyfile(prior_log, archive / f"{module}-{tag}.log")
    progress.write_text(json.dumps({"module": module, "status": "running", "updated_unix": time.time()}, indent=2)+"\n")
    with (root / f"{module}.log").open("w") as log:
        result = subprocess.run([sys.executable, str(root / "run_lean.py"), source.name], cwd=root, stdout=log, stderr=subprocess.STDOUT)
    print(f"{module}: exit {result.returncode}", flush=True)
    if result.returncode != 0:
        progress.write_text(json.dumps({"module": module, "status": "failed", "exit_code": result.returncode, "updated_unix": time.time()}, indent=2)+"\n")
        sys.exit(result.returncode)
progress.write_text(json.dumps({"status": "all trace modules checked", "updated_unix": time.time()}, indent=2)+"\n")
