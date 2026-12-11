#!/usr/bin/env python3
"""Fetch the exact original partial-final artifact in a separate credential step."""
from pathlib import Path
import argparse, importlib.util, json, os, time
import fetch_final_inputs as F
SCOPE = dict(run_id=48811190033, head="ca88db6dd98ed78f1f04bdc696c3db903e59f95b", attempt=1)
WANTED = dict(id=16538915638, name="final-qualification-48811190033-1",
    bytes=90661590, sha256="c04fdfadceeb4411fcefc05d441841c340b4ed25a0957203d1e43ec9a60ca7e3")
JOB = 150074687635

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "native-package", "evidence"):
        ap.add_argument("--" + name, type=Path, required=True)
    a = ap.parse_args()
    p, n, e = a.package.resolve(), a.native_package.resolve(), a.evidence.resolve()
    client = None
    token = None
    try:
        F.load_ready(p, n)
        helper = n / "fetch_common_inputs.py"
        F.need(F.sha(helper) == F.FETCHER_SHA, "PREFIX_HTTP_CLIENT_CHANGED")
        spec = importlib.util.spec_from_file_location("reviewed_prefix_client", helper)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        token = os.environ.pop("GH_READ_TOKEN", None)
        client = module.Client(token); token = None
        run = client.api_json("/repos/syscoin/PVUGC/actions/runs/" + str(SCOPE["run_id"]))
        F.need(run.get("id") == SCOPE["run_id"] and run.get("head_sha") == SCOPE["head"] and
            run.get("run_attempt") == 1 and run.get("status") == "completed" and
            run.get("conclusion") == "failure" and
            run.get("repository", {}).get("full_name") == "syscoin/PVUGC", "PREFIX_RUN_CHANGED")
        job = client.api_json("/repos/syscoin/PVUGC/actions/jobs/" + str(JOB))
        F.need(job.get("id") == JOB and job.get("run_id") == SCOPE["run_id"] and
            job.get("head_sha") == SCOPE["head"] and job.get("conclusion") == "failure",
            "PREFIX_JOB_CHANGED")
        steps = {s["number"]: s for s in job["steps"]}
        F.need(all(steps[i]["conclusion"] == "success" for i in (9, 10, 11, 13, 14)) and
            steps[12]["conclusion"] == "failure", "PREFIX_STEP_SCOPE_CHANGED")
        meta = client.api_json("/repos/syscoin/PVUGC/actions/artifacts/" + str(WANTED["id"]))
        destination = e / "original-final-prefix"
        destination.mkdir(parents=True, exist_ok=True)
        F.need(destination.is_dir() and not destination.is_symlink() and
            destination.resolve() == destination, "PREFIX_DOWNLOAD_DIRECTORY")
        downloaded = F.download(client, meta, WANTED, SCOPE, destination, time.monotonic() + 3600)
        F.save(e / "FINAL-PREFIX-DOWNLOAD.json", dict(
            kind="AUTHENTICATED_ORIGINAL_PARTIAL_FINAL_DOWNLOAD_NOT_CERTIFICATE",
            scope=SCOPE, job_id=JOB, artifact=WANTED, **downloaded,
            final_request_sha256=F.sha(p / "FINAL-REQUEST.json"),
            credentials_saved=False, signed_urls_saved=False, compiler_started=False))
        print(json.dumps(dict(status="ORIGINAL_PARTIAL_FINAL_DOWNLOADED_NOT_PROOF_VALIDATION",
            artifact_id=WANTED["id"], bytes=WANTED["bytes"])))
    finally:
        token = None
        if client:
            client.close()

if __name__ == "__main__":
    main()
