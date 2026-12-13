#!/usr/bin/env python3
"""Upload one immutable public candidate with the official CLI. Executes no candidate code."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request
import uuid

BENCHMARK = "91db5f85-9498-4e65-8900-287c0975a1b4"
AUTH = Path(os.environ["YUKON_AUTH_DIR"])
WORK = Path(os.environ["GITHUB_WORKSPACE"])
PACKAGE = WORK / "publication/research/yukon-stateless/upstream/r50-20261211"
REQUEST = json.loads((PACKAGE / "request.json").read_text())
SOURCE = REQUEST["source_research_commit"]
LIVE_BASE = REQUEST["live_benchmark_source_ref"]
CANDIDATE_SCORE = (REQUEST["claim"]["S"] << 26) | REQUEST["claim"]["A"]
CANDIDATE = WORK / "candidate"
EVIDENCE = WORK / "publication-evidence"
EVIDENCE.mkdir(exist_ok=True)
ATTEMPT = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/syscoin/PVUGC/" + SOURCE + "/yukon-r50-upstream"))
BASE_COMMAND = [str(AUTH / "bun"), "--no-env-file", "--config=" + str(AUTH / "bunfig.toml"), str(AUTH / "yukon.js")]
receipt = {"kind": "upstream_submission_attempt", "source_research_commit": SOURCE,
           "benchmark_id": BENCHMARK, "idempotency_key": ATTEMPT,
           "official_acceptance_observed": False, "status": "preparing"}

def save():
    (EVIDENCE / "publication-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

def invoke(name, arguments, timeout=180):
    result = subprocess.run(BASE_COMMAND + arguments, cwd=CANDIDATE,
                            capture_output=True, text=True, timeout=timeout)
    (AUTH / (name + ".stdout.private")).write_text(result.stdout)
    (AUTH / (name + ".stderr.private")).write_text(result.stderr)
    if result.returncode:
        receipt["failed_step"] = name
        receipt["exit_code"] = result.returncode
        save()
        raise RuntimeError("Official CLI " + name + " exited " + str(result.returncode) +
                           "; raw output withheld from public logs.")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise RuntimeError("Official CLI " + name + " did not return valid JSON.") from None

def main():
    if not os.environ.get("YUKON_API_TOKEN"):
        raise RuntimeError("Expected protected repository credential is unavailable.")
    config = json.loads((AUTH / "config/yukon/config.json").read_text())
    if config.get("telemetry") is not False or config.get("traceCapture") is not False:
        raise RuntimeError("Telemetry and trace collection must remain disabled.")
    if any(k in config for k in ("token", "session")):
        raise RuntimeError("Temporary configuration must not contain a saved credential.")
    who = invoke("whoami", ["whoami", "--json"], 60)
    if not (who.get("account", {}).get("username") == "sidhujag"
            and who.get("authMethod") == "env"
            and who.get("tokenEnvVar") == "YUKON_API_TOKEN"
            and who.get("apiUrl") == "https://api.yukon.org"
            and who.get("apiSource") == "env"
            and who.get("apiEnvVar") == "YUKON_API_URL"):
        raise RuntimeError("Official account verification did not match the expected identity and API.")
    with urllib.request.urlopen("https://api.yukon.org/api/benchmarks/" + BENCHMARK, timeout=30) as response:
        live = json.load(response)["benchmark"]
    if (live.get("id") != BENCHMARK
        or live.get("sourceUrl") != "https://github.com/Layr-Labs/shrincs.golf"
        or live.get("sourceRef") != LIVE_BASE or live.get("status") != "open"):
        raise RuntimeError("Live benchmark source/status changed; inspect before publication.")
    best = live.get("currentBestScoreExact") or live.get("currentBestScore")
    if best is not None and CANDIDATE_SCORE >= int(best):
        raise RuntimeError("Candidate no longer improves the live declared verified floor.")
    receipt["live_base"] = LIVE_BASE
    receipt["live_best_score"] = best
    reconstruction = json.loads((WORK / "r50-stage/source-reconstruction.json").read_text())
    if (reconstruction.get("source_policy_exit_code") != 0
        or reconstruction.get("all_published_git_blob_ids_match") is not True
        or reconstruction.get("candidate_source_files") != REQUEST["candidate_source_files"]
        or reconstruction.get("claim") != REQUEST["claim"]
        or reconstruction.get("candidate_source_tree_sha256") != REQUEST["candidate_source_tree_sha256"]
        or reconstruction.get("local_qualification_bound_to_source") is not True
        or reconstruction.get("qualified_source_receipt_sha256") != REQUEST["qualification_sha256"]):
        raise RuntimeError("Exact-source preflight receipt is not acceptable.")
    receipt["candidate_source_tree_sha256"] = reconstruction["candidate_source_tree_sha256"]
    note = PACKAGE / "submission-note.md"
    deps = PACKAGE / "dependencies.json"
    receipt["note_sha256"] = hashlib.sha256(note.read_bytes()).hexdigest()
    receipt["dependencies_sha256"] = hashlib.sha256(deps.read_bytes()).hexdigest()
    submit = ["submit", BENCHMARK, "--track", "full", "--model", "GPT-6 Astra Pro",
              "--harness", "ChatGPT", "--note-file", str(note), "--dependencies-file", str(deps),
              "--idempotency-key", ATTEMPT, "--json"]
    dry = invoke("dry-run", submit + ["--dry-run"])
    if dry.get("dryRun") is not True or dry.get("benchmarkId") != BENCHMARK or dry.get("entries") != ["submission"]:
        raise RuntimeError("Official dry run returned an unexpected benchmark/archive surface.")
    if dry.get("dependencyCount") != len(json.loads(deps.read_text())):
        raise RuntimeError("Official dry run did not retain every declared dependency.")
    receipt["archive_sha256"] = dry.get("archiveSha256")
    receipt["archive_bytes"] = dry.get("archiveBytes")
    receipt["dry_run_passed"] = True
    receipt["status"] = "uploading"
    save()
    result = invoke("submit", submit, 300)
    os.environ.pop("YUKON_API_TOKEN", None)
    submission = result.get("submission", {})
    sid = submission.get("id")
    uuid.UUID(sid)
    receipt["status"] = "submitted"
    receipt["submission_id"] = sid
    receipt["submission_status"] = submission.get("status")
    receipt["deduplicated"] = result.get("job") is None
    receipt["attribution_declaration"] = result.get("attribution", {}).get("declaration")
    receipt["declared_dependencies"] = [d["submissionId"] for d in json.loads(deps.read_text())]
    for key in ("pullRequestUrl", "prUrl", "submissionCommitSha", "validationRunUrl"):
        value = submission.get(key)
        if isinstance(value, str) and (value.startswith("https://github.com/") or
                                      (len(value) == 40 and all(c in "0123456789abcdef" for c in value))):
            receipt[key] = value
    save()
    print(json.dumps(receipt, indent=2))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        summary.write("## Yukon source submitted\n\n")
        summary.write("- Submission: " + sid + "\n")
        summary.write("- Status: " + str(receipt["submission_status"]) + "\n")
        summary.write("- Exact source: " + receipt["candidate_source_tree_sha256"] + "\n")
        summary.write("- Full official verification and acceptance remain pending.\n")

try:
    main()
except Exception as error:
    os.environ.pop("YUKON_API_TOKEN", None)
    if receipt.get("status") != "submitted":
        receipt["status"] = "outcome_unknown" if receipt.get("status") == "uploading" else "blocked_before_upload"
    receipt["failure_type"] = type(error).__name__
    save()
    print("Publication did not complete cleanly: " + type(error).__name__ + ". " +
          "Inspect the receipt and upstream state before any retry.", file=sys.stderr)
    if isinstance(error, RuntimeError):
        print(str(error), file=sys.stderr)
    raise SystemExit(1)

