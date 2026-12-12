#!/usr/bin/env python3
"""Stage the exact corrected R50 source from published overlays and a genuinely qualified Actions artifact.

This preparer executes no candidate code and never reads the Yukon credential.
The separate fetch mode alone receives the automatic GitHub read token.
"""
from pathlib import Path, PurePosixPath
import argparse, hashlib, importlib.util, json, os, re, shutil, stat, subprocess, time, urllib.request, zipfile

SOURCE = "ca88db6dd98ed78f1f04bdc696c3db903e59f95b"
PUBLIC = "54398711633e6cc4ed9c821c6c32f5474100f076"
TRUSTED = "4ec66126dec5d108f3a2cd3862802d3bc6b7131d"
FINAL_REQUEST = "8ba14f04cbd89cebd81e1cbf59477169910446a446d9839436a6300fc197ca11"
FINAL_FETCH = "bcc532edd1f1430d9b10912617b4247ea1df6c93ac4bf1412424c233055bca3d"
ADAPTER = "26780990691732389e2f3c64c6f8eb375a2d1810dd219acd8569400bfc25a2cc"
CANDIDATE_SHA = "24334fb5b8904e3149fae2529a6d93886fc619e2de97d68620f8f794a0bca06e"
BENCHMARK = "91db5f85-9498-4e65-8900-287c0975a1b4"
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
REQUIRED = {"ShrincsGolf.Challenge." + n for n in ("submission", "signature_bytes", "layout_offsets", "algorithm_bytes", "certificate")}
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

def need(condition, code):
    if not condition:
        raise RuntimeError(code)

def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)

def read(path):
    return decode(Path(path).read_text())

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], env=ENV)

def root_entries(root, rev):
    return {r.split(b"\t", 1)[1]: r.split(b"\t", 1)[0] for r in git(root, "ls-tree", "-z", rev).split(b"\0")
            if r and r.split(b"\t", 1)[1] != b"submission"}

def load_module(path, name, expected):
    need(sha(path) == expected, "REVIEWED_HELPER_CHANGED")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def checked_context(a):
    need(not os.environ.get("YUKON_API_TOKEN"), "YUKON_CREDENTIAL_NOT_ALLOWED_IN_PREPARER")
    request = read(a.request)
    need(request.get("launchable") is True and request.get("root_reviewed") is True,
         "PUBLICATION_REQUEST_NOT_READY")
    need(request["source_research_commit"] == SOURCE and
         request["candidate_source_tree_sha256"] == CANDIDATE_SHA and
         request["candidate_source_files"] == 989, "SOURCE_REQUEST_CHANGED")
    need(re.fullmatch("[0-9a-f]{64}", request["qualification_sha256"]) is not None,
         "REAL_QUALIFICATION_HASH_REQUIRED")
    need(git(a.inputs, "rev-parse", "HEAD").decode().strip() == SOURCE, "WRONG_PUBLISHED_INPUT_COMMIT")
    need(git(a.inputs, "status", "--porcelain=v1", "--untracked-files=no") == b"", "INPUT_CHECKOUT_CHANGED")
    final = a.inputs / "research/yukon-stateless/ci/r50-final"
    native = a.inputs / "research/yukon-stateless/ci/r50-native"
    need(sha(final / "FINAL-REQUEST.json") == FINAL_REQUEST, "FINAL_REQUEST_CHANGED")
    fetch = load_module(final / "fetch_final_inputs.py", "reviewed_final_fetch", FINAL_FETCH)
    final_request, _ = fetch.load_ready(final, native)
    need(final_request["candidate_source_tree_sha256"] == CANDIDATE_SHA, "FINAL_SOURCE_CHANGED")
    checked_blobs = []
    for package, pins in ((final, final_request["file_pins"]), (native, read(native / "REQUEST.json")["file_pins"])):
        for name in pins:
            path = package / name
            relative = path.relative_to(a.inputs).as_posix()
            published = git(a.inputs, "rev-parse", "HEAD:" + relative).decode().strip()
            actual = git(a.inputs, "hash-object", str(path)).decode().strip()
            need(published == actual, "PUBLISHED_INPUT_GIT_BLOB_CHANGED")
            checked_blobs.append({"path": relative, "git_blob": actual})
    need(sha(final / "final_driver_adapter.py") == ADAPTER, "FINAL_ADAPTER_CHANGED")
    return request, final, native, fetch, checked_blobs

def fetch_artifact(a):
    request, final, native, fetch, blobs = checked_context(a)
    scope = request["qualification_run"]
    wanted = request["qualification_artifact"]
    need(scope["repository"] == "syscoin/PVUGC" and scope["head"] == SOURCE and
         scope["run_id"] == 48811190033 and scope["attempt"] == 1 and
         scope["job_id"] == 150074687635, "QUALIFICATION_RUN_CHANGED")
    need(type(wanted["id"]) is int and wanted["id"] > 0 and
         0 < wanted["bytes"] <= fetch.ZIP_CAP and
         re.fullmatch("[0-9a-f]{64}", wanted["sha256"]) is not None, "REAL_ARTIFACT_ID_REQUIRED")
    module = load_module(native / "fetch_common_inputs.py", "reviewed_artifact_client", fetch.FETCHER_SHA)
    client = None
    try:
        client = module.Client(os.environ.pop("GH_READ_TOKEN", None))
        run = client.api_json("/repos/syscoin/PVUGC/actions/runs/" + str(scope["run_id"]))
        need(run.get("id") == scope["run_id"] and run.get("head_sha") == SOURCE and
             run.get("run_attempt") == 1 and run.get("status") == "completed" and
             run.get("repository", {}).get("full_name") == "syscoin/PVUGC", "ACTUAL_RUN_IDENTITY_CHANGED")
        job = client.api_json("/repos/syscoin/PVUGC/actions/jobs/" + str(scope["job_id"]))
        need(job.get("run_id") == scope["run_id"] and job.get("head_sha") == SOURCE, "ACTUAL_JOB_CHANGED")
        gates = {s["number"]: s for s in job["steps"]}
        for number, name in [(9, "Strictly validate and reuse genuine component artifacts"),
                             (10, "Reconstruct the exact ae01 final source"),
                             (11, "Configure only the stock final Challenge and Solution target"),
                             (12, "Build complete Solution and audit all five exact exported declarations")]:
            need(gates[number]["name"] == name and gates[number]["conclusion"] == "success",
                 "ACTUAL_FINAL_QUALIFICATION_STEP_NOT_SUCCESS")
        meta = client.api_json("/repos/syscoin/PVUGC/actions/artifacts/" + str(wanted["id"]))
        a.evidence.mkdir(parents=True, exist_ok=True)
        destination = a.evidence / "original-qualification"
        destination.mkdir(exist_ok=True)
        need(destination.is_dir() and not destination.is_symlink(), "UNSAFE_ARTIFACT_DIRECTORY")
        artifact = fetch.download(client, meta, wanted, scope, destination, time.monotonic() + 1800)
        save(a.evidence / "qualification-download.json", {
            "kind": "ACTUAL_FINAL_QUALIFICATION_ARTIFACT_DOWNLOAD",
            "request_sha256": sha(a.request), "run": scope, "artifact": artifact,
            "actual_run": run, "actual_job": job, "credentials_saved": False,
            "signed_urls_saved": False, "published_input_git_blobs": blobs})
    finally:
        if client:
            client.close()

def safe(name):
    p = PurePosixPath(name)
    need(name and "\\" not in name and not p.is_absolute() and ".." not in p.parts and
         str(p) == name and "." not in p.parts, "UNSAFE_ARTIFACT_MEMBER")
    return p

def stage(a):
    request, final, native, fetch, published = checked_context(a)
    download = read(a.evidence / "qualification-download.json")
    need(download["request_sha256"] == sha(a.request) and
         download["run"] == request["qualification_run"], "DOWNLOAD_REQUEST_CHANGED")
    archive = Path(download["artifact"]["zip_path"])
    wanted = request["qualification_artifact"]
    need(archive.is_file() and not archive.is_symlink() and archive.stat().st_size == wanted["bytes"] and
         sha(archive) == wanted["sha256"], "QUALIFICATION_ZIP_CHANGED")
    metadata = read(download["artifact"]["metadata_path"])
    fetch.check_metadata(metadata, wanted, request["qualification_run"])
    need(git(a.public_source, "rev-parse", "HEAD").decode().strip() == PUBLIC, "PUBLIC_SOURCE_HEAD_CHANGED")
    need(git(a.contract, "rev-parse", "HEAD").decode().strip() == request["contract_head"], "CONTRACT_HEAD_CHANGED")
    need(git(a.contract, "status", "--porcelain=v1", "--untracked-files=no") == b"", "CONTRACT_WORKTREE_CHANGED")
    need(root_entries(a.public_source, PUBLIC) == root_entries(a.contract, request["contract_head"]),
         "TRUSTED_NON_SUBMISSION_TREE_CHANGED")
    need(not a.staging.exists(), "FRESH_STAGE_REQUIRED")
    need(shutil.disk_usage(a.staging.parent).free >= 64 * 1024**2 + 640 * 1024**2, "STAGING_DISK_RESERVE")
    a.staging.mkdir(parents=True)
    command = ["/usr/bin/python3", str(final / "final_driver_adapter.py"), "reconstruct",
               "--package", str(final), "--native-package", str(native),
               "--public-source", str(a.public_source), "--output", str(a.staging / "submission"),
               "--receipt", str(a.staging / "adapter-reconstruction.json")]
    result = subprocess.run(command, env=ENV, capture_output=True, text=True)
    (a.staging / "reconstruction.stdout.log").write_text(result.stdout)
    (a.staging / "reconstruction.stderr.log").write_text(result.stderr)
    need(result.returncode == 0, "EXACT_SOURCE_RECONSTRUCTION_FAILED")
    reconstruction = read(a.staging / "adapter-reconstruction.json")
    need(reconstruction["candidate_source_tree_sha256"] == CANDIDATE_SHA and reconstruction["regular_files"] == 989,
         "RECONSTRUCTION_IDENTITY_CHANGED")
    prefix = "final-ae01/qualification/"
    saved = a.staging / "qualification"
    saved.mkdir()
    def put(name, raw):
        need(PurePosixPath(name).name == name and name not in ("", ".", ".."), "UNSAFE_EVIDENCE_FILENAME")
        need(shutil.disk_usage(saved).free >= len(raw) + 640 * 1024**2, "EVIDENCE_DISK_RESERVE")
        (saved / name).write_bytes(raw)
    with zipfile.ZipFile(archive) as z:
        need(len(z.infolist()) <= 4096, "ZIP_MEMBER_COUNT_LIMIT")
        members = {}
        total = 0
        for item in z.infolist():
            name = item.filename[:-1] if item.is_dir() else item.filename
            safe(name)
            need(name not in members and not (item.flag_bits & 1), "DUPLICATE_OR_ENCRYPTED_ZIP_MEMBER")
            mode = (item.external_attr >> 16) & 0o170000
            need(mode in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG), "NONREGULAR_ZIP_MEMBER")
            total += item.file_size
            need(total <= 4 * 1024**3, "ZIP_EXPANSION_LIMIT")
            members[name] = item
        def data(name, maximum=64 * 1024**2):
            need(name in members and not members[name].is_dir() and members[name].file_size <= maximum,
                 "MISSING_OR_OVERSIZED_QUALIFICATION_MEMBER")
            raw = z.read(members[name])
            need(len(raw) == members[name].file_size, "ZIP_MEMBER_SIZE_CHANGED")
            return raw
        qualified_raw = data(prefix + "qualification.json")
        need(hashlib.sha256(qualified_raw).hexdigest() == request["qualification_sha256"], "QUALIFICATION_HASH_CHANGED")
        qualified = decode(qualified_raw)
        claim = read(a.staging / "submission/claim.json")
        need(qualified["status"] == "exact_local_qualification_passed" and
             qualified["candidate_source_tree_sha256"] == CANDIDATE_SHA and qualified["claim"] == claim == request["claim"] and
             qualified["contract_head"] == request["contract_head"], "QUALIFICATION_NOT_FOR_THIS_SOURCE")
        wrapper = decode(data("final-ae01/RESULT.json"))
        need(wrapper["status"] == "ACTUAL_HOSTED_SOURCE_QUALIFICATION_PASSED" and
             wrapper["qualification_sha256"] == request["qualification_sha256"] and
             wrapper["candidate_source_tree_sha256"] == CANDIDATE_SHA, "ACTUAL_FINAL_WRAPPER_NOT_PASSED")
        put("qualification.json", qualified_raw)
        for key in ("full_solution_build", "final_allowed_axiom_audit", "source_policy"):
            gate = qualified[key]
            need(gate["exit_code"] == 0 and gate["candidate_source_tree_sha256"] == CANDIDATE_SHA,
                 "QUALIFICATION_GATE_NOT_PASSED")
            for file_key, hash_key in (("log_file", "log_sha256"), ("stdout_file", "stdout_sha256"), ("stderr_file", "stderr_sha256")):
                name = gate[file_key]
                need(isinstance(name, str) and name and PurePosixPath(name).name == name and
                     re.fullmatch("[0-9a-f]{64}", gate[hash_key]) is not None, "INVALID_GATE_LOG")
                raw = data(prefix + name)
                need(hashlib.sha256(raw).hexdigest() == gate[hash_key], "ACTUAL_GATE_LOG_CHANGED")
                put(name, raw)
        audit = qualified["final_allowed_axiom_audit"]
        rows = audit["declarations"]
        need(set(audit["dependencies"]) <= ALLOWED and audit["all_required_declarations_checked"] is True and
             len(rows) == 5 and {r["name"] for r in rows} == REQUIRED, "CERTIFICATE_EXPORTS_CHANGED")
        for row in rows:
            need(row["exact_type_checked"] is True and row["axioms_checked"] is True and
                 isinstance(row["expected_type"], str) and row["expected_type"] and
                 set(row["dependencies"]) <= ALLOWED, "DISALLOWED_OR_UNCHECKED_CERTIFICATE")
        for name, wanted_hash in (("full-solution-build-receipt.json", qualified["full_build_receipt_sha256"]),
                                  ("final-axiom-audit-receipt.json", qualified["final_audit_receipt_sha256"])):
            raw = data(prefix + name)
            need(hashlib.sha256(raw).hexdigest() == wanted_hash, "ORIGINAL_GATE_RECEIPT_CHANGED")
            put(name, raw)
        put("source-policy-receipt.json", data(prefix + "source-policy-receipt.json"))
        manifest = read(final / "FINAL-SOURCE-MANIFEST.json")
        for row in manifest["files"]:
            raw = data("final-source/submission/" + row["path"], 8 * 1024**2)
            need(len(raw) == row["bytes"] and hashlib.sha256(raw).hexdigest() == row["sha256"] and
                 raw == (a.staging / "submission" / row["path"]).read_bytes(), "QUALIFIED_SOURCE_MEMBER_CHANGED")
    policy = subprocess.run(["python3", str(a.contract / "verifier/check_submission.py"), str(a.staging / "submission")],
                            env=ENV, capture_output=True, text=True)
    (a.staging / "source-policy.stdout.log").write_text(policy.stdout)
    (a.staging / "source-policy.stderr.log").write_text(policy.stderr)
    need(policy.returncode == 0, "UNCHANGED_SOURCE_POLICY_FAILED")
    # The frozen live API ref is rechecked again by the unchanged secret-bearing publisher.
    with urllib.request.urlopen("https://api.yukon.org/api/benchmarks/" + BENCHMARK, timeout=30) as response:
        live = json.load(response)["benchmark"]
    need(live["id"] == BENCHMARK and live["sourceUrl"] == "https://github.com/Layr-Labs/shrincs.golf" and
         live["status"] == "open" and re.fullmatch("[0-9a-f]{40}", live["sourceRef"]) is not None,
         "LIVE_BENCHMARK_CHANGED")
    best = live.get("currentBestScoreExact") or live.get("currentBestScore")
    need(best is not None and ((claim["S"] << 26) | claim["A"]) < int(best), "CANDIDATE_NO_LONGER_IMPROVES")
    live_ref = live["sourceRef"]
    if subprocess.run(["git", "-C", str(a.contract), "cat-file", "-e", live_ref + "^{commit}"],
                      env=ENV, capture_output=True).returncode:
        subprocess.run(["git", "-C", str(a.contract), "fetch", "--depth=1", "--no-tags", "origin", live_ref],
                       env=ENV, check=True, capture_output=True)
    need(root_entries(a.contract, request["contract_head"]) == root_entries(a.contract, live_ref),
         "LIVE_TRUSTED_CONTRACT_CHANGED")
    # Freeze only the observed public API ref after all qualification/source checks.
    # The other reviewed fields stay identical, and the original request is preserved.
    shutil.copy2(a.request, a.staging / "request.before-live-ref.json")
    request["live_benchmark_source_ref"] = live_ref
    a.request.write_text(json.dumps(request, indent=2) + "\n")
    save(a.staging / "source-reconstruction.json", {
        "kind": "SOURCE_RECONSTRUCTION_BOUND_TO_ACTUAL_HOSTED_QUALIFICATION",
        "contract_head": request["contract_head"], "candidate_base_head": PUBLIC,
        "source_research_commit": SOURCE, "candidate_source_tree_sha256": CANDIDATE_SHA,
        "candidate_source_files": 989, "claim": claim, "source_policy_exit_code": 0,
        "all_published_git_blob_ids_match": True,
        "published_git_identity_scope": "Actual public809 source blobs and pinned published input archives/manifests; not 87 separately committed candidate files",
        "published_input_git_blobs": published,
        "local_qualification_bound_to_source": True,
        "qualified_source_receipt_sha256": request["qualification_sha256"],
        "qualification_run": request["qualification_run"], "qualification_artifact": wanted,
        "live_benchmark_source_ref": live_ref, "live_best_score": best,
        "request_sha256": sha(a.request), "compiler_executed": False,
        "official_acceptance_observed": False})

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("fetch", "stage"))
    for name in ("request", "inputs", "evidence", "staging", "contract", "public-source"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("request", "inputs", "evidence", "staging", "contract", "public_source"):
        setattr(a, name, getattr(a, name).resolve())
    if a.mode == "fetch":
        fetch_artifact(a)
    else:
        os.environ.clear()
        os.environ.update(ENV)
        stage(a)

if __name__ == "__main__":
    main()
