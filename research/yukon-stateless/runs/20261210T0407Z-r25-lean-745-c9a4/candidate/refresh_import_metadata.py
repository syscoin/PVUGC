#!/usr/bin/env python3
"""Freeze two checked import-only repairs; no compiler or shared-source writes."""
from pathlib import Path
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PACKAGE = HERE / "submission"
CHECKOUT = ROOT / "checkout"
STAGE = ROOT / "submit745"
OLD = "bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4"
NEW = "d5e6a19c3a192d33788f61c53cd9f8bfafbbd856a6287e0b6bd688b1b81deb90"
BASE = "fce6f70653e4b22ac2587a5040e8b982af950bba"
CONTRACT = "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2"
FIXES = {
    "ShrincsGolfCandidate/Match/PairLaw.lean": ["Mathlib.Logic.Equiv.Fin.Basic"],
    "ShrincsGolfCandidate/Match/PairEval.lean": ["Mathlib.Data.ZMod.Basic", "Mathlib.Data.List.GetD", "Mathlib.Tactic.LinearCombination"],
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return json.loads(path.read_text())

def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")

def tree(hashes):
    return sha("".join(p + "\0" + hashes[p] + "\n" for p in sorted(hashes)).encode())

def git(*args, cwd=CHECKOUT):
    return subprocess.check_output(["git", *args], cwd=cwd)

def files(root):
    result = {}
    for p in sorted(root.rglob("*")):
        assert not p.is_symlink(), p
        if p.is_file():
            result[p.relative_to(root).as_posix()] = sha(p.read_bytes())
    return result

def body(data):
    lines = data.splitlines(keepends=True)
    while lines and (lines[0].startswith(b"import ") or not lines[0].strip()):
        lines.pop(0)
    return b"".join(lines)

def closure(roots, modules):
    visited = set()
    stack = list(roots)
    while stack:
        m = stack.pop()
        if m in visited:
            continue
        assert m in modules, m
        visited.add(m)
        stack.extend(d for d in imports(modules[m]) if d.startswith("ShrincsGolfCandidate."))
    return visited

def imports(path):
    return re.findall(r"^import\s+([A-Za-z0-9_.]+)\s*$", path.read_text(), re.M)

def replace_once(text, old, new):
    assert text.count(old) == 1, (old[:100], text.count(old))
    return text.replace(old, new)

def main():
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    old_map = read(HERE / "all-source-hashes.json")
    assert tree(old_map) == OLD
    current = files(PACKAGE)
    assert tree(current) == NEW and len(current) == 978
    assert set(current) == set(old_map)
    changed = sorted(p for p in current if current[p] != old_map[p])
    assert changed == sorted(FIXES)
    assert all((CHECKOUT / p).read_bytes() == (PACKAGE / p).read_bytes() for p in current)
    history = HERE / "history" / OLD
    assert not history.exists(), "Freeze already recorded; inspect rather than rerun"
    history.mkdir(parents=True)
    prior_metadata = ["inputs-manifest.json", "all-source-hashes.json", "changed-files.json", "status.json", "policy-result.json", "reconstruction-result.json", "common-security-comparison.json", "public-draft-check.json", "README.md", "upstream-note.draft.md", "upstream-dependencies-draft.json", "dependencies.all-sources.draft.json", "dependencies.deferred.draft.json", "UPSTREAM_ATTRIBUTION_DRAFT.md"]
    for name in prior_metadata:
        shutil.copyfile(HERE / name, history / name)
    shutil.copyfile(ROOT / "submit745-staging-receipt.json", history / "submit745-staging-receipt.json")
    runtime_path = ROOT / "toolchain/retarget745-runtime-success.json"
    runtime_raw = runtime_path.read_bytes()
    runtime = json.loads(runtime_raw)
    archive_path = ROOT / "cache-checkpoints/MANIFEST.json"
    archive_raw = archive_path.read_bytes()
    archive = json.loads(archive_raw)
    assert runtime["source_tree_sha256"] == archive["source_tree_sha256"] == OLD
    for name, expected in archive["config_hashes_only"].items():
        assert sha((CHECKOUT / name).read_bytes()) == expected, name
    for dependency in archive["dependency_pins"]:
        path = CHECKOUT / ".lake/packages" / dependency["name"]
        assert git("rev-parse", "HEAD", cwd=path).decode().strip() == dependency["revision"]
        subprocess.run(["git", "diff", "--quiet", "HEAD"], cwd=path, check=True)
    for name in ("lean", "lake"):
        assert sha((ROOT / "toolchain/lean-4.33.1-linux/bin" / name).read_bytes()) == archive["compiler"][name + "_binary_sha256"]
    cfg = read(HERE / "inputs-manifest.json")
    repairs = []
    for p, extra in FIXES.items():
        base = git("show", f"{BASE}:submission/{p}")
        data = (PACKAGE / p).read_bytes()
        assert sha(base) == old_map[p]
        prefix = "".join("import " + m + "\n" for m in extra).encode()
        assert data == prefix + base and body(base) == body(data)
        stem = Path(p).stem.lower()
        receipt = read(ROOT / f"toolchain/{stem}-header-pass.json")
        assert receipt["status"] == "passed" and receipt["source_sha256"] == sha(data)
        target = HERE / "inputs" / p
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        item = {"target": p, "snapshot": "inputs/" + p, "snapshot_sha256": sha(data), "base_sha256": sha(base), "source": "submission/" + p, "source_sha256": sha(data), "transform": "Prepend direct imports required by the unchanged proof body after umbrella imports were narrowed.", "added_imports": extra, "all_prior_bytes_preserved": True, "proof_body_sha256": sha(body(base)), "status": "passed exact qualified module build", "compile_receipt": f"toolchain/{stem}-header-pass.json"}
        cfg["overrides"].append(item)
        repairs.append({"path": p, "previous_sha256": sha(base), "current_sha256": sha(data), "added_imports": extra, "bytes_added": len(prefix), "all_prior_bytes_preserved": True, "proof_body_unchanged": True, "proof_body_sha256": sha(body(base)), "compile_receipt": item["compile_receipt"], "compile_receipt_sha256": sha((ROOT / item["compile_receipt"]).read_bytes())})
    checked_runtime = {x["module"] for x in runtime["checked_modules"]}
    original_headers = {"SearchAll", "SearchChernoff", "SearchNode", "SearchProb"}
    for item in cfg["overrides"]:
        module = item["target"].removesuffix(".lean").replace("/", ".")
        item["source"] = "submission/" + item["target"]
        if module in checked_runtime:
            item["status"] = "exact source checked in historical runtime receipt; unchanged source/dependency closure attested separately"
            item["compile_receipt"] = "toolchain/retarget745-runtime-success.json"
        elif Path(item["target"]).stem in original_headers:
            item["status"] = "passed exact qualified header build; original proof body unchanged"
            item["transform"] = "Narrow umbrella imports to explicit prerequisites; preserve original proof body."
        elif item["target"] not in FIXES:
            item["status"] = "whole-certificate continuation build pending"
    cfg["overrides"].sort(key=lambda x: x["target"])
    cfg["current_source_tree_sha256"] = NEW
    cfg["header_only_source_refresh_utc"] = now
    save(HERE / "inputs-manifest.json", cfg)
    script = HERE / "reconstruct.py"
    script.write_text(script.read_text().replace("Reconstruct the verifier-only combination", "Reconstruct the signer/verifier prefix-dictionary candidate"))
    prepare = HERE / "prepare_draft.py"
    text = prepare.read_text()
    needle = '\np = DEST / "Solution.lean"\n'
    addition = '''\n# Later concrete consumer checks required these direct imports. Preserve bodies.\nfor name, modules in {\n    "PairLaw": ["Mathlib.Logic.Equiv.Fin.Basic"],\n    "PairEval": ["Mathlib.Data.ZMod.Basic", "Mathlib.Data.List.GetD", "Mathlib.Tactic.LinearCombination"],\n}.items():\n    p = DEST / "ShrincsGolfCandidate/Match" / (name + ".lean")\n    before = p.read_bytes()\n    after = "".join("import " + module + "\\n" for module in modules).encode() + before\n    assert body(before) == body(after)\n    p.write_bytes(after)\n'''
    prepare.write_text(replace_once(text, needle, addition + needle))
    with tempfile.TemporaryDirectory(prefix="r25-header-reconstruct-", dir=ROOT / "transport") as temp:
        fresh = Path(temp) / "submission"
        run = subprocess.run(["python3", str(script), "--checkout", str(CHECKOUT), "--output", str(fresh)], check=True, text=True, capture_output=True)
        rebuilt = files(fresh)
        assert rebuilt == current
        report = read(Path(temp) / "changed-files.json")
        assert report["unchanged_files"] == 959 and len(report["changes"]) == 19
        for name in ["changed-files.json", "all-source-hashes.json"]:
            shutil.copyfile(Path(temp) / name, HERE / name)
    source_bytes = sum((PACKAGE / p).stat().st_size for p in current)
    policy_run = subprocess.run(["python3", "-B", str(CHECKOUT / "verifier/check_submission.py"), str(PACKAGE)], text=True, capture_output=True, check=True)
    policy = json.loads(policy_run.stdout)
    assert policy["ok"] and policy["files"] == 989 and policy["bytes"] == source_bytes
    save(HERE / "policy-result.json", policy)
    prior732 = read(ROOT / "retarget732/all-source-hashes.json")
    assert files(ROOT / "retarget732/submission") == prior732
    save(HERE / "reconstruction-result.json", {"ok": True, "recorded_utc": now, "all_files_match": True, "candidate_source_tree_sha256": NEW, "source_files": len(current), "all_selected_files_match_shared_overlay": True, "active_732_manifest_still_matches": True, "previous_source_tree_sha256": OLD, "frozen_helper_overrides": len(cfg["overrides"]), "source_policy": policy})
    modules = {p.removesuffix(".lean").replace("/", "."): PACKAGE / p for p in current if p.startswith("ShrincsGolfCandidate/") and p.endswith(".lean")}
    runtime_closure = closure(checked_runtime, modules)
    assert len(runtime_closure) == 52
    archive_roots = {x["module"] for x in archive["module_records"]}
    archive_closure = closure(archive_roots, modules)
    assert archive_closure == archive_roots and len(archive_closure) == 402
    def closure_hashes(names):
        return {m: current[m.replace(".", "/") + ".lean"] for m in sorted(names)}
    for names in (runtime_closure, archive_closure):
        assert all(current[m.replace(".", "/") + ".lean"] == old_map[m.replace(".", "/") + ".lean"] for m in names)
    for item in runtime["checked_modules"]:
        assert current[item["module"].replace(".", "/") + ".lean"] == item["source_sha256"]
    for item in archive["module_records"]:
        assert current[item["source_path"]] == item["source_sha256"]
        assert sorted(d for d in imports(modules[item["module"]]) if d.startswith("ShrincsGolfCandidate.")) == sorted(item["candidate_dependencies"])
    continuity = {"kind": "source-only continuity attestation; not a complete certificate", "recorded_utc": now, "previous_source_tree_sha256": OLD, "current_source_tree_sha256": NEW, "candidate_source_files": len(current), "unchanged_source_files_since_previous_tree": 976, "changed_sources": repairs, "runtime_receipt": "toolchain/retarget745-runtime-success.json", "runtime_receipt_sha256": sha(runtime_raw), "runtime_candidate_dependency_closure_unchanged": True, "checked_runtime_modules": 14, "candidate_source_dependency_closure_count": len(runtime_closure), "runtime_candidate_dependency_source_hashes": closure_hashes(runtime_closure), "archive_candidate_dependency_closure_unchanged": True, "archive_candidate_dependency_closure_count": len(archive_closure), "archive_manifest_sha256": sha(archive_raw), "archive_source_tree_sha256": OLD, "archive_sha256": "4e49a7315d914d0342402e9a5f34534d0d1ef919b162ef2ff691f29430207873", "archive_candidate_dependency_source_hashes": closure_hashes(archive_closure), "historical_receipts_preserved_byte_identical": True, "compiler_and_dependency_pins_unchanged": True, "bounded_consumer_batch_receipt": "toolchain/bounded-light-batch-success.json", "bounded_consumer_batch_receipt_sha256": sha((ROOT / "toolchain/bounded-light-batch-success.json").read_bytes()), "source_policy_passed_on_current_tree": True, "full_certificate_checked": False, "final_certificate_axiom_audit_checked": False, "official_acceptance": False, "limits": "Earlier component/cache records retain their original whole-tree identity. Their candidate source and import closures are unchanged here. Normal Lake hash validation, complete Solution compilation, and final axiom audit remain required; this attestation creates no compiler artifact or acceptance receipt."}
    assert runtime_path.read_bytes() == runtime_raw and archive_path.read_bytes() == archive_raw
    save(HERE / "runtime-source-continuity.json", continuity)
    common = closure(["ShrincsGolfCandidate.Match.TopP", "ShrincsGolfCandidate.Match.SearchP6"], modules)
    assert len(common) == 754 and not any(".Machine." in m for m in common)
    common_changes = []
    for item in report["changes"]:
        module = item["path"].removesuffix(".lean").replace("/", ".")
        if module in common:
            before = git("show", f"{BASE}:submission/{item['path']}")
            after = (PACKAGE / item["path"]).read_bytes()
            assert body(before) == body(after)
            common_changes.append({"module": module, "base_sha256": sha(before), "current_sha256": sha(after), "proof_body_unchanged": True, "proof_body_sha256": sha(body(after)), "shared_overlay_matches_current": True})
    assert len(common_changes) == 6
    save(HERE / "common-security-comparison.json", {"recorded_utc": now, "pending_head": BASE, "candidate_source_tree_sha256": NEW, "common_security_closure_count": len(common), "machine_modules_in_common_security_closure": [], "different_common_security_modules": common_changes, "all_common_security_sources_match_shared_overlay": True, "all_non_header_proof_bodies_unchanged_from_base": True, "historical_four_header_comparison": "history/" + OLD + "/common-security-comparison.json", "later_consumer_header_fixes": sorted(FIXES)})
    # Refresh only authorized staged source files, then verify every source byte.
    assert files(STAGE / "submission") == old_map
    for p in FIXES:
        shutil.copyfile(PACKAGE / p, STAGE / "submission" / p)
    assert files(STAGE / "submission") == current
    staging = read(ROOT / "submit745-staging-receipt.json")
    assert git("rev-parse", "HEAD", cwd=STAGE).decode().strip() == BASE
    changed_stage = git("diff", "--name-only", BASE, cwd=STAGE).decode().splitlines()
    assert set(changed_stage) == {"submission/" + x["path"] for x in report["changes"]}
    subprocess.run(["git", "diff", "--check"], cwd=STAGE, check=True)
    trusted = {}
    for raw in git("ls-tree", "-rz", "--name-only", BASE, cwd=STAGE).split(b"\0"):
        if not raw or raw.startswith(b"submission/"):
            continue
        name = raw.decode()
        data = (STAGE / name).read_bytes()
        assert data == git("show", f"{BASE}:{name}", cwd=STAGE)
        assert data == git("show", f"{CONTRACT}:{name}", cwd=CHECKOUT)
        trusted[name] = sha(data)
    assert len(trusted) == 37
    assert tree(trusted) == staging["trusted_worktree_sha256"]
    stage_policy = subprocess.run(["python3", "-B", "verifier/check_submission.py", "submission"], cwd=STAGE, text=True, capture_output=True, check=True)
    assert json.loads(stage_policy.stdout) == policy
    staging.update({"refreshed_utc": now, "previous_source_tree_sha256": OLD, "source_tree_sha256": NEW, "source_manifest_sha256": sha((HERE / "all-source-hashes.json").read_bytes()), "modified_paths": sorted(changed_stage), "policy_result": policy, "source_unchanged_during_staging": files(PACKAGE) == current, "runtime_source_continuity": "retarget745/runtime-source-continuity.json", "runtime_source_continuity_sha256": sha((HERE / "runtime-source-continuity.json").read_bytes()), "previous_staging_receipt": "retarget745/history/" + OLD + "/submit745-staging-receipt.json"})
    save(ROOT / "submit745-staging-receipt.json", staging)
    status = read(HERE / "status.json")
    status["candidate_source_tree_sha256"] = NEW
    status["metadata_refreshed_utc"] = now
    status["status"] = "all 14 unchanged runtime prerequisites retain exact checked source/dependency closure; two later direct-import consumer repairs passed their bounded build; full Solution certificate, final audit, and official verification pending"
    status["policy_check"] = {"ok": True, "entries": 989, "bytes": source_bytes}
    status.pop("all_common_security_sources_match_shared_after_four_headers", None)
    status["all_common_security_sources_match_shared_after_six_header_overrides"] = True
    status["runtime_source_continuity"] = "runtime-source-continuity.json"
    status["runtime_source_continuity_sha256"] = sha((HERE / "runtime-source-continuity.json").read_bytes())
    status["runtime_prerequisites_checked"]["receipt_source_tree_sha256"] = status["runtime_prerequisites_checked"].pop("selected_source_tree_sha256")
    status["runtime_prerequisites_checked"]["current_source_tree_sha256"] = NEW
    status["runtime_prerequisites_checked"]["candidate_dependency_closure_unchanged"] = True
    status["later_header_only_repairs"] = repairs
    status["bounded_consumer_batch_passed"] = True
    status["bounded_consumer_batch_receipt"] = "toolchain/bounded-light-batch-success.json"
    save(HERE / "status.json", status)
    deps = read(HERE / "upstream-dependencies-draft.json")
    deps["candidate"]["source_tree_sha256"] = NEW
    deps["candidate"]["metadata_refreshed_utc"] = now
    save(HERE / "upstream-dependencies-draft.json", deps)
    for name in ["dependencies.all-sources.draft.json", "dependencies.deferred.draft.json"]:
        data = read(HERE / name)
        for item in data:
            if item["submissionId"] != "b813b94b-eb5c-4f07-b6b6-73ca58d63d55":
                continue
            item["evidence"] = item["evidence"].replace("961 are byte-identical to this exact base and 17 are modified", "959 are byte-identical to this exact base and 19 are modified")
            old = "The source-tree manifest at syscoin/PVUGC commit 521f7ab5a2ddaed80d3baa1a9c702e66281a3680, run 20261210T0407Z-r25-lean-745-c9a4, records all file hashes."
            new = "The historical runtime-source manifest is published at syscoin/PVUGC commit 735726671c892e1142136f34866f5c44656e9ea7, run 20261210T0407Z-r25-lean-745-c9a4. The current all-source-hashes.json records tree " + NEW + "; its only later source changes are direct imports in PairLaw and PairEval, with unchanged proof bodies and unchanged cited runtime files. runtime-source-continuity.json preserves the historical evidence identity."
            item["evidence"] = replace_once(item["evidence"], old, new)
        save(HERE / name, data)
    readme = (HERE / "README.md").read_text()
    old_paragraph = "The union of the `Match.TopP` and `Match.SearchP6` closures contains 754 candidate\nmodules and no Machine modules. Before applying our header overrides, the only\nfour source differences from the active shared closure are `SearchChernoff`,\n`SearchProb`, `SearchNode`, and `SearchAll`. Their original proof bodies are\nidentical. After applying the four checked precise headers, every common\nsecurity-source hash matches the active build. All remaining non-Machine\nsources match the #732 candidate as well. This port requires no restart of that\ncommon security compilation."
    new_paragraph = "The union of the `Match.TopP` and `Match.SearchP6` closures contains 754 candidate\nmodules and no Machine modules. Six header-only files now differ from #745:\n`SearchChernoff`, `SearchProb`, `SearchNode`, `SearchAll`, `PairLaw`, and\n`PairEval`. The first four narrow umbrella imports. The latter two add the\ndirect Mathlib imports required by concrete downstream checks after that\nnarrowing. All six original proof bodies remain byte-identical. The focused\nconsumer batch passed, and every current common source matches the shared\nbuild. The preserved #732 package remains unchanged."
    readme = replace_once(readme, old_paragraph, new_paragraph)
    readme = readme.replace(OLD, NEW).replace("961 base files unchanged", "959 base files unchanged").replace("Seventeen paths differ: eleven runtime/proof files, four import headers", "Nineteen paths differ: eleven runtime/proof files, six import headers").replace("15,021,604", f"{source_bytes:,}").replace("the fifteen changed helper sources", "the seventeen changed helper sources")
    marker = "- Every source in the preserved #732 package hash manifest was checked and still matches."
    addition = "\n- The historical runtime receipt retains tree `" + OLD + "`.\n  `runtime-source-continuity.json` verifies all 14 source hashes and their full\n  52-module candidate dependency closure are unchanged in this revision. The\n  402-module archived cache closure is unchanged too; it still requires normal\n  Lake validation. Neither continuity check is a full certificate.\n- `PairLaw` and `PairEval` passed their exact module builds after import-only\n  repairs. The coherent seven-root batch completed with exit code 0 at\n  2026-12-10 05:46:23 UTC. Historical receipts are preserved byte-for-byte."
    readme = replace_once(readme, marker, marker + addition)
    (HERE / "README.md").write_text(readme)
    attribution = (HERE / "UPSTREAM_ATTRIBUTION_DRAFT.md").read_text()
    attribution = replace_once(attribution, "Four precise\nimport headers reduce build dependencies without changing their proof bodies.", "Four precise\nimport headers reduce build dependencies without changing their proof bodies.\nTwo later consumer headers, PairLaw and PairEval, add the direct imports needed\nby their unchanged proofs; their exact builds passed. All six header changes\ncontribute zero bytes to the algorithm-size saving.")
    (HERE / "UPSTREAM_ATTRIBUTION_DRAFT.md").write_text(attribution)
    note = (HERE / "upstream-note.draft.md").read_text()
    note = note.replace("The four import-header changes described below", "The six import-header changes described below")
    note = replace_once(note, "The frozen source and recovery evidence are published in [the R25 checkpoint]", "The historical runtime-source package and recovery evidence are published in [the R25 checkpoint]")
    note = note.replace("| Public recovery checkpoint |", "| Historical runtime recovery checkpoint |")
    note = note.replace(OLD, NEW)
    paragraph = "The candidate digest is SHA-256 of the sorted records `relative_path + NUL + SHA256(file) + LF`, with paths relative to the `submission` directory. The recovery checkpoint's `candidate/all-source-hashes.json` records every file, and `candidate/reconstruct.py` recreates the complete candidate from the pinned source and frozen overrides. Its output was compared with the selected package: every file matched."
    replacement = "The candidate digest is SHA-256 of the sorted records `relative_path + NUL + SHA256(file) + LF`, with paths relative to the `submission` directory. The current `all-source-hashes.json` and frozen reconstruction inputs record every file; fresh reconstruction matched all 978 selected files. The linked historical checkpoint retains source tree `" + OLD + "`. The current revision adds only direct imports to `PairLaw` and `PairEval`; all prior proof-body bytes are preserved. `runtime-source-continuity.json` connects those exact revisions without rewriting the old component or cache receipts. The reproduction commands below explicitly apply these two later header repairs to the linked checkpoint."
    note = replace_once(note, paragraph, replacement)
    before = "Seventeen source paths differ from the immediate source, with no additions or deletions. Eleven are under `ShrincsGolfCandidate/Match/Machine`: `Img`, `ImgSign`, `Rod`, `MtExpandQ`, `TailLZ`, `SgGen`, `RestoreSign`, `VfBoot`, `SignBoot`, `VerifyTopStart`, and `VerifyTop`. Four are the import headers of `SearchChernoff`, `SearchProb`, `SearchNode`, and `SearchAll`; their proof bodies are byte-identical to the source. The remaining two are `Solution.lean` and `claim.json`, whose A literal changes from 23420 to 23418. The inherited attribution comment in `Solution.lean` is retained."
    after = before.replace("Seventeen", "Nineteen").replace("Four are the import headers of `SearchChernoff`, `SearchProb`, `SearchNode`, and `SearchAll`; their proof bodies are byte-identical to the source.", "Six are import headers: `SearchChernoff`, `SearchProb`, `SearchNode`, and `SearchAll` narrow broad dependencies; `PairLaw` and `PairEval` add explicit prerequisites identified by actual consumer build failures. All six proof bodies are byte-identical to the source. `PairLaw` imports `Mathlib.Logic.Equiv.Fin.Basic`; `PairEval` imports `Mathlib.Data.ZMod.Basic`, `Mathlib.Data.List.GetD`, and `Mathlib.Tactic.LinearCombination`.")
    note = replace_once(note, before, after)
    old = "The receipt records each module's exact source hash and the same complete source-tree digest given above. The rest of the certificate and its final axiom audit remain pending."
    new = "The receipt records each module's exact source hash and the historical whole-tree digest `" + OLD + "`. A separate source-continuity check confirms that all fourteen module sources and their complete 52-module candidate import closure are byte-identical in the current revision. The later PairLaw and PairEval repairs lie outside that closure. Their exact module checks passed in 4.2 and 4.8 seconds, and the coherent seven-root consumer batch completed successfully at 05:46:23 UTC. The 402-module archived candidate cache closure is also unchanged; ordinary Lake dependency checks remain necessary before cache reuse. Historical evidence is not relabeled as a whole build of the new tree. The complete certificate and its final axiom audit remain pending."
    note = replace_once(note, old, new)
    note = note.replace("15,021,604", f"{source_bytes:,}").replace("All 754 modules matched after four checked headers", "All 754 current modules match after six header-only changes").replace("only the seventeen changed files", "only the nineteen changed files")
    anchor = 'python3 "$R25_CANDIDATE/reconstruct.py" --checkout shrincs-check --output reconstructed/submission\n'
    patch = '''python3 - <<'PY'
from pathlib import Path
import hashlib
root = Path("reconstructed/submission/ShrincsGolfCandidate/Match")
repairs = {
    "PairLaw": ("daabccbd611cd3e3fb0e3df319604d95a22ed33059841d57954d51020f8a3d03", ["Mathlib.Logic.Equiv.Fin.Basic"]),
    "PairEval": ("6aa83353814eb2b1f744bedd71fe65253d67c008b0e5cc19ebd35d488a7336ab", ["Mathlib.Data.ZMod.Basic", "Mathlib.Data.List.GetD", "Mathlib.Tactic.LinearCombination"]),
}
for name, (expected, modules) in repairs.items():
    path = root / (name + ".lean")
    original = path.read_bytes()
    assert hashlib.sha256(original).hexdigest() == expected
    path.write_bytes("".join("import " + module + "\\n" for module in modules).encode() + original)
package = Path("reconstructed/submission")
records = []
for path in sorted(package.rglob("*")):
    if path.is_file():
        records.append(path.relative_to(package).as_posix() + "\\0" + hashlib.sha256(path.read_bytes()).hexdigest() + "\\n")
assert hashlib.sha256("".join(records).encode()).hexdigest() == "''' + NEW + '''"
PY
'''
    note = replace_once(note, anchor, anchor + patch)
    note = note.replace("The expected reconstruction digest is the candidate SHA-256 above", "After the two explicit header repairs, the expected source digest is the candidate SHA-256 above")
    (HERE / "upstream-note.draft.md").write_text(note)
    # Revalidate draft payload citations against exact source bytes, without remote access.
    payloads = read(HERE / "dependencies.all-sources.draft.json")
    citations = 0
    for item in payloads:
        head = BASE if item["submissionId"] == "b813b94b-eb5c-4f07-b6b6-73ca58d63d55" else "0c97626d3503db7632b342a234f85d229a2f7b13"
        for cite in item["citations"]:
            data = (PACKAGE / cite["path"].removeprefix("submission/")).read_bytes() if cite["submissionId"] is None else git("show", f"{head}:{cite['path']}")
            assert sha(data) == cite["fileSha256"]
            assert 1 <= cite["startLine"] <= cite["endLine"] <= len(data.splitlines())
            citations += 1
    assert citations == 12
    presentation = re.search(r"```sig-golf-presentation\s*\n(.*?)\n```", note, re.S)
    assert presentation
    pres = json.loads(presentation.group(1))
    assert pres["version"] == 1 and len(pres["facts"]) == 8
    assert 5 * 1024 <= len(note.encode()) < 100 * 1024
    assert not any(x in note for x in ["/workspace/", "/home/", "durable-cache-pointer", "file_id=", "account_id="])
    assert not re.search(r"^(?:Model|Harness):", note, re.M)
    public = read(HERE / "public-draft-check.json")
    public.update({"metadata_refreshed_utc": now, "candidate_source_tree_sha256": NEW, "source_manifest_unchanged": False, "source_manifest_matches_current_package": True, "previous_source_tree_sha256": OLD, "only_two_header_repairs_since_previous_tree": True, "source_files": 978, "source_entries": 989, "source_bytes": source_bytes, "changed_paths_from_base": 19, "unchanged_files_from_base": 959, "runtime_source_continuity": "runtime-source-continuity.json", "runtime_source_continuity_sha256": sha((HERE / "runtime-source-continuity.json").read_bytes()), "historical_recovery_checkpoint_source_tree_sha256": OLD, "recovery_commands_apply_later_header_repairs": True, "current_public_checkpoint_pending": True})
    for entry in public["files"]:
        raw = (HERE / entry["file"]).read_bytes()
        entry.update({"bytes": len(raw), "sha256": sha(raw)})
    save(HERE / "public-draft-check.json", public)
    assert files(PACKAGE) == current and files(STAGE / "submission") == current
    assert runtime_path.read_bytes() == runtime_raw and archive_path.read_bytes() == archive_raw
    result = {"ok": True, "recorded_utc": now, "previous_source_tree_sha256": OLD, "current_source_tree_sha256": NEW, "source_files": 978, "source_entries": 989, "source_bytes": source_bytes, "changed_paths_from_base": 19, "unchanged_files_from_base": 959, "frozen_helper_overrides": 17, "runtime_candidate_dependency_closure": 52, "archive_candidate_dependency_closure": 402, "source_policy_passed": True, "fresh_reconstruction_matches": True, "staging_matches": True, "shared_overlay_matches": True, "trusted_files_unchanged": True, "compiler_started": False, "historical_receipts_preserved": True, "note_sha256": sha((HERE / "upstream-note.draft.md").read_bytes()), "final_runner_preflight_pending_tree_update": True}
    save(HERE / "import-refresh-result.json", result)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
