#!/usr/bin/env python3
"""Freeze checked bounded PairEJ3 sources, without invoking any compiler."""
from pathlib import Path
import datetime
import json
import re
import shutil
import subprocess
import tempfile
from refresh_import_metadata import sha, tree, files, git, closure, imports, body, save, read, replace_once

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PACKAGE = HERE / "submission"
CHECKOUT = ROOT / "checkout"
STAGE = ROOT / "submit745"
OLD = "d5e6a19c3a192d33788f61c53cd9f8bfafbbd856a6287e0b6bd688b1b81deb90"
NEW = "43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8"
RUNTIME = "bcf5c5e89e185d36c7416e42f14120f23a140c3283bf4b4fceef50637f0df2f4"
BASE = "fce6f70653e4b22ac2587a5040e8b982af950bba"
CONTRACT = "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2"

def main():
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    old_map = read(HERE / "all-source-hashes.json")
    current = files(PACKAGE)
    assert tree(old_map) == OLD and tree(current) == NEW
    assert len(current) == 982 and len(old_map) == 978
    adoption_path = ROOT / "toolchain/pairej3-bounded-adoption.json"
    adoption_raw = adoption_path.read_bytes()
    adoption = json.loads(adoption_raw)
    assert adoption["previous_source_tree_sha256"] == OLD
    assert adoption["new_source_tree_sha256"] == NEW
    changes = adoption["changed_sources"]
    changed = sorted(p for p in current if current[p] != old_map.get(p))
    assert changed == sorted(x["path"] for x in changes) and len(changed) == 5
    assert set(old_map) <= set(current)
    assert all((CHECKOUT / p).read_bytes() == (PACKAGE / p).read_bytes() for p in current)
    assert all(current[p] == old_map[p] for p in old_map if "/Machine/" in p or p in ["Solution.lean", "claim.json"])
    history = HERE / "history" / OLD
    assert not history.exists(), "Already frozen; inspect rather than rerun"
    history.mkdir(parents=True)
    for p in HERE.iterdir():
        if p.is_file() and p.suffix in [".json", ".md"]:
            shutil.copyfile(p, history / p.name)
    for p in [ROOT / "submit745-staging-receipt.json", ROOT / "decoder/Retarget745FinalAxioms.prepared.json", ROOT / "decoder/FINAL_CERTIFICATE_AUDIT.md"]:
        shutil.copyfile(p, history / p.name)
    prior_continuity = read(HERE / "runtime-source-continuity.json")
    runtime_path = ROOT / "toolchain/retarget745-runtime-success.json"
    runtime_raw = runtime_path.read_bytes()
    runtime = json.loads(runtime_raw)
    archive_path = ROOT / "cache-checkpoints/MANIFEST.json"
    archive_raw = archive_path.read_bytes()
    archive = json.loads(archive_raw)
    shadow_path = ROOT / "decoder/pairej3-bounded/shadow-build.json"
    shadow_raw = shadow_path.read_bytes()
    shadow = json.loads(shadow_raw)
    assert shadow["status"] == "passed" and shadow["full_proposal_and_audit"]
    assert sha(shadow_raw) == adoption["shadow_result_sha256"]
    assert len(shadow["results"]) == 6
    for result in shadow["results"]:
        data = Path(result["receipt"]).read_bytes()
        receipt = json.loads(data)
        assert sha(data) == result["receipt_sha256"] and receipt["status"] == "passed" and receipt["exit_code"] == 0
    audit_path = ROOT / "decoder/pairej3-bounded/Audit.check.json"
    audit_raw = audit_path.read_bytes()
    audit = json.loads(audit_raw)
    assert len(audit["axioms"]) == 7
    assert all(set(xs) <= {"propext", "Quot.sound", "Classical.choice"} for xs in audit["axioms"].values())
    cfg = read(HERE / "inputs-manifest.json")
    for item in changes:
        p = item["path"]
        data = (PACKAGE / p).read_bytes()
        assert sha(data) == item["new_sha256"] and old_map.get(p) == item["old_sha256"]
        raw_receipt = (ROOT / item["actual_shadow_receipt"]).read_bytes()
        receipt = json.loads(raw_receipt)
        assert receipt["inputs"]["source_sha256"] == sha(data)
        assert receipt["source_unchanged"] and receipt["direct_import_artifacts_unchanged"]
        assert receipt["status"] == "passed" and receipt["exit_code"] == 0
        target = HERE / "inputs" / p
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        cfg["overrides"].append({"target": p, "snapshot": "inputs/" + p, "snapshot_sha256": sha(data), "base_sha256": item["old_sha256"], "source": "submission/" + p, "source_sha256": sha(data), "transform": "Preserve the original PairEJ3 literal declarations and exported theorem type; prove its equality through checked bounded blocks and rows.", "status": "passed exact shadow module build and complete seven-export component axiom audit; normal selected Lake build separately pending", "compile_receipt": item["actual_shadow_receipt"], "compile_receipt_sha256": sha(raw_receipt), "component_audit_receipt": "decoder/pairej3-bounded/Audit.check.json", "component_audit_receipt_sha256": sha(audit_raw), "original_attribution_preserved": True})
    cfg["overrides"].sort(key=lambda x:x["target"])
    cfg["current_source_tree_sha256"] = NEW
    cfg["bounded_pairproof_refresh_utc"] = now
    save(HERE / "inputs-manifest.json", cfg)
    prepare = HERE / "prepare_draft.py"
    addition = '''\n# The later bounded PairEJ3 proof is replayed from its exact checked frozen sources.\nproof_inputs = json.loads((HERE / "inputs-manifest.json").read_text())\nfor info in proof_inputs["overrides"]:\n    if not info["target"].startswith("ShrincsGolfCandidate/S2795/PairEJ3"):\n        continue\n    path = DEST / info["target"]\n    if info["base_sha256"] is None:\n        assert not path.exists()\n    else:\n        assert hashlib.sha256(path.read_bytes()).hexdigest() == info["base_sha256"]\n    data = (HERE / info["snapshot"]).read_bytes()\n    assert hashlib.sha256(data).hexdigest() == info["snapshot_sha256"]\n    path.parent.mkdir(parents=True, exist_ok=True)\n    path.write_bytes(data)\n'''
    prepare.write_text(replace_once(prepare.read_text(), '\np = DEST / "Solution.lean"\n', addition + '\np = DEST / "Solution.lean"\n'))
    with tempfile.TemporaryDirectory(prefix="r25-pairproof-reconstruct-", dir=ROOT / "transport") as temp:
        fresh = Path(temp) / "submission"
        subprocess.run(["python3", str(HERE / "reconstruct.py"), "--checkout", str(CHECKOUT), "--output", str(fresh)], text=True, capture_output=True, check=True)
        assert files(fresh) == current
        report = read(Path(temp) / "changed-files.json")
        assert report["unchanged_files"] == 958 and len(report["changes"]) == 24
        assert sum(x["action"] == "added" for x in report["changes"]) == 4
        for name in ["changed-files.json", "all-source-hashes.json"]:
            shutil.copyfile(Path(temp) / name, HERE / name)
    size = sum((PACKAGE / p).stat().st_size for p in current)
    policy_run = subprocess.run(["python3", "-B", str(CHECKOUT / "verifier/check_submission.py"), str(PACKAGE)], text=True, capture_output=True, check=True)
    policy = json.loads(policy_run.stdout)
    assert policy["ok"] and policy["files"] == 993 and policy["bytes"] == size
    save(HERE / "policy-result.json", policy)
    save(HERE / "reconstruction-result.json", {"ok": True, "recorded_utc": now, "all_files_match": True, "candidate_source_tree_sha256": NEW, "source_files": 982, "all_selected_files_match_shared_overlay": True, "previous_source_tree_sha256": OLD, "frozen_helper_overrides": 22, "source_policy": policy})
    modules = {p.removesuffix(".lean").replace("/", "."): PACKAGE / p for p in current if p.startswith("ShrincsGolfCandidate/") and p.endswith(".lean")}
    runtime_closure = closure([x["module"] for x in runtime["checked_modules"]], modules)
    archive_closure = closure([x["module"] for x in archive["module_records"]], modules)
    assert len(runtime_closure) == 52 and len(archive_closure) == 402
    runtime_manifest = read(HERE / "history" / RUNTIME / "all-source-hashes.json")
    for names in [runtime_closure, archive_closure]:
        assert all(current[m.replace(".", "/") + ".lean"] == runtime_manifest[m.replace(".", "/") + ".lean"] for m in names)
    for item in runtime["checked_modules"]:
        assert current[item["module"].replace(".", "/") + ".lean"] == item["source_sha256"]
    for item in archive["module_records"]:
        assert current[item["source_path"]] == item["source_sha256"]
        assert sorted(d for d in imports(modules[item["module"]]) if d.startswith("ShrincsGolfCandidate.")) == sorted(item["candidate_dependencies"])
    prior_batch_path = ROOT / "toolchain/bounded-light-batch-success.json"
    prior_batch_raw = prior_batch_path.read_bytes()
    batch = json.loads(prior_batch_raw)
    consumer_roots = [m.removeprefix("+") for m in batch["build_status"]["command"] if m.startswith("+")]
    consumer_closure = closure(consumer_roots, modules)
    assert len(consumer_closure) == 20
    assert all(current[m.replace(".", "/") + ".lean"] == old_map[m.replace(".", "/") + ".lean"] for m in consumer_closure)
    pair_closure = closure(["ShrincsGolfCandidate.Match.PairLaw", "ShrincsGolfCandidate.Match.PairEval"], modules)
    assert len(pair_closure) == 5
    for name, expected in archive["config_hashes_only"].items():
        assert sha((CHECKOUT / name).read_bytes()) == expected
    for d in archive["dependency_pins"]:
        p = CHECKOUT / ".lake/packages" / d["name"]
        assert git("rev-parse", "HEAD", cwd=p).decode().strip() == d["revision"]
        subprocess.run(["git", "diff", "--quiet", "HEAD"], cwd=p, check=True)
    for name in ["lean", "lake"]:
        assert sha((ROOT / "toolchain/lean-4.33.1-linux/bin" / name).read_bytes()) == archive["compiler"][name + "_binary_sha256"]
    continuity = dict(prior_continuity)
    continuity.update({"recorded_utc": now, "previous_source_tree_sha256": OLD, "current_source_tree_sha256": NEW, "runtime_receipt_source_tree_sha256": RUNTIME, "candidate_source_files": 982, "unchanged_source_files_since_previous_tree": 977, "changed_sources": changes, "source_revisions_since_runtime": [RUNTIME, OLD, NEW], "runtime_candidate_dependency_closure_unchanged": True, "archive_candidate_dependency_closure_unchanged": True, "runtime_receipt_sha256": sha(runtime_raw), "archive_manifest_sha256": sha(archive_raw), "previous_continuity_receipt": "history/" + OLD + "/runtime-source-continuity.json", "previous_continuity_receipt_sha256": sha((history / "runtime-source-continuity.json").read_bytes()), "prior_consumer_batch_source_tree_sha256": OLD, "prior_consumer_batch_receipt_sha256": sha(prior_batch_raw), "prior_consumer_batch_candidate_dependency_closure_unchanged": True, "prior_consumer_batch_candidate_dependency_closure_count": 20, "prior_consumer_batch_candidate_dependency_source_hashes": {m:current[m.replace(".", "/") + ".lean"] for m in sorted(consumer_closure)}, "pairlaw_paireval_passes_remain_source_current": True, "pairlaw_paireval_candidate_dependency_closure_count": 5, "bounded_pairproof_adoption_receipt": "toolchain/pairej3-bounded-adoption.json", "bounded_pairproof_adoption_receipt_sha256": sha(adoption_raw), "bounded_pairproof_shadow_receipt_sha256": sha(shadow_raw), "bounded_pairproof_audit_receipt_sha256": sha(audit_raw), "runtime_images_claim_and_solution_source_unchanged": True, "four_candidate_source_files_added": True, "one_candidate_proof_implementation_replaced": True, "normal_selected_pairproof_lake_build_status": "pending separate genuine Lake build", "limits": "The bounded PairEJ3 component and audit passed in an isolated object overlay. Only checked sources were adopted; no shadow compiler object or trace was copied. Earlier runtime/cache and consumer records retain their original whole-tree identities and unchanged candidate source/import closures. A normal selected Lake rebuild, complete Solution compilation, final axiom audit, and official verification remain separate requirements."})
    save(HERE / "runtime-source-continuity.json", continuity)
    common = closure(["ShrincsGolfCandidate.Match.TopP", "ShrincsGolfCandidate.Match.SearchP6"], modules)
    assert len(common) == 758
    diffs = []
    for item in report["changes"]:
        m = item["path"].removesuffix(".lean").replace("/", ".")
        if m not in common:
            continue
        diffs.append({"module": m, "base_sha256": item["base_sha256"], "current_sha256": item["candidate_sha256"], "change_kind": "checked bounded PairEJ3 component" if "/PairEJ3" in item["path"] else "header only; original proof body unchanged", "shared_overlay_matches_current": True})
    assert len(diffs) == 11
    save(HERE / "common-security-comparison.json", {"recorded_utc": now, "pending_head": BASE, "candidate_source_tree_sha256": NEW, "common_security_closure_count": 758, "previous_common_security_closure_count": 754, "machine_modules_in_common_security_closure": [], "different_common_security_modules": diffs, "all_common_security_sources_match_shared_overlay": True, "six_header_proof_bodies_unchanged_from_base": True, "bounded_pairproof_preserves_original_exports": True, "historical_comparison": "history/" + OLD + "/common-security-comparison.json"})
    assert files(STAGE / "submission") == old_map
    for p in changed:
        out = STAGE / "submission" / p
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PACKAGE / p, out)
    assert files(STAGE / "submission") == current
    staging = read(ROOT / "submit745-staging-receipt.json")
    tracked_changes = git("diff", "--name-only", BASE, cwd=STAGE).decode().splitlines()
    untracked = git("ls-files", "--others", "--exclude-standard", cwd=STAGE).decode().splitlines()
    modified = sorted(set(tracked_changes + untracked))
    assert set(modified) == {"submission/" + x["path"] for x in report["changes"]}
    assert len(untracked) == 4 and all("/PairEJ3" in p and p.endswith(".lean") for p in untracked)
    subprocess.run(["git", "diff", "--check"], cwd=STAGE, check=True)
    trusted = {}
    for raw in git("ls-tree", "-rz", "--name-only", BASE, cwd=STAGE).split(b"\0"):
        if not raw or raw.startswith(b"submission/"):
            continue
        p = raw.decode(); data = (STAGE / p).read_bytes()
        assert data == git("show", f"{BASE}:{p}", cwd=STAGE) == git("show", f"{CONTRACT}:{p}")
        trusted[p] = sha(data)
    assert len(trusted) == 37 and tree(trusted) == staging["trusted_worktree_sha256"]
    p = subprocess.run(["python3", "-B", "verifier/check_submission.py", "submission"], cwd=STAGE, text=True, capture_output=True, check=True)
    assert json.loads(p.stdout) == policy
    staging.update({"refreshed_utc": now, "previous_source_tree_sha256": OLD, "source_tree_sha256": NEW, "source_files": 982, "source_manifest_sha256": sha((HERE / "all-source-hashes.json").read_bytes()), "modified_paths": modified, "new_candidate_source_paths": untracked, "unexpected_untracked_files": [], "policy_result": policy, "runtime_source_continuity_sha256": sha((HERE / "runtime-source-continuity.json").read_bytes()), "previous_staging_receipt": "retarget745/history/" + OLD + "/submit745-staging-receipt.json"})
    save(ROOT / "submit745-staging-receipt.json", staging)
    status = read(HERE / "status.json")
    status.update({"candidate_source_tree_sha256": NEW, "metadata_refreshed_utc": now, "status": "checked runtime sources and their closure remain unchanged; bounded PairEJ3 component and seven-export audit passed in isolation and its five source files were adopted; normal selected Lake rebuild, full Solution, final audit, and official verification pending", "common_security_closure": 758, "policy_check": {"ok": True, "entries": 993, "bytes": size}, "runtime_source_continuity_sha256": sha((HERE / "runtime-source-continuity.json").read_bytes()), "bounded_pairproof_component_checked": True, "bounded_pairproof_component_axiom_audit_checked": True, "bounded_pairproof_adoption": "toolchain/pairej3-bounded-adoption.json", "bounded_pairproof_normal_lake_build": "pending", "added_candidate_files": 4})
    status["runtime_prerequisites_checked"]["current_source_tree_sha256"] = NEW
    save(HERE / "status.json", status)
    deps = read(HERE / "upstream-dependencies-draft.json")
    deps["candidate"].update({"source_tree_sha256": NEW, "metadata_refreshed_utc": now})
    save(HERE / "upstream-dependencies-draft.json", deps)
    for name in ["dependencies.all-sources.draft.json", "dependencies.deferred.draft.json"]:
        payload = read(HERE / name)
        for item in payload:
            if item["submissionId"] == "b813b94b-eb5c-4f07-b6b6-73ca58d63d55":
                item["evidence"] = item["evidence"].replace("978 source files: 959 are byte-identical to this exact base and 19 are modified, with no additions or deletions", "982 source files: 958 are byte-identical to this exact base, 20 are modified, and four bounded-proof helper modules are added, with no deletions")
                item["evidence"] = item["evidence"].replace(OLD, NEW).replace("its only later source changes are direct imports in PairLaw and PairEval, with unchanged proof bodies and unchanged cited runtime files", "later source changes add direct imports in PairLaw and PairEval and reconstruct the original PairEJ3 equality through four bounded-proof helper modules; all cited runtime files and the original PairEJ3 exported types remain unchanged")
        save(HERE / name, payload)
    readme = (HERE / "README.md").read_text()
    readme = readme.replace(OLD, NEW).replace("978 regular files, 11 directories, 989 policy entries; 959 base files unchanged", "982 regular files, 11 directories, 993 policy entries; 958 base files unchanged").replace("Nineteen paths differ: eleven runtime/proof files, six import headers,\n  `Solution.lean`, and `claim.json`; no additions or deletions.", "Twenty-four paths differ: eleven runtime/proof files, six import headers,\n  the replaced PairEJ3 proof and four added helpers, `Solution.lean`, and\n  `claim.json`; no deletions.").replace("15,021,742", f"{size:,}").replace("the seventeen changed helper sources", "the twenty-two changed or added helper sources")
    readme = readme.replace("closures contains 754 candidate", "closures contains 758 candidate")
    readme = readme.replace("Six header-only files now differ from #745:", "Six header-only files differ from #745, alongside the five-file bounded PairEJ3 proof:")
    section = "\n## Bounded PairEJ3 proof\n\nThe original finite equality is now checked through 18 owner blocks, nine\nprojection blocks, and eight outer result rows. Its original literal declarations\nand exported `tX15_eq` type are preserved. Five isolated module builds and the\nseven-export axiom audit passed on exact source hashes at 06:00:42 UTC; only\n`propext`, `Quot.sound`, and `Classical.choice` occurred. Four helper files are\nadded and the original PairEJ3 proof wrapper is replaced. This contributes no\nimage-byte or cycle change. Only source files were adopted; a genuine normal\nLake rebuild and the complete certificate remain separate pending work.\n\nThe previous d5e6 source revision is retained under `history/" + OLD + "`.\nThe earlier runtime/cache identities remain unchanged. The seven-root consumer\nbatch's 20-module candidate closure is also unchanged, preserving the PairLaw\nand PairEval passes without relabeling their receipts.\n"
    readme = replace_once(readme, "\n## Exact source and checks\n", section + "\n## Exact source and checks\n")
    (HERE / "README.md").write_text(readme)
    attribution = (HERE / "UPSTREAM_ATTRIBUTION_DRAFT.md").read_text()
    attribution += "\n## Later bounded proof restructuring\n\nThe selected package also restructures the inherited PairEJ3 finite equality\ninto checked bounded blocks and rows. Its original literal declarations and\nexported theorem type remain unchanged; original authorship and repository\nlicensing continue to apply. Four helper source files are added. This proof\nchecking change contributes zero image bytes to the claimed two-byte saving.\nThe isolated component and its seven-export axiom audit passed; the complete\nSolution certificate and final audit are still pending.\n"
    (HERE / "UPSTREAM_ATTRIBUTION_DRAFT.md").write_text(attribution)
    note = (HERE / "upstream-note.draft.md").read_text()
    note = note.replace(OLD, NEW).replace("978 selected files", "982 selected files").replace("All 978 regular files", "All 982 regular files").replace("989 entries", "993 entries").replace("15,021,742", f"{size:,}").replace("The 989 source-policy entries consist of 978 regular files", "The 993 source-policy entries consist of 982 regular files")
    note = replace_once(note, "The current revision adds only direct imports to `PairLaw` and `PairEval`; all prior proof-body bytes are preserved.", "Later revisions added direct imports to `PairLaw` and `PairEval`, then replaced the inherited PairEJ3 equality proof with bounded kernel-checked stages while preserving its original public types and literal computations. Four helper modules were added.")
    note = replace_once(note, "The reproduction commands below explicitly apply these two later header repairs to the linked checkpoint.", "The current note is accompanied by its complete frozen `candidate/` reconstruction inputs; use that bundle for the new revision. The linked historical checkpoint remains evidence for the earlier runtime milestone, not a claim that its source archive already contains these later proof changes.")
    note = note.replace("They contribute zero bytes to the algorithm-size saving.", "They contribute zero bytes to the algorithm-size saving. The bounded PairEJ3 proof restructuring likewise changes no program image or execution bound.")
    before = "Nineteen source paths differ from the immediate source, with no additions or deletions."
    note = replace_once(note, before, "Twenty-four source paths differ from the immediate source: twenty modified files and four added proof helpers, with no deletions.")
    note = replace_once(note, "The remaining two are `Solution.lean` and `claim.json`, whose A literal changes from 23420 to 23418.", "The PairEJ3 proof wrapper is replaced and four bounded-proof helpers are added. The final two paths are `Solution.lean` and `claim.json`, whose A literal changes from 23420 to 23418.")
    note = note.replace("All 754 current modules match after six header-only changes", "All 758 current modules match the shared source overlay")
    note = note.replace("The later PairLaw and PairEval repairs lie outside that closure.", "The later PairLaw, PairEval, and PairEJ3 proof changes lie outside that closure.")
    section = "\n### Bounded finite-table proof checking\n\nThe inherited `P512G.tX15_eq` theorem in PairEJ3 expresses the same finite calculation in this revision. Its `WXa`, `WXa_eq`, and `tX15` declarations are preserved textually in `PairEJ3Data`, and the exported equality keeps its original exact type. The proof is organized into 18 owner blocks of width 16, nine projection blocks of width 32, and eight outer result rows. Generic structural list equalities reconstruct the complete calculation from those separately kernel-checked pieces.\n\nAll five candidate modules and an external audit completed successfully in the isolated check at 06:00:42 UTC. The audit checked the original export types and seven complete axiom reports. The three literal exports and grouped equality use no axioms; the final theorem uses only `propext`, `Classical.choice`, and `Quot.sound`, and the owner/projection equalities use only subsets of those. The original upstream attribution and license are preserved. No additional image saving is claimed for this proof change.\n\nOnly the five checked Lean source files were adopted. The isolated object overlay, symbolic links, and compiled artifacts are excluded from the submission. A normal selected Lake rebuild is required before the complete Solution certificate and final audit. The historical seven-root consumer batch retains an unchanged 20-module candidate dependency closure, so its PairLaw and PairEval results remain source-current. The component audit is separate from the still-pending final certificate audit.\n"
    note = replace_once(note, "\n## Cycle accounting: semantic proof bounds\n", section + "\n## Cycle accounting: semantic proof bounds\n")
    note = replace_once(note, "| Complete local `Solution.lean` certificate |", "| Bounded PairEJ3 component and seven-export audit | Passed in isolation | Original exports retained; only permitted axioms |\n| Complete local `Solution.lean` certificate |")
    start = note.index("Use a fresh working directory. The commands below")
    end = note.index("\nTo reproduce the complete verification workflow locally", start)
    reproduction = '''Use the `candidate/` directory accompanying this exact draft and frozen manifest. The historical public checkpoint above records the earlier runtime stage; it does not contain the later bounded PairEJ3 files. Current publication of the refreshed package is a separate checkpoint step. The following commands contain no machine-specific paths and do not depend on any compiled cache:

```sh
git clone https://github.com/Layr-Labs/shrincs.golf.git shrincs-check
git -C shrincs-check checkout --detach 3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2
git -C shrincs-check fetch origin fce6f70653e4b22ac2587a5040e8b982af950bba
R25_CANDIDATE=./candidate
python3 "$R25_CANDIDATE/reconstruct.py" --checkout shrincs-check --output reconstructed/submission
python3 shrincs-check/verifier/check_submission.py reconstructed/submission
```

The expected reconstructed source digest is `''' + NEW + '''`; the expected policy result is `ok: true`, 993 entries and ''' + f"{size:,}" + ''' bytes. The script validates the exact base Git tree and every frozen override hash before writing all 982 files. The twenty-two frozen helper overrides include the five checked PairEJ3 sources. No compiled object, credential, or private cache pointer is needed to reproduce the candidate.
'''
    note = note[:start] + reproduction + note[end:]
    (HERE / "upstream-note.draft.md").write_text(note)
    public = read(HERE / "public-draft-check.json")
    public.update({"metadata_refreshed_utc": now, "candidate_source_tree_sha256": NEW, "previous_source_tree_sha256": OLD, "source_files": 982, "source_entries": 993, "source_bytes": size, "changed_paths_from_base": 24, "unchanged_files_from_base": 958, "added_files_from_base": 4, "runtime_source_continuity_sha256": sha((HERE / "runtime-source-continuity.json").read_bytes()), "current_public_checkpoint_pending": True, "recovery_uses_current_frozen_candidate_bundle": True, "bounded_pairproof_component_and_audit_passed": True})
    public.pop("only_two_header_repairs_since_previous_tree", None)
    public.pop("recovery_commands_apply_later_header_repairs", None)
    assert 5*1024 <= len(note.encode()) < 100*1024
    pres = json.loads(re.search(r"```sig-golf-presentation\s*\n(.*?)\n```", note, re.S).group(1))
    assert pres["version"] == 1 and len(pres["facts"]) == 8
    assert not any(x in note for x in ["/workspace/", "/home/", "durable-cache-pointer", "file_id=", "account_id="])
    for item in public["files"]:
        raw = (HERE / item["file"]).read_bytes(); item.update({"bytes": len(raw), "sha256": sha(raw)})
    save(HERE / "public-draft-check.json", public)
    # Refresh only final-audit preparation identity; its Lean source and runner stay unchanged.
    prepared = ROOT / "decoder/Retarget745FinalAxioms.prepared.json"
    doc = ROOT / "decoder/FINAL_CERTIFICATE_AUDIT.md"
    pins = read(prepared)
    assert pins["candidate_source_tree_sha256"] == OLD
    doc.write_text(replace_once(doc.read_text(), OLD, NEW))
    pins.update({"candidate_source_tree_sha256": NEW, "previous_prepared_source_tree_sha256": OLD, "metadata_refreshed_utc": now, "metadata_refresh_reason": "Bounded PairEJ3 component source adoption; Solution and final audit Lean source unchanged; actual final audit not run"})
    pins["prepared_files_sha256"]["decoder/FINAL_CERTIFICATE_AUDIT.md"] = sha(doc.read_bytes())
    save(prepared, pins)
    audit_preflight = subprocess.run(["python3", str(ROOT / "decoder/run_final_axiom_audit.py"), "--preflight"], cwd=ROOT, text=True, capture_output=True, check=True)
    assert json.loads(audit_preflight.stdout)["audit_executed"] is False
    save(HERE / "final-source-preflight.json", {"recorded_utc": now, "candidate_source_tree_sha256": NEW, "source_only": True, "compiler_started": False, "audit_executed": False, "full_certificate_checked": False, "audit_source_preflight": json.loads(audit_preflight.stdout), "solution_source_preflight": "pending toolchain runner TREE refresh"})
    assert files(PACKAGE) == current and files(STAGE / "submission") == current
    assert runtime_path.read_bytes() == runtime_raw and archive_path.read_bytes() == archive_raw and prior_batch_path.read_bytes() == prior_batch_raw
    result = {"ok": True, "recorded_utc": now, "previous_source_tree_sha256": OLD, "current_source_tree_sha256": NEW, "source_files": 982, "source_entries": 993, "source_bytes": size, "changed_paths_from_base": 24, "modified_base_files": 20, "added_candidate_files": 4, "unchanged_files_from_base": 958, "frozen_helper_overrides": 22, "runtime_candidate_dependency_closure": 52, "archive_candidate_dependency_closure": 402, "prior_consumer_batch_candidate_dependency_closure": 20, "source_policy_passed": True, "fresh_reconstruction_matches": True, "staging_matches": True, "shared_overlay_matches": True, "trusted_files_unchanged": True, "historical_receipts_preserved": True, "compiler_started": False, "note_sha256": sha((HERE / "upstream-note.draft.md").read_bytes()), "final_runner_preflight_pending_tree_update": True}
    save(HERE / "pairproof-refresh-result.json", result)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
