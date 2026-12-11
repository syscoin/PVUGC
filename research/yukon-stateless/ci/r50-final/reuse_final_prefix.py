#!/usr/bin/env python3
"""Stage only five exact original final-module outputs; infer no certificate.
The original producer failed Solution. Its Solution artifacts are excluded.
The unchanged subsequent full Lake build remains responsible for dependency reuse.
"""
from pathlib import Path, PurePosixPath
import argparse, hashlib, importlib.util, json, os, re, shutil, stat, sys, zipfile

OLD = '24334fb5b8904e3149fae2529a6d93886fc619e2de97d68620f8f794a0bca06e'
NEW = '96fe2b8ae20cdf50b1bf21b8b97bfd25236bd94bd990cdf15d75a8c82eaab4ef'
ZIP_SHA = 'c04fdfadceeb4411fcefc05d441841c340b4ed25a0957203d1e43ec9a60ca7e3'
OLD_FINAL_REQUEST = '8ba14f04cbd89cebd81e1cbf59477169910446a446d9839436a6300fc197ca11'
BUILD_REQUEST = '7a4ffefd0d0e644e0ea2484b3d4bb962120c1dd3ab001313c0012d44b7c88f87'
LOG_SHA = 'aa4170707a808bb98f409c4c6294ed0c1e1b945c30814363d3a22b8c4cc9cf6b'
TRACE_HELPER = '5d9e8ea97725041bb2faa6a143c83e5723bfba87362d29a23c3f673e3acce249'
MODULES = ('ShrincsGolfCandidate.Match.SearchP6',
 'ShrincsGolfCandidate.Match.Machine.KeygenTop',
 'ShrincsGolfCandidate.Match.Machine.SignTop',
 'ShrincsGolfCandidate.Match.SkelSolution', 'ShrincsGolfCandidate.R50Vm')
SUFFIXES = (('lib/lean','.olean'),('lib/lean','.olean.hash'),
 ('lib/lean','.ilean'),('lib/lean','.ilean.hash'),('lib/lean','.trace'),
 ('ir','.c'),('ir','.c.hash'))

def need(value, reason):
    if not value:
        raise ValueError(reason)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def read_json(data):
    def pairs(rows):
        result = {}
        for k, v in rows:
            need(k not in result, 'DUPLICATE_JSON_KEY')
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=pairs)

def regular(path):
    for p in (path, *path.parents):
        need(not p.is_symlink(), 'SYMLINK_PATH:' + str(p))
    need(path.is_file(), 'MISSING_REGULAR_FILE:' + str(path))

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ('zip','metadata','candidate','project','trusted',
                'driver-root','native-package','evidence'):
        ap.add_argument('--' + key, type=Path, required=True)
    a = ap.parse_args()
    for p in (a.zip, a.metadata):
        regular(p)
    need(a.zip.stat().st_size == 90661590 and sha(a.zip) == ZIP_SHA, 'ZIP_IDENTITY')
    meta = read_json(a.metadata.read_bytes())
    need(meta.get('id') == 16538915638 and meta.get('size_in_bytes') == 90661590 and
         meta.get('digest') == 'sha256:' + ZIP_SHA and meta.get('expired') is False and
         meta.get('name') == 'final-qualification-48811190033-1', 'ARTIFACT_METADATA')
    origin = meta.get('workflow_run', {})
    need(origin.get('id') == 48811190033 and
         origin.get('head_sha') == 'ca88db6dd98ed78f1f04bdc696c3db903e59f95b',
         'ARTIFACT_ORIGIN')
    need(not a.evidence.exists(), 'EVIDENCE_ALREADY_EXISTS')
    a.evidence.mkdir(parents=True)
    sys.path.insert(0, str(a.driver_root))
    import final_qualification_common as common
    regular(a.native_package / 'public_delta_validation.py')
    need(sha(a.native_package / 'public_delta_validation.py') == TRACE_HELPER,
         'TRACE_VALIDATOR_CHANGED')
    sys.path.insert(0, str(a.native_package))
    public = load_module('prefix_public_validation', a.native_package / 'public_delta_validation.py')
    frozen = common.source_snapshot(a.candidate)
    need(frozen['candidate_source_tree_sha256'] == NEW, 'NEW_SOURCE_IDENTITY')
    common.check_project_sources(a.project, frozen)
    trusted = common.check_trusted_sources(a.project, a.trusted)
    pins = common.toolchain_pins(a.project)
    new_files = {r['path']: r for r in frozen['files']}
    copied = []
    with zipfile.ZipFile(a.zip) as z:
        entries = z.infolist()
        need(len(entries) <= 10000 and sum(i.file_size for i in entries) <= 2*1024**3,
             'ZIP_EXPANSION_LIMIT')
        names = [i.filename for i in entries]
        need(len(names) == len(set(names)), 'DUPLICATE_ZIP_MEMBER')
        for i in entries:
            p = PurePosixPath(i.filename)
            mode = i.external_attr >> 16
            need(not p.is_absolute() and '..' not in p.parts and
                 '\\' not in i.filename and not stat.S_ISLNK(mode), 'UNSAFE_ZIP_MEMBER')
            need(i.is_dir() or stat.S_IFMT(mode) in (0, stat.S_IFREG), 'ZIP_MEMBER_TYPE')
        matches = [n for n in names if n.endswith('returned-originals/RETURN-MANIFEST.json')]
        need(len(matches) == 1, 'RETURN_MANIFEST_AMBIGUOUS')
        prefix = matches[0][:-len('RETURN-MANIFEST.json')]
        def get(rel):
            name = prefix + rel
            need(name in names, 'MISSING_RETURN:' + rel)
            return z.read(name)
        manifest = read_json(get('RETURN-MANIFEST.json'))
        need(manifest.get('kind') == 'ORIGINAL_FINAL_OUTPUTS_PRESERVED_NOT_CERTIFICATE' and
             manifest.get('status') == 'ORIGINAL_EVIDENCE_PRESERVED' and
             manifest.get('candidate_source_tree_sha256') == OLD and
             manifest.get('request_sha256') == OLD_FINAL_REQUEST and
             manifest.get('original_cache_mutated') is False and
             manifest.get('proof_result_inferred') is False, 'RETURN_MANIFEST_SCOPE')
        raw_request = get('driver-evidence/final-ae01-solution/request.json')
        need(digest(raw_request) == BUILD_REQUEST, 'BUILD_REQUEST_IDENTITY')
        old = read_json(raw_request)
        need(old.get('candidate_source_tree_sha256') == OLD and
             old.get('toolchain_dependency_pins') == pins and
             old.get('trusted_source_files') == trusted, 'BUILD_ENVIRONMENT_CHANGED')
        old_files = {r['path']: r for r in old['files']}
        need(len(old_files) == len(old['files']) and set(old_files) == set(new_files),
             'SOURCE_FILE_SET')
        differences = [p for p in new_files if new_files[p] != old_files[p]]
        need(differences == ['Solution.lean'], 'UNEXPECTED_SOURCE_DIFFERENCE')
        need(old_files['Solution.lean']['sha256'] ==
             '29eae1a7c988e3162a410983fc03af7e4bd88ed9a344ff917f7335824a62ae6e' and
             new_files['Solution.lean']['sha256'] ==
             '91400719f9f1d3bb7b35b5c93f10578cd68eeca566916633ae85a704b9e228da',
             'SOLUTION_REPAIR_IDENTITY')
        guard = read_json(get('driver-evidence/final-ae01-solution-build.json'))
        need(guard.get('complete') is True and guard.get('exit_code') == 1 and
             guard.get('stopped_by') is None and
             guard.get('manifest_sha256_before') == guard.get('manifest_sha256_after') and
             guard.get('command') == ['taskset','-c','0','lake','build','Solution'] and
             guard.get('log_sha256') == LOG_SHA, 'FAILED_BUILD_RECEIPT_CHANGED')
        log = get('driver-evidence/' + Path(guard['log']).name)
        need(digest(log) == LOG_SHA, 'ACTUAL_FAILED_LOG_CHANGED')
        log_text = log.decode('utf-8', errors='replace')
        need('Solution.lean:37:2' in log_text and
             'maximum recursion depth has been reached' in log_text, 'FAILURE_SCOPE')
        targets = {r['module']: r for r in manifest['targets']}
        need(len(targets) == len(manifest['targets']), 'DUPLICATE_RETURN_TARGET')
        plan = []
        for module in MODULES:
            row = targets[module]
            rel = module.replace('.', '/')
            source_rel = rel + '.lean'
            need(row.get('status') == 'ALL_SEVEN_ORIGINAL_FILES_PRESERVED_NO_PASS_INFERRED' and
                 row.get('missing') == [] and row.get('source_path') == source_rel,
                 'INCOMPLETE_PREFIX_TARGET:' + module)
            source = get('source/' + source_rel)
            need(digest(source) == new_files[source_rel]['sha256'] ==
                 row['source']['sha256'] and len(source) == row['source']['bytes'] ==
                 new_files[source_rel]['bytes'], 'PREFIX_SOURCE_CHANGED')
            wanted = {'.lake/build/' + f + '/' + rel + s for f, s in SUFFIXES}
            arts = {r['path']: r for r in row['artifacts']}
            need(len(arts) == 7 and len(row['artifacts']) == 7 and set(arts) == wanted,
                 'PREFIX_ARTIFACT_SET')
            for path, info in arts.items():
                blob = get('artifacts/' + path)
                need(len(blob) == info['bytes'] and digest(blob) == info['sha256'] and
                     info['target_mtime_ns'] == info['source_stat']['st_mtime_ns'],
                     'PREFIX_ARTIFACT_CHANGED')
                target = a.project / path
                for p in (target, *target.parents):
                    need(not p.is_symlink(), 'TARGET_SYMLINK')
                if target.exists():
                    regular(target)
                    need(target.stat().st_size == info['bytes'] and sha(target) == info['sha256'],
                         'EXISTING_TARGET_DIFFERS')
                plan.append((path, info, target))
            public.check_trace(module, {}, lambda p: get('artifacts/' + p))
        need(len(plan) == 35, 'PREFIX_SCOPE')
        required = sum(info['bytes'] for _, info, target in plan if not target.exists())
        need(shutil.disk_usage(a.project).free >= required + 640*1024**2, 'COPY_DISK_RESERVE')
        for path, info, target in plan:
            reused = target.exists()
            if not reused:
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(prefix + 'artifacts/' + path) as src, target.open('xb') as dst:
                    shutil.copyfileobj(src, dst, 1024**2)
                    dst.flush()
                    os.fsync(dst.fileno())
                need(target.stat().st_size == info['bytes'] and sha(target) == info['sha256'],
                     'COPIED_ARTIFACT_CHANGED')
                stamp = info['target_mtime_ns']
                os.utime(target, ns=(stamp, stamp))
                need(target.stat().st_mtime_ns == stamp, 'ORIGINAL_MTIME_NOT_PRESERVED')
            copied.append(dict(path=path, sha256=info['sha256'], bytes=info['bytes'],
                               original_mtime_ns=info['target_mtime_ns'], reused=reused))
        common.check_project_sources(a.project, frozen)
        need(common.source_snapshot(a.candidate) == frozen, 'FROZEN_SOURCE_CHANGED')
        need(common.toolchain_pins(a.project) == pins, 'PINS_CHANGED_DURING_COPY')
        receipt = dict(kind='ORIGINAL_FINAL_PREFIX_STAGED_NO_CERTIFICATE',
            original_failed_source=OLD, selected_source=NEW, artifact_id=16538915638,
            artifact_sha256=ZIP_SHA, metadata_sha256=sha(a.metadata),
            return_manifest_sha256=digest(get('RETURN-MANIFEST.json')),
            failed_build_request_sha256=BUILD_REQUEST, failed_build_log_sha256=LOG_SHA,
            modules=list(MODULES), artifacts=copied, Solution_artifacts_copied=False,
            traces_modified=False, source_modified=False, Lean_executed=False,
            full_build_still_required=True, final_axiom_audit_still_required=True)
        (a.evidence / 'STAGED-PREFIX.json').write_text(json.dumps(receipt, indent=2)+'\n')
        (a.evidence / 'ORIGINAL-RETURN-MANIFEST.json').write_bytes(get('RETURN-MANIFEST.json'))
    print(json.dumps(dict(status=receipt['kind'], modules=5, artifacts=35,
                          Lean_executed=False, full_build_still_required=True)))

if __name__ == '__main__':
    main()
