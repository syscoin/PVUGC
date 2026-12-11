#!/usr/bin/env python3
"""Preserve original final-target outputs without asserting a proof result.

Runs after the proof driver has exited, including on a failed or partial build.
Copies sources, the seven ordinary Lake artifact types, and bounded driver
evidence to one predictable evidence subtree. Never rewrites source artifacts,
timestamps, traces, caches, or proof receipts, and never invokes Lean.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import stat

TARGETS = (
    'ShrincsGolfCandidate.Match.SearchP6',
    'ShrincsGolfCandidate.Match.Machine.KeygenTop',
    'ShrincsGolfCandidate.Match.Machine.SignTop',
    'ShrincsGolfCandidate.Match.SkelSolution',
    'ShrincsGolfCandidate.R50Vm',
    'Solution',
)
SUFFIXES = (
    ('lib/lean', '.olean'), ('lib/lean', '.olean.hash'),
    ('lib/lean', '.ilean'), ('lib/lean', '.ilean.hash'),
    ('lib/lean', '.trace'), ('ir', '.c'), ('ir', '.c.hash'),
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def snapshot(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode), 'NONREGULAR_SOURCE:' + str(path))
    return {k: getattr(s, k) for k in
            ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns')}


def no_symlink_ancestors(path):
    for p in (path, *path.parents):
        require(not p.is_symlink(), 'SYMLINK_PATH:' + str(p))


def copy_original(source, target, reserve_bytes):
    no_symlink_ancestors(source)
    before = snapshot(source)
    require(not target.exists() and not target.is_symlink(), 'TARGET_EXISTS:' + str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    no_symlink_ancestors(target.parent)
    require(shutil.disk_usage(target.parent).free >= before['st_size'] + reserve_bytes,
            'RETURN_COPY_DISK_RESERVE')
    digest = hashlib.sha256()
    with source.open('rb') as src, target.open('xb') as dst:
        while chunk := src.read(1024 * 1024):
            digest.update(chunk)
            dst.write(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    require(snapshot(source) == before, 'SOURCE_CHANGED_DURING_COPY')
    require(sha(source) == digest.hexdigest(), 'SOURCE_BYTES_CHANGED_DURING_COPY')
    require(snapshot(source) == before, 'SOURCE_CHANGED_DURING_REHASH')
    require(target.stat().st_size == before['st_size'] and sha(target) == digest.hexdigest(),
            'COPY_IDENTITY_MISMATCH')
    shutil.copystat(source, target, follow_symlinks=False)
    require(target.stat().st_mtime_ns == before['st_mtime_ns'], 'COPY_MTIME_MISMATCH')
    require(snapshot(source) == before, 'SOURCE_CHANGED_AFTER_COPY')
    return dict(bytes=before['st_size'], sha256=digest.hexdigest(),
                source_stat=before, target_mtime_ns=target.stat().st_mtime_ns)


def stage(package, project, driver_root, evidence, reserve_bytes):
    for path in (package, project, driver_root, evidence):
        no_symlink_ancestors(path)
    evidence.mkdir(parents=True, exist_ok=True)
    destination = evidence / 'returned-originals'
    require(not destination.exists(), 'RETURN_DESTINATION_EXISTS')
    request_path = package / 'FINAL-REQUEST.json'
    request = json.loads(request_path.read_text())
    require(tuple(request['final_integration_targets']) == TARGETS, 'FINAL_TARGET_SCOPE_CHANGED')
    source_manifest_path = package / 'FINAL-SOURCE-MANIFEST.json'
    pin = request['file_pins']['FINAL-SOURCE-MANIFEST.json']
    require(source_manifest_path.stat().st_size == pin['bytes'] and
            sha(source_manifest_path) == pin['sha256'], 'FINAL_SOURCE_MANIFEST_PIN')
    source_manifest = json.loads(source_manifest_path.read_text())
    require(source_manifest['candidate_source_tree_sha256'] == request['candidate_source_tree_sha256'],
            'FINAL_SOURCE_IDENTITY_CHANGED')
    sources = {r['path']: r for r in source_manifest['files']}
    destination.mkdir()
    result = dict(kind='ORIGINAL_FINAL_OUTPUTS_PRESERVED_NOT_CERTIFICATE',
                  request_sha256=sha(request_path),
                  candidate_source_tree_sha256=request['candidate_source_tree_sha256'],
                  original_cache_mutated=False, Lean_executed=False,
                  proof_result_inferred=False, official_verification=False,
                  targets=[], driver_evidence=[])
    receipt = destination / 'RETURN-MANIFEST.json'
    try:
        for module in TARGETS:
            rel = module.replace('.', '/')
            source_rel = rel + '.lean'
            row = dict(module=module, source_path=source_rel, artifacts=[], missing=[])
            result['targets'].append(row)
            original = project / source_rel
            if not original.exists() and not original.is_symlink():
                row['status'] = 'SOURCE_UNAVAILABLE_NO_OUTPUT_QUALIFICATION'
                continue
            source_pin = sources[source_rel]
            require(snapshot(original)['st_size'] == source_pin['bytes'] and
                    sha(original) == source_pin['sha256'], 'TARGET_SOURCE_PIN:' + module)
            row['source'] = copy_original(original, destination / 'source' / source_rel, reserve_bytes)
            for folder, ending in SUFFIXES:
                artifact_rel = '.lake/build/' + folder + '/' + rel + ending
                original_artifact = project / artifact_rel
                if not original_artifact.exists() and not original_artifact.is_symlink():
                    row['missing'].append(artifact_rel)
                    continue
                info = copy_original(original_artifact, destination / 'artifacts' / artifact_rel,
                                     reserve_bytes)
                row['artifacts'].append(dict(path=artifact_rel, **info))
            row['status'] = ('ALL_SEVEN_ORIGINAL_FILES_PRESERVED_NO_PASS_INFERRED'
                             if not row['missing'] else 'PARTIAL_ORIGINAL_FILES_PRESERVED')
        if driver_root.exists():
            chosen = []
            for entry in sorted(driver_root.iterdir()):
                if entry.name.endswith(('.json', '.log')):
                    chosen.append(entry)
                elif entry.name.startswith('final-') and entry.is_dir():
                    no_symlink_ancestors(entry)
                    for parent, dirs, files in os.walk(entry, followlinks=False):
                        for name in dirs:
                            no_symlink_ancestors(Path(parent) / name)
                        chosen.extend(Path(parent) / name for name in files)
            require(len(chosen) <= 1000, 'DRIVER_EVIDENCE_FILE_LIMIT')
            for original in sorted(chosen):
                rel = original.relative_to(driver_root)
                info = copy_original(original, destination / 'driver-evidence' / rel, reserve_bytes)
                result['driver_evidence'].append(dict(path=rel.as_posix(), **info))
        result['status'] = 'ORIGINAL_EVIDENCE_PRESERVED'
    except Exception as exc:
        result['status'] = 'PRESERVATION_FAILED_PARTIAL_FILES_RETAINED'
        result['error'] = type(exc).__name__ + ': ' + str(exc)
        raise
    finally:
        receipt.write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('package', 'project', 'driver-root', 'evidence'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--reserve-mib', type=int, default=640)
    args = parser.parse_args()
    require(args.reserve_mib >= 640, 'MINIMUM_RETURN_RESERVE')
    result = stage(args.package, args.project, args.driver_root, args.evidence,
                   args.reserve_mib * 1024 ** 2)
    print(json.dumps(dict(status=result['status'], targets=len(result['targets']),
                         driver_files=len(result['driver_evidence']),
                         original_cache_mutated=False, proof_result_inferred=False)))


if __name__ == '__main__':
    main()
