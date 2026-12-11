#!/usr/bin/env python3
"""Hydrate a fresh hosted cache only from strictly checked original components.

Never downloads, runs a native candidate target, rewrites a trace, or claims a
full certificate. The reviewed native preparer may build missing trusted
external prerequisites. All candidate work here is normal-Lake no-build reuse.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, json, os, shutil, subprocess, sys, time
from types import SimpleNamespace
from fetch_final_inputs import load_ready, need, read, save, sha


def load_modules(native):
    sys.path.insert(0, str(native))
    import run_native_proofs as runner
    import native_seed_validation as seed
    import public_delta_validation as public
    import validate_native_delta as validator
    return runner, seed, public, validator


def artifact_inputs(downloads, expected, lane):
    rows = downloads['lanes'][lane]
    wanted = {r['id']: r for r in expected[lane]['artifacts']}
    need(len(rows) == len(wanted) and {r['artifact_id'] for r in rows} == set(wanted),
         'DOWNLOADED_INPUT_SET_CHANGED')
    for row in rows:
        pin = wanted[row['artifact_id']]
        z, m = Path(row['zip_path']), Path(row['metadata_path'])
        need(z.is_file() and not z.is_symlink() and z.stat().st_size == pin['bytes'] and
             sha(z) == pin['sha256'] == row['zip_sha256'] and
             m.is_file() and not m.is_symlink() and sha(m) == row['metadata_sha256'],
             'DOWNLOADED_INPUT_BYTES_CHANGED')
    return rows


def copy_validated_artifacts(project, report, names, public):
    """Keep original staged bytes; copy only exact checked files to this fresh cache."""
    records = report['module_records']
    copied, reused = [], []
    for name in names:
        wrapper = records[name]
        for row in wrapper['record']['artifacts']:
            target = project / public.safe_name(row['path'])
            need(target.resolve(strict=False) == target, 'SYMLINKED_CACHE_TARGET')
            if target.exists():
                public.check_file(target, row['sha256'], row['bytes'])
                reused.append(row['path'])
                continue
            raw = wrapper.get('artifact_locations', {}).get(row['path'])
            source = Path(raw) if raw else Path(wrapper['staged_root']) / row['path']
            public.check_file(source, row['sha256'], row['bytes'])
            target.parent.mkdir(parents=True, exist_ok=True)
            need(shutil.disk_usage(target.parent).free >= row['bytes'] + 640 * 1024**2,
                 'CACHE_COPY_DISK_RESERVE')
            shutil.copy2(source, target)
            public.check_file(target, row['sha256'], row['bytes'])
            need(source.stat().st_mtime_ns == target.stat().st_mtime_ns,
                 'ORIGINAL_CACHE_MTIME_CHANGED')
            copied.append(row['path'])
    return dict(copied=copied, exact_existing_files_reused=reused,
                staged_originals_preserved=True, traces_modified=False)


def check_extra_guest4(package, project, public):
    archive = package / 'extra-guest4-seed.tar.zst'
    manifest = read(package / 'EXTRA-GUEST4-MANIFEST.json')
    final = read(package / 'FINAL-SOURCE-MANIFEST.json')
    partition = read(package / 'FINAL-MODULE-PARTITION.json')
    expected = partition['additional_guest_seed_targets']
    # Keep the immutable seed's original whole-source provenance distinct from
    # the selected successor. Exact module/import/artifact/config checks below
    # establish compatible reuse without relabelling the original build.
    need(manifest['kind'] == 'GENUINE_NORMAL_LAKE_EXTRA_GUEST4_SEED_NOT_CERTIFICATE' and
         manifest['candidate_source_tree_sha256'] ==
         'ae01d0ccdd77034c62776ee4bdcecff4061608dc99034d3968ddb94dac895926' and
         final['candidate_source_tree_sha256'] ==
         '24334fb5b8904e3149fae2529a6d93886fc619e2de97d68620f8f794a0bca06e' and
         manifest['whole_guest_v4_passed'] is True and
         manifest['original_traces_preserved'] is True and
         manifest['full_Solution_checked'] is False and
         manifest['private_VM2_source_included'] is False,
         'EXTRA_GUEST_SCOPE_CHANGED')
    need(manifest['compiler'] == dict(lean_sha256=public.LEAN, lake_sha256=public.LAKE,
                                    commit=public.TOOLCHAIN), 'EXTRA_GUEST_COMPILER_CHANGED')
    need([r['module'] for r in manifest['modules']] == expected and len(expected) == 4,
         'EXTRA_GUEST_PARTITION_CHANGED')
    index, small = public.tar_index(archive, max_bytes=64 * 1024**2)
    need(public.js(small['MANIFEST.json']) == manifest, 'EXTRA_GUEST_EMBEDDED_MANIFEST_CHANGED')
    wanted = {r['path']: r for r in manifest['members']}
    need(set(index) == set(wanted) | {'MANIFEST.json'} and len(wanted) == len(manifest['members']),
         'EXTRA_GUEST_ARCHIVE_SCOPE_CHANGED')
    for name, row in wanted.items():
        need(index[name]['bytes'] == row['bytes'] and index[name]['sha256'] == row['sha256'],
             'EXTRA_GUEST_MEMBER_CHANGED')
    receipt_name = 'evidence/peer-guest-core-dependencies-v4.json'
    request_name = 'evidence/peer-guest-core-dependencies-v4-request.json'
    log_name = 'evidence/peer-guest-core-dependencies-v4.log'
    need(index[receipt_name]['sha256'] == manifest['receipt_sha256'] and
         index[request_name]['sha256'] == manifest['request_sha256'] and
         index[log_name]['sha256'] == manifest['log_sha256'], 'EXTRA_GUEST_ORIGINAL_EVIDENCE_CHANGED')
    from native_seed_validation import read_small
    evidence = read_small(archive, {receipt_name, request_name, log_name})
    for name, data in evidence.items():
        need(hashlib.sha256(data).hexdigest() == index[name]['sha256'],
             'EXTRA_GUEST_EVIDENCE_STREAM_CHANGED')
    receipt, request = public.js(evidence[receipt_name]), public.js(evidence[request_name])
    need(receipt['complete'] is True and receipt['exit_code'] == 0 and
         receipt['stopped_by'] is None and receipt['log_sha256'] == manifest['log_sha256'],
         'EXTRA_GUEST_NORMAL_BUILD_NOT_PASSED')
    command = receipt['command']
    need(command[:2] == ['taskset', '-c'] and Path(command[3]).name == 'lake' and
         command[4:] == ['build'] + request['targets'], 'EXTRA_GUEST_BUILD_COMMAND_CHANGED')
    source = {r['path']: r for r in final['files']}
    descriptions = {r['module']: r for r in partition['additional_modules']}
    internal = {row['module']: row for row in manifest['modules']}
    seen = set()
    for row in manifest['modules']:
        name = row['module']
        path = name.replace('.', '/') + '.lean'
        need(row['source_sha256'] == source[path]['sha256'] == request['sources'][name]['source_sha256'] and
             row['selected_git_blob'] == source[path]['git_blob'] and
             [r['module'] for r in row['imports']] == descriptions[name]['candidate_imports'] ==
             request['sources'][name]['imports'], 'EXTRA_GUEST_SOURCE_OR_IMPORT_NAMES_CHANGED')
        adapted = dict(row, public_git_blob=row['selected_git_blob'])
        exact_source = dict(source[path], imports=request['sources'][name]['imports'])
        public.check_record(adapted, {name: exact_source}, index, lambda p: small[p])
        for dep in row['imports']:
            if dep['module'] in internal:
                need(dep['module'] in seen, 'EXTRA_GUEST_IMPORT_ORDER_CHANGED')
                main = [a for a in internal[dep['module']]['artifacts'] if a['path'].endswith('.olean')]
                need(len(main) == 1 and main[0]['sha256'] == dep['sha256'],
                     'EXTRA_GUEST_INTERNAL_IMPORT_CHANGED')
            else:
                path = project / '.lake/build/lib/lean' / (dep['module'].replace('.', '/') + '.olean')
                public.check_file(path, dep['sha256'])
        seen.add(name)
    for row in manifest['configs']:
        public.check_file(project / Path(row['path']).name, row['sha256'], row['bytes'])
    return manifest, index


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ['package', 'native-package', 'common-package', 'project', 'evidence', 'public-source']:
        ap.add_argument('--' + name, type=Path, required=True)
    a = ap.parse_args()
    p, native, common = a.package.resolve(), a.native_package.resolve(), a.common_package.resolve()
    q, e = a.project.resolve(), a.evidence.resolve()
    request, inputs = load_ready(p, native)
    runner, seed, public, validator = load_modules(native)
    downloads = read(e / 'FINAL-INPUT-DOWNLOADS.json')
    need(downloads['kind'] == 'AUTHENTICATED_FINAL_COMPONENT_DOWNLOADS_NOT_PROOF_VALIDATION' and
         downloads['component_inputs_sha256'] == sha(p / 'COMPONENT-INPUTS.json') and
         downloads['final_request_sha256'] == sha(p / 'FINAL-REQUEST.json'),
         'FINAL_DOWNLOAD_RECEIPT_CHANGED')
    common_rows = artifact_inputs(downloads, inputs, 'common')
    native_rows = artifact_inputs(downloads, inputs, 'native')
    need(inputs['native']['authorization_sha256'] == sha(p / 'NATIVE-RETURN-AUTHORIZATION.json'),
         'NATIVE_RETURN_AUTHORIZATION_CHANGED')
    preparation = e / 'component-preparation'
    preparation.mkdir()
    observation = dict(repository='syscoin/PVUGC', run_id=int(os.environ['GITHUB_RUN_ID']),
                       workflow_head=os.environ['GITHUB_SHA'],
                       run_attempt=int(os.environ['GITHUB_RUN_ATTEMPT']))
    save(preparation / 'native-run-observation.json', observation)
    initial = [r for r in common_rows if r['artifact_id'] == 16503334698]
    need(len(initial) == 1, 'EXACT_INITIAL_CHECKPOINT_MISSING')
    save(preparation / 'COMMON-INPUT-FETCH-initial.json', dict(run_id=public.RUN,
         workflow_head=public.HEAD, run_attempt=1, artifacts=initial))
    run = runner.NativeRun(SimpleNamespace(package=native, project=q, evidence=preparation,
                           common_package=common, public_source=a.public_source.resolve()))
    run.prepare()
    state = run.state()
    bins = Path(state['toolchain_bin'])
    toolchain = bins.parent
    clean = runner.F.clean_env(bins)

    def checked_process(command, label):
        log = e / (label + '.log')
        with log.open('w') as output:
            result = subprocess.run(command, cwd=q, env=clean,
                                    stdout=output, stderr=subprocess.STDOUT)
        save(e / (label + '.json'), dict(command=command, exit_code=result.returncode,
             log=log.name, log_sha256=sha(log), compiler_requested=False))
        need(result.returncode == 0, 'STRICT_COMPONENT_STAGE_FAILED_' + label)

    public_stage = e / 'strict-complete-public-stage'
    command = ['/usr/bin/python3', str(native / 'public_delta_validation.py'),
               '--package', str(common), '--public-source', str(a.public_source.resolve() / 'submission'),
               '--trusted-project', str(q), '--toolchain', str(toolchain),
               '--stream-inner-from-zip', '--output', str(public_stage),
               '--max-uncompressed-bytes', str(4 * 1024**3)]
    for row in common_rows:
        command += ['--checkpoint', row['zip_path'], row['metadata_path']]
    checked_process(command, 'strict-public-components')
    public_report_path = public_stage / 'STAGED-MANIFEST.json'
    public_report = read(public_report_path)
    names = public_report['ready_seed_modules'] + public_report['ready_delta_modules']
    need(public_report['status'] == 'STAGED_VALIDATED_PENDING_OWNER_LAKE' and
         len(names) == len(set(names)) == 774 and not public_report['blocked_seed_modules'] and
         not public_report['blocked_delta_modules'] and not public_report['missing_delta_modules'],
         'COMPLETE_PUBLIC774_NOT_READY')
    save(e / 'public-cache-copy.json', copy_validated_artifacts(q, public_report, names, public))

    native_stage = e / 'strict-complete-native-stage'
    command = ['/usr/bin/python3', str(native / 'validate_native_delta.py'),
               '--package', str(native), '--source', str(q), '--trusted-project', str(q),
               '--toolchain', str(toolchain), '--authorization', str(p / 'NATIVE-RETURN-AUTHORIZATION.json'),
               '--authorization-sha256', inputs['native']['authorization_sha256'],
               '--public-report', str(public_report_path), sha(public_report_path),
               '--output', str(native_stage), '--max-uncompressed-bytes', str(4 * 1024**3)]
    for row in native_rows:
        command += ['--checkpoint', row['zip_path'], row['metadata_path']]
    checked_process(command, 'strict-native-components')
    native_report_path = native_stage / 'STAGED-MANIFEST.json'
    native_report = read(native_report_path)
    need(native_report['status'] == 'STAGED_VALIDATED_PENDING_OWNER_LAKE' and
         native_report['ready_native_modules'] == run.targets and
         not native_report['blocked_native_modules'] and not native_report['missing_native_modules'],
         'COMPLETE_NATIVE107_NOT_READY')
    save(e / 'native-cache-copy.json', copy_validated_artifacts(q, native_report, run.targets, public))
    component_names = run.closure['topological_order']
    run.normal_no_build(state, component_names, 'complete978-normal-lake')

    guest4 = inputs['extra_guest4']
    seed.join_chunks(p, 'extra-guest4-seed.tar.zst', guest4['bytes'], guest4['sha256'],
                     manifest_name='EXTRA-GUEST4-CHUNKS.json')
    extra, index = check_extra_guest4(p, q, public)
    chosen = [a['path'] for row in extra['modules'] for a in row['artifacts']]
    chosen += ['source/' + row['module'].replace('.', '/') + '.lean' for row in extra['modules']]
    seed.install_original_members(p / 'extra-guest4-seed.tar.zst', q, index, chosen, source_prefix=True)
    extra_names = [row['module'] for row in extra['modules']]
    run.normal_no_build(state, extra_names, 'extra-guest4-normal-lake')
    save(e / 'HYDRATED-FINAL-COMPONENTS.json', dict(
        kind='GENUINE_COMPLETE_FINAL_INPUTS_NORMAL_LAKE_REUSED_NOT_CERTIFICATE',
        final_request_sha256=sha(p / 'FINAL-REQUEST.json'),
        candidate_source_tree_sha256=request['candidate_source_tree_sha256'],
        public_report=dict(path=str(public_report_path), sha256=sha(public_report_path)),
        native_report=dict(path=str(native_report_path), sha256=sha(native_report_path)),
        common_modules=774, guest_seed_modules=97, native_modules=107, extra_guest_modules=4,
        remaining_final_targets=read(p / 'FINAL-MODULE-PARTITION.json')['remaining_final_build_targets'],
        native_candidate_targets_compiled=False, full_Solution_checked=False,
        official_acceptance=False, toolchain_root=str(toolchain)))
    print(json.dumps(dict(status='EXACT982_COMPONENTS_REUSED_FINAL_SOLUTION_PENDING',
                          full_certificate=False, official_acceptance=False)))


if __name__ == '__main__':
    main()
