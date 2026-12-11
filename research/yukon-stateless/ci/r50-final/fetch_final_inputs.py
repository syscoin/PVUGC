#!/usr/bin/env python3
"""Retrieve only the frozen final-input artifact list in a separate credential step.

This does not run a compiler or validate proof artifacts. The existing reviewed
HTTP client strips Authorization on every signed-host redirect. No URL/token is
written to a receipt. An unlaunchable template fails before credential use.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, json, os, re, shutil, time

FETCHER_SHA = '55a87e65f72d0b4a55d5974df46fd32bd49b1c99aba2d95bcc0a2728e0afbd1c'
ZIP_CAP = 512 * 1024**2
RESERVE = 640 * 1024**2


class Rejected(Exception):
    pass


def need(value, code):
    if not value:
        raise Rejected(code)


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read(path):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs)


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')


def load_ready(package, native_package):
    request = read(package / 'FINAL-REQUEST.json')
    need(request.get('launchable') is True and request.get('root_reviewed') is True,
         'FINAL_PACKAGE_NOT_LAUNCHABLE')
    need(request.get('kind') == 'EXACT_HOSTED_FINAL_QUALIFICATION_REQUEST', 'FINAL_REQUEST_KIND')
    for name, pin in request['file_pins'].items():
        need(isinstance(name, str) and '..' not in Path(name).parts and not Path(name).is_absolute(),
             'UNSAFE_PACKAGE_PATH')
        path = package / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size == pin['bytes'] and
             sha(path) == pin['sha256'], 'FINAL_PACKAGE_PIN_CHANGED')
    need(sha(native_package / 'REQUEST.json') == request['native_request_sha256'],
         'NATIVE_PACKAGE_REQUEST_CHANGED')
    native = read(native_package / 'REQUEST.json')
    for name, pin in native['file_pins'].items():
        path = native_package / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size == pin['bytes'] and
             sha(path) == pin['sha256'], 'NATIVE_PACKAGE_PIN_CHANGED')
    inputs = read(package / 'COMPONENT-INPUTS.json')
    need(inputs.get('kind') == 'ROOT_FROZEN_COMPLETE_FINAL_COMPONENT_INPUTS' and
         inputs.get('launchable') is True and inputs.get('root_reviewed') is True,
         'FINAL_INPUT_LIST_NOT_READY')
    need(inputs['candidate_source_tree_sha256'] == request['candidate_source_tree_sha256'],
         'FINAL_INPUT_SOURCE_CHANGED')
    names = []
    for lane, count in [('common', 774), ('native', 107)]:
        scope = inputs[lane]
        need(scope['repository'] == 'syscoin/PVUGC' and scope['attempt'] == 1 and
             type(scope['run_id']) is int and scope['run_id'] > 0 and
             re.fullmatch('[0-9a-f]{40}', scope['head']) is not None and
             scope['required_modules'] == count and scope['complete_artifact_inventory_bound'] is True,
             'FINAL_INPUT_SCOPE_CHANGED')
        need(isinstance(scope['artifacts'], list) and scope['artifacts'], 'MISSING_INPUT_ARTIFACTS')
        for row in scope['artifacts']:
            need(type(row['id']) is int and row['id'] > 0 and 0 < row['bytes'] <= ZIP_CAP and
                 re.fullmatch('[0-9a-f]{64}', row['sha256']) is not None and
                 isinstance(row['name'], str), 'INVALID_FROZEN_ARTIFACT')
            names.append(row['id'])
    need(len(names) == len(set(names)), 'REPEATED_FROZEN_ARTIFACT')
    need(any(row['id'] == 16503334698 for row in inputs['common']['artifacts']),
         'ORIGINAL_PUBLIC_CHECKPOINT01_MISSING')
    return request, inputs


def metadata_identity(meta):
    return {k: meta[k] for k in ['id', 'name', 'size_in_bytes', 'digest', 'workflow_run', 'expired']}


def check_metadata(meta, wanted, scope):
    need(meta.get('id') == wanted['id'] and meta.get('name') == wanted['name'] and
         meta.get('size_in_bytes') == wanted['bytes'] and
         meta.get('digest') == 'sha256:' + wanted['sha256'] and meta.get('expired') is False,
         'AUTHENTICATED_ARTIFACT_IDENTITY_CHANGED')
    origin = meta.get('workflow_run', {})
    need(origin.get('id') == scope['run_id'] and origin.get('head_sha') == scope['head'],
         'AUTHENTICATED_ARTIFACT_RUN_CHANGED')


def download(client, meta, wanted, scope, destination, deadline):
    check_metadata(meta, wanted, scope)
    path = destination / ('artifact' + str(wanted['id']) + '.zip')
    metadata = destination / ('artifact' + str(wanted['id']) + '.metadata.json')
    if path.exists() or metadata.exists():
        need(path.is_file() and not path.is_symlink() and metadata.is_file() and not metadata.is_symlink(),
             'INCOMPLETE_EXISTING_ARTIFACT_PAIR')
        old = read(metadata)
        check_metadata(old, wanted, scope)
        need(metadata_identity(old) == metadata_identity(meta), 'EXISTING_METADATA_CHANGED')
        need(path.stat().st_size == wanted['bytes'] and sha(path) == wanted['sha256'],
             'EXISTING_ARTIFACT_CHANGED')
        reused = True
    else:
        need(shutil.disk_usage(destination).free >= wanted['bytes'] + RESERVE,
             'DOWNLOAD_DISK_RESERVE')
        part = path.with_suffix('.partial')
        need(not part.exists(), 'PARTIAL_ARTIFACT_REQUIRES_REVIEW')
        digest, count = hashlib.sha256(), 0
        with client.archive_response(wanted['id']) as response, part.open('xb') as out:
            declared = response.headers.get('Content-Length')
            need(declared is None or declared.isdecimal() and int(declared) == wanted['bytes'],
                 'DOWNLOAD_LENGTH_CHANGED')
            while True:
                need(time.monotonic() < deadline, 'DOWNLOAD_DEADLINE')
                block = response.read(1024**2)
                if not block:
                    break
                count += len(block)
                need(count <= wanted['bytes'] and count <= ZIP_CAP, 'DOWNLOAD_SIZE_CAP')
                need(shutil.disk_usage(destination).free >= len(block) + RESERVE,
                     'DOWNLOAD_DISK_RESERVE')
                digest.update(block)
                out.write(block)
        need(count == wanted['bytes'] and digest.hexdigest() == wanted['sha256'],
             'DOWNLOAD_ACTUAL_HASH_CHANGED')
        part.rename(path)
        save(metadata, meta)
        reused = False
    return dict(artifact_id=wanted['id'], zip_path=str(path.resolve()),
                metadata_path=str(metadata.resolve()), zip_sha256=sha(path),
                metadata_sha256=sha(metadata), reused_without_download=reused)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--package', type=Path, required=True)
    ap.add_argument('--native-package', type=Path, required=True)
    ap.add_argument('--evidence', type=Path, required=True)
    ap.add_argument('--timeout-seconds', type=int, default=3600)
    a = ap.parse_args()
    package, native = a.package.resolve(), a.native_package.resolve()
    evidence = a.evidence.resolve()
    client = None
    token = None
    try:
        request, inputs = load_ready(package, native)
        need(0 < a.timeout_seconds <= 7200, 'INVALID_DOWNLOAD_DEADLINE')
        helper = native / 'fetch_common_inputs.py'
        need(sha(helper) == FETCHER_SHA, 'REVIEWED_HTTP_CLIENT_CHANGED')
        spec = importlib.util.spec_from_file_location('reviewed_native_input_client', helper)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        token = os.environ.pop('GH_READ_TOKEN', None)
        client = module.Client(token)
        token = None
        evidence.mkdir(parents=True, exist_ok=True)
        destination = evidence / 'original-input-zips'
        destination.mkdir(exist_ok=True)
        need(destination.is_dir() and not destination.is_symlink() and
             destination.resolve() == destination, 'UNSAFE_EXISTING_DOWNLOAD_DIRECTORY')
        deadline = time.monotonic() + a.timeout_seconds
        output = {}
        for lane in ['common', 'native']:
            scope = inputs[lane]
            run = client.api_json('/repos/syscoin/PVUGC/actions/runs/' + str(scope['run_id']))
            need(run.get('id') == scope['run_id'] and run.get('head_sha') == scope['head'] and
                 run.get('run_attempt') == scope['attempt'] and
                 run.get('repository', {}).get('full_name') == 'syscoin/PVUGC',
                 'AUTHENTICATED_RUN_CHANGED')
            output[lane] = []
            for wanted in scope['artifacts']:
                meta = client.api_json('/repos/syscoin/PVUGC/actions/artifacts/' + str(wanted['id']))
                output[lane].append(download(client, meta, wanted, scope, destination, deadline))
        receipt = dict(kind='AUTHENTICATED_FINAL_COMPONENT_DOWNLOADS_NOT_PROOF_VALIDATION',
                       component_inputs_sha256=sha(package / 'COMPONENT-INPUTS.json'),
                       final_request_sha256=sha(package / 'FINAL-REQUEST.json'), lanes=output,
                       credentials_saved=False, signed_urls_saved=False, compiler_started=False,
                       full_certificate=False)
        save(evidence / 'FINAL-INPUT-DOWNLOADS.json', receipt)
        print(json.dumps(dict(status='ORIGINAL_INPUT_ZIPS_DOWNLOADED_PENDING_STRICT_VALIDATION',
                              artifacts=sum(len(rows) for rows in output.values()))))
    except Exception as error:
        code = str(error) if isinstance(error, Rejected) else 'FAILED_' + type(error).__name__
        save(evidence / 'FINAL-INPUT-DOWNLOADS-FAILED.json', dict(status='FAILED_NO_COMPILER',
             code=code, credentials_saved=False, signed_urls_saved=False, compiler_started=False))
        print(json.dumps(dict(status='FAILED_NO_COMPILER', code=code)))
        raise SystemExit(1) from None
    finally:
        token = None
        if client:
            client.close()


if __name__ == '__main__':
    main()
