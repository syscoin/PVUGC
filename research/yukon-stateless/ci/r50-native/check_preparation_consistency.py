#!/usr/bin/env python3
"""Exercise all frozen native preparation consumers without network or Lean.

Uses the actual existing, hash-checked public checkpoint01 ZIP read-only. The
API responses are explicit fixtures; they establish no current run status or
proof acceptance. The real downloader, NativeRun package constructor, and
return-validator package loader execute unchanged. No token is read.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, json, shutil, sys, tempfile, time
from types import SimpleNamespace
from unittest.mock import patch

sys.dont_write_bytecode = True
P = Path(__file__).resolve().parent
sys.path.insert(0, str(P))
import fetch_common_inputs as D
import run_native_proofs as R
import validate_native_delta as V
import native_seed_validation as S


def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def need(value, message):
    if not value:
        raise RuntimeError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--common-package', type=Path, required=True)
    ap.add_argument('--artifact-directory', type=Path, required=True)
    ap.add_argument('--previous-package', type=Path)
    ap.add_argument('--receipt', type=Path, required=True)
    a = ap.parse_args()
    cp = a.common_package.resolve()
    directory = a.artifact_directory.resolve()
    zip_path = directory / f'artifact{D.FIRST_ID}.zip'
    metadata_path = directory / f'artifact{D.FIRST_ID}.metadata.json'
    need(zip_path.is_file() and metadata_path.is_file(), 'Existing artifact01 pair required')
    before = {str(q): (q.stat().st_size, q.stat().st_mtime_ns, sha(q))
              for q in (zip_path, metadata_path)}
    metadata = D.js(metadata_path.read_bytes())
    D.check_metadata(metadata, first=True)
    tests = []

    def ok(name):
        tests.append(dict(test=name, passed=True))

    def rejected(name, fn, exc_type, code=None):
        try:
            fn()
        except exc_type as error:
            need(code is None or str(error) == code, name + ': unexpected rejection')
            ok(name)
            return
        raise RuntimeError('Did not reject: ' + name)

    def forbidden(*args, **kwargs):
        raise RuntimeError('Network or child process attempted during offline preparation check')

    class NoNetworkClient:
        def __init__(self):
            self.requests = []

        def api_json(self, path):
            self.requests.append(path)
            if path == f'/repos/{D.REPO}/actions/runs/{D.RUN}':
                return dict(id=D.RUN, head_sha=D.HEAD, run_attempt=1,
                            repository=dict(full_name=D.REPO), status='in_progress')
            need(path == f'/repos/{D.REPO}/actions/artifacts/{D.FIRST_ID}',
                 'Unexpected API path in fixture')
            return metadata

        def archive_response(self, artifact_id):
            raise RuntimeError('An existing original ZIP must be reused, never downloaded')

    def downloader(package):
        client = NoNetworkClient()
        result = D.fetch(client, 'initial', package, directory, 30, 20,
                         dict(offline_fixture_only=True, no_actual_native_run_claim=True))
        need(len(client.requests) == 2, 'Unexpected downloader request count')
        need(len(result['artifacts']) == 1 and
             result['artifacts'][0]['reused_without_download'] is True and
             result['actual_proof_validation_pending'] is True,
             'Actual downloader did not reuse exact existing artifact01')
        return result

    with patch('socket.socket', forbidden), \
         patch('urllib.request.OpenerDirector.open', forbidden), \
         patch('subprocess.Popen', forbidden), \
         tempfile.TemporaryDirectory(prefix='native-preparation-consistency-', dir='/tmp') as raw:
        temp = Path(raw)

        if a.previous_package:
            previous = a.previous_package.resolve()
            spec = importlib.util.spec_from_file_location('previous_frozen_fetcher',
                                                        previous / 'fetch_common_inputs.py')
            old = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(old)
            client = NoNetworkClient()
            rejected('Previously published downloader rejects the repaired source before API access',
                     lambda: old.fetch(client, 'initial', P, directory, 30, 20,
                                       dict(offline_fixture_only=True)),
                     old.FetchError, 'LOCAL_FROZEN_MANIFEST_CHANGED')
            need(not client.requests, 'Stale-pin failure unexpectedly reached the API fixture')

        fetched = downloader(P)
        ok('Actual corrected downloader full initial path rehashes and reuses original ZIP')

        args = SimpleNamespace(package=P, project=temp / 'never-compiled-project',
                               evidence=temp / 'runner-evidence', common_package=cp,
                               public_source=None)
        run = R.NativeRun(args)
        ok('Actual NativeRun constructor validates every current package/common pin and partition')

        closure, seed, trusted, external = V.check_package(P)
        need(len(closure['source_modules']) == 978 and len(external) == 102,
             'Actual return loader partition differs')
        ok('Actual return-validator package loader accepts repaired selected sources')

        request = json.loads((P / 'REQUEST.json').read_text())
        selected = sha(P / 'CLOSURE-NATIVE.json')
        need(selected == D.NATIVE_CLOSURE == V.SOURCE_SHA ==
             request['source_manifest_sha256'] ==
             request['file_pins']['CLOSURE-NATIVE.json']['sha256'],
             'A selected-source consumer disagrees with the frozen request')
        need(run.closure == closure, 'Runner and return loader selected different source data')
        ok('Downloader, runner, return loader and REQUEST agree on selected source identity')

        original = seed['source_manifest_sha256']
        need(original == V.SEED_SOURCE_SHA == S.SEED_SOURCE_SHA ==
             request['native_seed_source_manifest_sha256'] and original != selected,
             'Original immutable seed provenance was relabelled')
        need(request['native_seed_archive_sha256'] == V.NATIVE_SEED,
             'Immutable seed archive changed')
        ok('Original guest97 seed provenance remains distinct and unchanged')

        shadow = temp / 'negative-package'
        shadow.mkdir()
        for name in request['file_pins']:
            target = shadow / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(P / name, target)
        shutil.copyfile(P / 'REQUEST.json', shadow / 'REQUEST.json')
        source_path = shadow / 'CLOSURE-NATIVE.json'
        source_path.write_bytes(source_path.read_bytes() + b'\n')
        rejected('Downloader rejects changed selected manifest before API access',
                 lambda: downloader(shadow), D.FetchError, 'LOCAL_FROZEN_MANIFEST_CHANGED')
        rejected('Runner constructor rejects changed selected manifest bytes',
                 lambda: R.NativeRun(SimpleNamespace(package=shadow, project=temp / 'unused',
                     evidence=temp / 'negative-runner', common_package=cp, public_source=None)),
                 R.V.Rejected)
        rejected('Return loader rejects changed selected manifest bytes',
                 lambda: V.check_package(shadow), V.h.Rejected)

        shutil.copyfile(P / 'CLOSURE-NATIVE.json', source_path)
        seed_path = shadow / 'NATIVE-SEED-MANIFEST.json'
        changed_seed = json.loads(seed_path.read_text())
        changed_seed['source_manifest_sha256'] = selected
        seed_path.write_text(json.dumps(changed_seed, indent=2) + '\n')
        rejected('Return loader rejects relabelled immutable seed provenance',
                 lambda: V.check_package(shadow), V.h.Rejected)
        rejected('Runner constructor rejects altered immutable seed manifest',
                 lambda: R.NativeRun(SimpleNamespace(package=shadow, project=temp / 'unused',
                     evidence=temp / 'negative-seed-runner', common_package=cp, public_source=None)),
                 R.V.Rejected)

    after = {str(q): (q.stat().st_size, q.stat().st_mtime_ns, sha(q))
             for q in (zip_path, metadata_path)}
    need(before == after, 'Original artifact bytes or timestamps changed')
    ok('Actual original ZIP and authenticated metadata remain byte/stat identical')
    receipt = dict(
        status='PASS', kind='OFFLINE_NATIVE_PREPARATION_CONSUMER_CONSISTENCY',
        package=str(P), request_sha256=sha(P / 'REQUEST.json'),
        selected_source_manifest_sha256=selected, immutable_seed_source_manifest_sha256=original,
        consumer_sha256={name: sha(P / name) for name in
            ['fetch_common_inputs.py', 'run_native_proofs.py', 'validate_native_delta.py',
             'native_seed_validation.py', 'check_preparation_consistency.py']},
        source_modules=978, native_targets=107, seed_modules=97, external_modules=102,
        original_zip=dict(path=str(zip_path), bytes=zip_path.stat().st_size, sha256=sha(zip_path)),
        tests=tests, count=len(tests), network_used=False, credential_read=False,
        compiler_started=False, active_cache_read_or_mutated=False,
        fixture_api_metadata=True, actual_run_status_claimed=False,
        full_certificate=False)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', tests=len(tests), request_sha256=receipt['request_sha256'],
                         receipt_sha256=sha(a.receipt), network_used=False, compiler_started=False)))


if __name__ == '__main__':
    main()
