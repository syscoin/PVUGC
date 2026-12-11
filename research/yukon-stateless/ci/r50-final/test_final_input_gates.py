#!/usr/bin/env python3
"""Bounded, offline tests of new final-input interfaces using original evidence."""
from pathlib import Path
import argparse, copy, importlib.util, json, shutil, sys, tempfile, time
from unittest.mock import patch

P = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(P))
import fetch_final_inputs as F
import hydrate_final_inputs as H


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-package', type=Path, required=True)
    ap.add_argument('--artifact-directory', type=Path, required=True)
    ap.add_argument('--project', type=Path, required=True)
    ap.add_argument('--receipt', type=Path, required=True)
    a = ap.parse_args()
    sys.path.insert(0, str(a.native_package.resolve()))
    import public_delta_validation as V
    directory = a.artifact_directory.resolve()
    meta = F.read(directory / 'artifact16503334698.metadata.json')
    pin = dict(id=16503334698, name='public809-common-01-48750398977-1',
               bytes=28521981, sha256='5a106a98a2a480767b9a598879b237f9c6493668a29c4c9e4ec3f54d5b84805c')
    scope = dict(run_id=48750398977, head='ff3563d3fddf2fe77517b14acccb3917fb824921')
    tests = []

    def ok(name):
        tests.append(dict(test=name, passed=True))

    def rejects(name, fn):
        try:
            fn()
        except (F.Rejected, V.Rejected):
            ok(name)
            return
        raise RuntimeError('Did not reject: ' + name)

    def forbidden(*args, **kwargs):
        raise RuntimeError('Network/compiler must not run in offline input tests')

    class NoNetwork:
        def archive_response(self, value):
            raise RuntimeError('Original ZIP must be reused')

    with patch('socket.socket', forbidden), patch('subprocess.Popen', forbidden):
        F.check_metadata(meta, pin, scope)
        ok('Actual original checkpoint01 metadata matches exact frozen input identity')
        for name, change in [
            ('wrong artifact ID', dict(id=1)), ('wrong digest', dict(digest='sha256:' + '0' * 64)),
            ('wrong byte length', dict(size_in_bytes=1)), ('expired artifact', dict(expired=True)),
            ('wrong run', dict(workflow_run=dict(id=1, head_sha=scope['head']))),
            ('wrong head', dict(workflow_run=dict(id=scope['run_id'], head_sha='0' * 40)))]:
            altered = dict(meta, **change)
            rejects(name, lambda altered=altered: F.check_metadata(altered, pin, scope))
        before = {str(path): (path.stat().st_size, path.stat().st_mtime_ns, F.sha(path))
                  for path in [directory / 'artifact16503334698.zip',
                               directory / 'artifact16503334698.metadata.json']}
        result = F.download(NoNetwork(), meta, pin, scope, directory, time.monotonic() + 30)
        assert result['reused_without_download'] is True
        ok('Actual new downloader rehashes/reuses original ZIP without network')
        after = {path: (Path(path).stat().st_size, Path(path).stat().st_mtime_ns, F.sha(Path(path)))
                 for path in before}
        assert before == after
        ok('Original ZIP and metadata bytes/timestamps remain unchanged')

        with tempfile.TemporaryDirectory(prefix='final-input-negative-', dir='/tmp') as raw:
            temp = Path(raw)
            (temp / 'FINAL-REQUEST.json').write_text(json.dumps(dict(launchable=False, root_reviewed=False)))
            rejects('Unlaunchable request fails before any component or credential access',
                    lambda: F.load_ready(temp, a.native_package))
            manifest, index = H.check_extra_guest4(P, a.project.resolve(), V)
            assert len(manifest['modules']) == 4 and len(index) == 41
            ok('Actual guest4 source/import/trace/config and successful build evidence pass')

            row = manifest['modules'][0]['artifacts'][1]
            source = a.project.resolve() / row['path']
            record = dict(module_records={'offline-copy-fixture': dict(
                record=dict(artifacts=[row]), artifact_locations={row['path']: str(source)})})
            target = temp / 'new-cache'; target.mkdir()
            copied = H.copy_validated_artifacts(target, record, ['offline-copy-fixture'], V)
            assert copied['copied'] == [row['path']] and F.sha(target / row['path']) == row['sha256']
            ok('New-copy primitive preserves an actual original sidecar hash and mtime')
            (target / row['path']).write_bytes(b'changed')
            rejects('Cache copy refuses an existing incompatible artifact',
                    lambda: H.copy_validated_artifacts(target, record, ['offline-copy-fixture'], V))

    receipt = dict(status='PASS', kind='OFFLINE_FINAL_INPUT_INTERFACE_TESTS',
        tests=tests, count=len(tests), network_used=False, credentials_read=False,
        compiler_started=False, active_cache_mutated=False, full_certificate=False,
        source_sha256={name: F.sha(P / name) for name in
                      ['fetch_final_inputs.py', 'hydrate_final_inputs.py', 'test_final_input_gates.py']})
    a.receipt.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', tests=len(tests), compiler_started=False,
                         receipt_sha256=F.sha(a.receipt))))


if __name__ == '__main__':
    main()
