#!/usr/bin/env python3
"""Small filesystem-only checks of return preservation, not proof tests."""
from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import stage_final_returns as S


class ReturnPreservation(unittest.TestCase):
    def fixture(self, root):
        package, project, driver, evidence = [root / n for n in ('package', 'project', 'driver', 'evidence')]
        for path in (package, project, driver):
            path.mkdir()
        rows = []
        for module in S.TARGETS:
            rel = module.replace('.', '/') + '.lean'
            p = project / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(('fixture only: ' + module).encode())
            rows.append(dict(path=rel, bytes=p.stat().st_size, sha256=S.sha(p)))
        manifest = package / 'FINAL-SOURCE-MANIFEST.json'
        manifest.write_text(json.dumps(dict(candidate_source_tree_sha256='fixture', files=rows)))
        (package / 'FINAL-REQUEST.json').write_text(json.dumps(dict(
            final_integration_targets=S.TARGETS, candidate_source_tree_sha256='fixture',
            file_pins={'FINAL-SOURCE-MANIFEST.json': dict(bytes=manifest.stat().st_size,
                                                        sha256=S.sha(manifest))})))
        rel = S.TARGETS[0].replace('.', '/')
        for folder, ending in S.SUFFIXES:
            p = project / '.lake/build' / folder / (rel + ending)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(('unqualified fixture artifact ' + ending).encode())
            os.utime(p, ns=(123000000000, 456000000000))
        (driver / 'build.json').write_text('{"fixture":true,"exit_code":1}\n')
        (driver / 'final-ae01').mkdir()
        (driver / 'final-ae01' / 'partial.log').write_text('failed fixture; no proof pass\n')
        return package, project, driver, evidence

    def test_partial_originals_and_failure_evidence_preserved_exactly(self):
        with tempfile.TemporaryDirectory(prefix='final-return-fixture-') as temp:
            args = self.fixture(Path(temp))
            before = {p: (S.snapshot(p), S.sha(p)) for p in args[1].rglob('*') if p.is_file()}
            result = S.stage(*args, reserve_bytes=640 * 1024 ** 2)
            self.assertEqual(result['status'], 'ORIGINAL_EVIDENCE_PRESERVED')
            self.assertEqual(len(result['targets'][0]['artifacts']), 7)
            self.assertEqual(len(result['targets'][1]['missing']), 7)
            self.assertFalse(result['proof_result_inferred'])
            self.assertEqual(len(result['driver_evidence']), 2)
            self.assertEqual(before, {p: (S.snapshot(p), S.sha(p)) for p in before})
            self.assertEqual(result['targets'][0]['artifacts'][0]['target_mtime_ns'], 456000000000)
            self.assertEqual(json.loads((args[3] / 'returned-originals/RETURN-MANIFEST.json').read_text()), result)

    def test_reject_changed_actual_source(self):
        with tempfile.TemporaryDirectory(prefix='final-return-fixture-') as temp:
            args = self.fixture(Path(temp))
            (args[1] / (S.TARGETS[0].replace('.', '/') + '.lean')).write_text('different source')
            with self.assertRaisesRegex(ValueError, 'TARGET_SOURCE_PIN'):
                S.stage(*args, reserve_bytes=640 * 1024 ** 2)
            receipt = json.loads((args[3] / 'returned-originals/RETURN-MANIFEST.json').read_text())
            self.assertFalse(receipt['proof_result_inferred'])
            self.assertIn('FAILED', receipt['status'])

    def test_reject_symlink_artifact_without_reading_target(self):
        with tempfile.TemporaryDirectory(prefix='final-return-fixture-') as temp:
            args = self.fixture(Path(temp))
            p = args[1] / '.lake/build/lib/lean' / (S.TARGETS[0].replace('.', '/') + '.olean')
            p.unlink()
            p.symlink_to(Path(temp) / 'missing-external-file')
            with self.assertRaisesRegex(ValueError, 'SYMLINK_PATH'):
                S.stage(*args, reserve_bytes=640 * 1024 ** 2)

    def test_capacity_stop_preserves_originals(self):
        with tempfile.TemporaryDirectory(prefix='final-return-fixture-') as temp:
            args = self.fixture(Path(temp))
            original = args[1] / (S.TARGETS[0].replace('.', '/') + '.lean')
            identity = S.snapshot(original), S.sha(original)
            with patch.object(S.shutil, 'disk_usage', return_value=type('Usage', (), {'free': 1})()):
                with self.assertRaisesRegex(ValueError, 'RETURN_COPY_DISK_RESERVE'):
                    S.stage(*args, reserve_bytes=640 * 1024 ** 2)
            self.assertEqual(identity, (S.snapshot(original), S.sha(original)))


if __name__ == '__main__':
    unittest.main()
