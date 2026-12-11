#!/usr/bin/env python3
"""Freeze a reviewable final-proof request; never publish or dispatch it."""
from pathlib import Path
import argparse, hashlib, json

P = Path(__file__).resolve().parent
FILES = [
    'FINAL-SOURCE-MANIFEST.json', 'FINAL-SOURCE-OVERLAY.json', 'FINAL-MODULE-PARTITION.json',
    'FINAL-DRIVERS.json', 'final-source-overlay.tar.zst', 'EXTRA-GUEST4-MANIFEST.json',
    'EXTRA-GUEST4-CHUNKS.json', 'NATIVE-RETURN-AUTHORIZATION.json', 'COMPONENT-INPUTS.json',
    'HOSTED-FINAL-PLAN.md', 'fetch_final_inputs.py', 'hydrate_final_inputs.py',
    'check_final_request.py', 'final_driver_adapter.py', 'freeze_final_request.py',
    'test_final_input_gates.py', 'test_final_driver_adapter.py',
    'stage_final_returns.py', 'test_stage_final_returns.py',
    'fetch_final_prefix.py', 'reuse_final_prefix.py',
    'yukon-final-qualification.yml',
    'drivers/run_guarded.py', 'drivers/final_qualification_common.py',
    'drivers/run_final_solution.py', 'drivers/run_final_axiom_audit.py',
    'drivers/assemble_final_qualification.py',
]


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-package', type=Path, required=True)
    ap.add_argument('--common-package', type=Path, required=True)
    ap.add_argument('--ready-after-root-review', action='store_true')
    a = ap.parse_args()
    native = a.native_package.resolve()
    common = a.common_package.resolve()
    source = json.loads((P / 'FINAL-SOURCE-MANIFEST.json').read_text())
    inputs = json.loads((P / 'COMPONENT-INPUTS.json').read_text())
    chunks = json.loads((P / 'EXTRA-GUEST4-CHUNKS.json').read_text())
    names = FILES + [r['path'] for r in chunks['chunks']]
    assert len(names) == len(set(names))
    assert all(not Path(n).is_absolute() and '..' not in Path(n).parts and '.private.' not in n for n in names)
    for name in names:
        assert (P / name).is_file() and not (P / name).is_symlink(), name
    pins = {n: dict(bytes=(P / n).stat().st_size, sha256=sha(P / n)) for n in names}
    for row in json.loads((P / 'FINAL-DRIVERS.json').read_text()):
        assert pins[row['path']]['sha256'] == row['sha256']
    ready = a.ready_after_root_review
    if ready:
        assert inputs['kind'] == 'ROOT_FROZEN_COMPLETE_FINAL_COMPONENT_INPUTS'
        assert inputs['launchable'] is True and inputs['root_reviewed'] is True
        assert all(inputs[lane]['complete_artifact_inventory_bound'] is True and
                   inputs[lane]['artifacts'] for lane in ['common', 'native'])
    request = dict(kind='EXACT_HOSTED_FINAL_QUALIFICATION_REQUEST',
        launchable=ready, root_reviewed=ready,
        preparation_status='READY_FOR_ACTUAL_COMPONENT_VALIDATION' if ready else 'UNLAUNCHABLE_PREPARATION_ONLY',
        candidate_source_tree_sha256=source['candidate_source_tree_sha256'],
        candidate_regular_files=989, candidate_source_bytes=17042364,
        claim=source['claim'], source_policy_entries=1000,
        trusted_commit='4ec66126dec5d108f3a2cd3862802d3bc6b7131d',
        requested_contract_commit='41ca6b6c3d415ea5b0849ecc56e4e9dce9b48b84',
        public_source_commit='54398711633e6cc4ed9c821c6c32f5474100f076',
        native_package_commit='005388644864ab88209b16a8dfc1368992314c88',
        native_request_sha256=sha(native / 'REQUEST.json'),
        native_source_manifest_sha256=sha(native / 'CLOSURE-NATIVE.json'),
        original_guest_seed_source_manifest_sha256='1a1f6c5976339d5f7f823118192d94f0bde882a06f06394cde6f882019b3979c',
        common_package_files={n: dict(bytes=(common / n).stat().st_size, sha256=sha(common / n))
            for n in ['CLOSURE-809.json', 'TRUSTED-MANIFEST.json', 'SEED-MANIFEST.json',
                      'EXTERNAL-IMPORTS.json', 'REVIEW-MANIFEST.json']},
        file_pins=pins, expected_total_Lean_modules=988,
        component_modules=dict(common=774, guest97=97, native=107, extra_guest4=4),
        final_integration_targets=json.loads((P / 'FINAL-MODULE-PARTITION.json').read_text())['remaining_final_build_targets'],
        compiler_processes=1, memory_floor_mib=1536, disk_floor_mib=512,
        concurrent_disk_reserve_mib=128, required_allowed_cpu=0,
        proof_environment_has_credentials=False, Yukon_secret_used=False,
        official_submission_performed=False, full_certificate=False, official_acceptance=False,
        publication_requires_concrete_root_review=True)
    (P / 'FINAL-REQUEST.json').write_text(json.dumps(request, indent=2) + '\n')
    print(json.dumps(dict(status=request['preparation_status'], launchable=ready,
                         request_sha256=sha(P / 'FINAL-REQUEST.json'),
                         pinned_files=len(pins), native_request_sha256=request['native_request_sha256'],
                         compiler_started=False, published=False)))


if __name__ == '__main__':
    main()
