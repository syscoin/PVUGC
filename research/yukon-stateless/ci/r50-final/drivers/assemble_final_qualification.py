#!/usr/bin/env python3
"""Assemble publication evidence only from actual final build/audit/policy passes."""
from pathlib import Path
import argparse
import json
import re
import shutil
import subprocess
import sys
from final_qualification_common import (ROOT, ALLOWED, REQUIRED, check_project_sources,
    check_trusted_sources, contract_binding, sha, source_snapshot, toolchain_pins,
    verify_guard_receipt, write_json)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-receipt', type=Path, required=True)
    parser.add_argument('--audit-receipt', type=Path, required=True)
    parser.add_argument('--trusted', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--label', required=True)
    args = parser.parse_args()
    assert re.fullmatch(r'[a-z0-9_-]+', args.label)
    build = json.loads(args.build_receipt.read_text())
    audit = json.loads(args.audit_receipt.read_text())
    assert build['status'] == 'exact_full_solution_build_passed' and build['exit_code'] == 0
    assert audit['status'] == 'exact_final_type_and_allowed_axiom_audit_passed' and audit['exit_code'] == 0
    assert audit['build_receipt_sha256'] == sha(args.build_receipt)
    assert audit['all_required_declarations_checked'] is True
    assert [row['name'] for row in audit['declarations']] == REQUIRED
    assert all(row['exact_type_checked'] is True and row['axioms_checked'] is True
               and set(row['dependencies']) <= ALLOWED for row in audit['declarations'])
    request = json.loads(Path(build['request_file']).read_text())
    assert sha(build['request_file']) == build['request_sha256']
    project = Path(request['project'])
    snapshot = source_snapshot(request['candidate_source_root'])
    digest = snapshot['candidate_source_tree_sha256']
    assert digest == build['candidate_source_tree_sha256'] == audit['candidate_source_tree_sha256']
    assert snapshot['claim'] == build['claim'] == audit['claim']
    assert build['contract_head'] == audit['contract_head']
    assert contract_binding(args.trusted, build['contract_head']) == build['contract_binding'] == audit['contract_binding']
    check_project_sources(project, snapshot)
    assert check_trusted_sources(project, args.trusted) == request['trusted_source_files']
    assert sha(args.trusted / 'verifier/check_submission.py') == request['trusted_source_policy_sha256']
    assert toolchain_pins(project) == build['toolchain_dependency_pins'] == audit['toolchain_dependency_pins']
    for row in build['solution_artifacts'] + build['actual_import_artifacts']:
        assert sha(row['path']) == row['sha256'], row['path']
    for receipt in [build, audit]:
        for file_key, sha_key in [('log_file', 'log_sha256'), ('stdout_file', 'stdout_sha256'),
                                  ('stderr_file', 'stderr_sha256')]:
            assert sha(receipt[file_key]) == receipt[sha_key]
    args.output.mkdir()
    command = [sys.executable, str(ROOT / 'run_guarded.py'), '--cwd', str(args.trusted.resolve()),
               '--label', args.label + '-policy', '--split-logs', '--', 'python3',
               str(args.trusted.resolve() / 'verifier/check_submission.py'),
               snapshot['candidate_source_root']]
    exit_code = subprocess.call(command)
    if exit_code:
        write_json(args.output / 'qualification.failed.json', {
            'status': 'source_policy_failed_after_build_and_audit', 'exit_code': exit_code,
            'candidate_source_tree_sha256': digest, 'no_qualification_created': True})
        return exit_code
    policy = verify_guard_receipt(ROOT / (args.label + '-policy.json'))
    assert source_snapshot(snapshot['candidate_source_root']) == snapshot
    check_project_sources(project, snapshot)
    assert check_trusted_sources(project, args.trusted) == request['trusted_source_files']
    assert sha(args.trusted / 'verifier/check_submission.py') == request['trusted_source_policy_sha256']
    assert toolchain_pins(project) == build['toolchain_dependency_pins']
    assert contract_binding(args.trusted, build['contract_head']) == build['contract_binding']
    entries = {}
    for name, value in [('full_solution_build', build), ('final_allowed_axiom_audit', audit),
                        ('source_policy', {**policy, 'log_file': policy['log']})]:
        entry = {'exit_code': 0, 'candidate_source_tree_sha256': digest}
        for field, digest_field, ending in [('log_file', 'log_sha256', 'log'),
                                            ('stdout_file', 'stdout_sha256', 'stdout.log'),
                                            ('stderr_file', 'stderr_sha256', 'stderr.log')]:
            source = Path(value[field])
            target = args.output / (name + '.' + ending)
            shutil.copy2(source, target)
            assert sha(target) == value[digest_field]
            entry[field] = target.name
            entry[digest_field] = value[digest_field]
        entries[name] = entry
    entries['final_allowed_axiom_audit'].update({key: audit[key] for key in
        ['dependencies', 'declarations', 'all_required_declarations_checked']})
    result = {'status': 'exact_local_qualification_passed',
              'candidate_source_tree_sha256': digest, 'claim': snapshot['claim'],
              'contract_head': build['contract_head'],
              'contract_binding': build['contract_binding'],
              'toolchain_dependency_pins': build['toolchain_dependency_pins'],
              'full_build_receipt_sha256': sha(args.build_receipt),
              'final_audit_receipt_sha256': sha(args.audit_receipt),
              'official_acceptance_observed': False, **entries}
    write_json(args.output / 'qualification.json', result)
    shutil.copy2(args.build_receipt, args.output / 'full-solution-build-receipt.json')
    shutil.copy2(args.audit_receipt, args.output / 'final-axiom-audit-receipt.json')
    shutil.copy2(ROOT / (args.label + '-policy.json'), args.output / 'source-policy-receipt.json')
    print(json.dumps({'status': result['status'], 'candidate_source_tree_sha256': digest,
                      'qualification_sha256': sha(args.output / 'qualification.json'),
                      'official_acceptance_observed': False}, indent=2))
    return 0

if __name__ == '__main__':
    sys.exit(main())
