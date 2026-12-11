#!/usr/bin/env python3
"""Freeze an explicit native-only request and reviewable publication path list.

This writes local metadata only. It never uploads, changes a ref, or dispatches.
"""
from pathlib import Path
import hashlib,json

P=Path(__file__).resolve().parent
PREFIX='research/yukon-stateless/ci/r50-native/'
FILES=[
 'CLOSURE-NATIVE.json','TRUSTED-MANIFEST.json','EXTERNAL-IMPORTS-NATIVE.json',
 'NATIVE-SEED-MANIFEST.json','SOURCE-OVERLAY.json','SEED-PREPARATION-RECEIPT.json',
 'PUBLIC-SEED-MANIFEST.json','PUBLIC-CHECKPOINT01-MANIFEST.json','INITIAL-SEED-MODULES.json',
 'NATIVE-OUTPUT-SCHEMA.json','NATIVE-PREBUILD-PLAN.md','PLAN-CLARIFICATION.json',
 'LICENSE','THIRD_PARTY_NOTICES.md','REUSED-RUNNER-FUNCTIONS.json',
 'native_seed_validation.py','native_runner_functions.py','public_delta_validation.py',
 'run_native_proofs.py','fetch_common_inputs.py','test_fetch_common_inputs.py',
 'test_run_native_proofs.py','validate_native_delta.py','test_validate_native_delta.py',
 'test_native_fatal_latch.py','check_preparation_consistency.py',
 'native-source-overlay.tar.zst','SEED-CHUNKS.json','yukon-native-components.yml',
 'render_native_workflow.py','freeze_native_request.py',
]
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def blob(data):return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def read(name):return json.loads((P/name).read_text())
def save(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n')

def main():
    c=read('CLOSURE-NATIVE.json'); chunks=read('SEED-CHUNKS.json')
    assert chunks['archive_bytes']==82501199 and chunks['archive_sha256']=='6f518fdc2d9446f435c8ed8436ce9712d65d0da574781ed842176485742fae21'
    assert len(chunks['chunks'])==158 and all(len(x['git_blob'])==40 for x in chunks['chunks'])
    pins={n:{'bytes':(P/n).stat().st_size,'sha256':sha(P/n)} for n in FILES}
    request=dict(kind='NATIVE107_PROOF_COMPONENT_CI_REQUEST',
      source_manifest_sha256=pins['CLOSURE-NATIVE.json']['sha256'],
      native_seed_archive_sha256=chunks['archive_sha256'],
      native_seed_source_manifest_sha256=read('NATIVE-SEED-MANIFEST.json')['source_manifest_sha256'],
      public_seed_archive_sha256='2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c',
      native_build_targets=c['phase1']+c['phase2'],public_unlockers=c['public_unlockers'],
      public_unlocker_builds_allowed=False,private_VM2_source_included=False,full_Solution_included=False,
      official_verification=False,full_certificate=False,compiler_processes=1,
      public_common_run_id=48750398977,public_common_workflow_head='ff3563d3fddf2fe77517b14acccb3917fb824921',
      initial_public_artifact_id=16503334698,initial_public_artifact_bytes=28521981,
      initial_public_artifact_sha256='5a106a98a2a480767b9a598879b237f9c6493668a29c4c9e4ec3f54d5b84805c',
      active_shared_compiler_changes=False,file_pins=pins,
      acceptance_scope='Genuine component source/artifact receipts only; normal owner adoption and final full certificate remain separate.')
    save(P/'REQUEST.json',request)
    entries=[]
    overlay=read('review/OVERLAY-BLOB.json')
    for n in FILES+['REQUEST.json']:
        data=(P/n).read_bytes();record=dict(path=PREFIX+n,local_file=n,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob=blob(data),mode='100644',type='blob')
        record['detached_blob_uploaded']=(n=='native-source-overlay.tar.zst' and overlay.get('detached_blob_uploaded', False))
        if n=='native-source-overlay.tar.zst':assert record['git_blob']==overlay['git_blob']
        entries.append(record)
    for row in chunks['chunks']:
        assert row['path'].startswith('seed-chunks/') and '..' not in row['path']
        entries.append(dict(path=PREFIX+row['path'],chunk_index=row['index'],bytes=row['bytes'],sha256=row['sha256'],git_blob=row['git_blob'],mode='100644',type='blob',detached_blob_uploaded=True))
    wf=(P/'yukon-native-components.yml').read_bytes()
    entries.append(dict(path='.github/workflows/yukon-native-components.yml',local_file='yukon-native-components.yml',bytes=len(wf),sha256=hashlib.sha256(wf).hexdigest(),git_blob=blob(wf),mode='100644',type='blob',detached_blob_uploaded=False))
    assert len(entries)==len({x['path'] for x in entries})<300
    assert not any('.private.' in x['path'] or '/review/' in x['path'] or 'VM2' in x['path'] or 'Solution' in x['path'] for x in entries)
    save(P/'review'/'PUBLICATION-PREPARED.json',dict(
      kind='REVIEW_REQUIRED_NATIVE_COMPONENT_PUBLICATION_PLAN',repository='syscoin/PVUGC',
      target_branch='ci/yukon-r42-verify-20261210',expected_branch_head='b69afbbe41fa548c3c7452ec6d05ffa55973dac3',
      request_sha256=sha(P/'REQUEST.json'),entries=entries,changed_path_count=len(entries),
      publication_byte_total=sum(x['bytes'] for x in entries),old_common_workflow_changed=False,
      old_r25_workflow_changed=False,refs_updated=False,commit_created=False,job_dispatched=False,
      root_review_and_expected_head_recheck_required=True))
    print(json.dumps(dict(status='LOCAL_REQUEST_AND_PUBLICATION_PLAN_PREPARED',request_sha256=sha(P/'REQUEST.json'),publication_plan_sha256=sha(P/'review'/'PUBLICATION-PREPARED.json'),changed_paths=len(entries),detached_chunks=158,ref_or_commit_mutations=False)))

if __name__=='__main__':main()
