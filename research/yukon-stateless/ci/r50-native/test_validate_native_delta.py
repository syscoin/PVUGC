#!/usr/bin/env python3
"""Bounded schema/rejection tests, never fabricated CI/Lean qualification."""
from pathlib import Path
import copy, hashlib, importlib.util, json, tempfile

P=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('native_validator',P/'validate_native_delta.py')
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
c,seed,trusted,external=v.check_package(P)
results=[]
def ok(name):results.append(dict(test=name,passed=True))
def rejects(name,fn):
    try:fn()
    except (v.h.Rejected,ValueError,KeyError):ok(name);return
    raise RuntimeError('Did not reject '+name)

ok('Frozen978 derivative source107 target97 guest102 external partition accepted')
for p in ['../escape','/absolute','a//b','a/./b','a\\b','a\x00b','']:
    rejects('unsafe path '+repr(p),lambda p=p:v.h.safe_name(p))

# A genuinely compiled guest seed row and its actual local artifacts. This is
# deliberately not represented as a new native107 compilation.
project=P.parents[1]/'proof-runtime-20261211/peer-safe-811'
row=next(r for r in seed['modules'] if r['module']=='ShrincsGolfCandidate.Match.Machine.FoldRun')
source='source/'+c['source_modules'][row['module']]['path']; sp=project/c['source_modules'][row['module']]['path']
idx={source:dict(bytes=sp.stat().st_size,sha256=v.sha(sp))}
for a in row['artifacts']:
    p=project/a['path'];v.h.check_file(p,a['sha256'],a['bytes']);idx[a['path']]=dict(bytes=p.stat().st_size,sha256=v.sha(p))
v.check_record(row,c,idx,lambda n:(project/n).read_bytes(),output=False)
ok('Actual FoldRun guest source/seven artifacts/trace accepted without native claim')
for name,mut in [
 ('selected source digest mismatch',lambda r:r.update(source_sha256='0'*64)),
 ('selected Git blob mismatch',lambda r:r.update(selected_git_blob='0'*40)),
 ('derivative relabelled pristine public',lambda r:r.update(public_git_blob=r['selected_git_blob'])),
 ('direct import mismatch',lambda r:r.update(imports=[])),
 ('artifact member scope mismatch',lambda r:r.update(artifacts=r['artifacts'][:-1]))]:
    x=copy.deepcopy(row);mut(x);rejects(name,lambda x=x:v.check_record(x,c,idx,lambda n:(project/n).read_bytes(),output=False))
rejects('guest seed cannot be emitted as native delta',lambda:v.check_record(row,c,idx,lambda n:(project/n).read_bytes()))
for n in c['public_unlockers']+['ShrincsGolfCandidate.R50Vm','ShrincsGolfCandidate.Match.TopP']:
    rejects('nonowned target '+n,lambda n=n:v.check_build({},b'',n,c))

# Real existing no-build evidence, under its actual150-module identity.
report=v.read_json(P.parent/'public-common-prebuild/staged/run48750398977-08/STAGED-MANIFEST.json')
checkpoint=Path(report['inputs'][0]['checkpoint_root'])
receipt=v.read_json(checkpoint/'seed-normal-lake-validation.json');log=(checkpoint/'seed-normal-lake-validation.log').read_bytes()
modules=receipt['command'][7:]
v.check_no_build(receipt,log,modules);ok('Actual public150 no-build receipt accepted under actual module list')
for name,mutation in [
 ('no-build nonzero exit',dict(exit_code=1)),
 ('no-build resource stop',dict(stopped_by='memory_floor')),
 ('no-build compiler observed',dict(max_Lean_workers=1)),
 ('no-build log hash differs',dict(log_sha256='0'*64))]:
    x=dict(receipt,**mutation);rejects(name,lambda x=x:v.check_no_build(x,log,modules))

# These in-memory schema fixtures test rejection only; no artifact, source,
# trace, run receipt or authorization file is generated from them.
auth=dict(run_id=123,workflow_head='a'*40,run_attempt=1)
meta=dict(expired=False,workflow_run=dict(id=123,head_sha='a'*40),name='native-proof-phase1-01-123-1',
          id=456,size_in_bytes=1,digest='sha256:'+'b'*64)
for name,mutation in [
 ('wrong workflow head',dict(workflow_run=dict(id=123,head_sha='c'*40))),
 ('wrong actual run',dict(workflow_run=dict(id=999,head_sha='a'*40))),
 ('wrong run attempt',dict(name='native-proof-phase1-01-123-2')),
 ('expired artifact',dict(expired=True)),
 ('artifact authenticated digest missing',dict(digest=None)),
 ('public artifact mislabelled native',dict(name='public809-common-01-123-1'))]:
    x=dict(meta,**mutation);rejects(name,lambda x=x:v.artifact_metadata(x,auth))

targets=c['phase1']+c['phase2'];initial=v.read_json(P/'INITIAL-SEED-MODULES.json')
state=dict(kind='DERIVATIVE_NATIVE_COMPONENT_PREBUILD_NOT_CERTIFICATE',run_id=123,workflow_head='a'*40,run_attempt=1,
 public_source_commit=v.PUBLIC,trusted_commit=v.TRUSTED,source_manifest_sha256=v.SOURCE_SHA,
 native_seed_archive_sha256=v.NATIVE_SEED,public_seed_archive_sha256=v.PUBLIC_SEED,targets=targets,
 seed_modules=initial,completed=targets[:1],exported=[],public_unlockers_available=[],seed_normal_lake_validated=True,
 unlockers_normal_lake_validated=False,stop_reason=None,started=1,toolchain_bin='/test-fixture-only/bin',
 full_certificate=False,official_verification=False)
ext={k:state[k] for k in ['public_source_commit','trusted_commit','source_manifest_sha256','native_seed_archive_sha256','public_seed_archive_sha256']}
ext.update(kind=v.NATIVE_KIND,compiler=dict(lean_sha256=v.LEAN,lake_sha256=v.LAKE),modules=[dict(module=targets[0])],
 complete_target_built=False,traces_modified=False,private_engine_included=False,full_certificate=False)
for name,change in [
 ('completed nonprefix',dict(completed=[targets[1]])),
 ('seed authority changed',dict(seed_modules=initial[:-1])),
 ('false full certificate',dict(full_certificate=True)),
 ('false official verification',dict(official_verification=True)),
 ('unknown unlocker',dict(public_unlockers_available=['ShrincsGolfCandidate.R50Vm'])),
 ('unlocker gate without inputs',dict(unlockers_normal_lake_validated=True)),
 ('wrong state head',dict(workflow_head='c'*40)),
 ('completed failed artifact',dict(stop_reason=dict(module=targets[0])))]:
    x=dict(state,**change);rejects(name,lambda x=x:v.check_state(ext,x,c,auth,initial))
x=dict(state,completed=targets[:63]);ex=dict(ext,modules=[dict(module=n) for n in targets[:63]])
rejects('phase2 before public unlockers',lambda:v.check_state(ex,x,c,auth,initial))

# Actual authorization does not exist yet; absence must fail closed.
rejects('missing explicit root authorization hash',lambda:v.check_authorization(P/'DOES-NOT-EXIST',None,P))

out=dict(status='PASS',scope='Validator code/schema tests with actual existing guest/no-build evidence; no native CI or Lean result fabricated',
 validator_sha256=v.sha(P/'validate_native_delta.py'),tests=results,count=len(results),native_run_authorized=False,
 native_delta_received=False,Lean_executed=False,adopted=False)
v.save(P/'VALIDATOR-TESTS.json',out)
print(json.dumps(dict(status='PASS',tests=len(results),validator_sha256=out['validator_sha256'])))
