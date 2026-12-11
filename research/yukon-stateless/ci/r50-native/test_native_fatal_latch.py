#!/usr/bin/env python3
"""Pure bounded fatal-latch schema tests; no source/cache/object reads."""
from pathlib import Path
import copy,importlib.util,json
P=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('native_validator',P/'validate_native_delta.py')
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
c=v.read_json(P/'CLOSURE-NATIVE.json');targets=c['phase1']+c['phase2'];n=targets[1]
# An in-memory parser fixture only. No compiler receipt, trace or artifact is
# generated, and its digest marker is never represented as actual build evidence.
state=dict(completed=targets[:1],stop_reason=None,fatal_validation=dict(
 kind='NATIVE_POST_COMPILE_VALIDATION_FAILURE',module=n,compiler_receipt='build-'+n+'.json',
 compiler_receipt_sha256='1'*64,compiler_exit_code=0,validation_exception_type='Rejected',
 validation_message='Parser fixture only',successful_prefix=targets[:1],failed_artifacts_exported=False))
results=[]
def ok(name):results.append(dict(test=name,passed=True))
def rejects(name,fn):
 try:fn()
 except v.h.Rejected:ok(name);return
 raise RuntimeError('Did not reject '+name)
v.check_fatal_shape(state,c);ok('Exact next-target fatal shape remains distinct from compiler failure')
for label,change in [
 ('wrong target',dict(module=targets[2])),('wrong prefix',dict(successful_prefix=[])),
 ('mislabelled compiler failure',dict(compiler_exit_code=1)),('Boolean exit code',dict(compiler_exit_code=False)),
 ('failed artifacts claimed exported',dict(failed_artifacts_exported=True)),
 ('wrong original receipt name',dict(compiler_receipt='different.json')),
 ('missing original receipt hash',dict(compiler_receipt_sha256=None)),
 ('unbounded message',dict(validation_message='x'*2049))]:
 x=copy.deepcopy(state);x['fatal_validation'].update(change)
 rejects(label,lambda x=x:v.check_fatal_shape(x,c))
x=copy.deepcopy(state);x['stop_reason']=dict(module=n)
rejects('Fatal latch cannot rewrite compile success as stop_reason',lambda:v.check_fatal_shape(x,c))
receipt=dict(status='PASS',scope='Pure fatal-latch schema fixtures only; no actual compiler/trace/artifact fabricated or cache read',
 validator_sha256=v.sha(P/'validate_native_delta.py'),tests=results,count=len(results),active_cache_read=False,Lean_executed=False)
v.save(P/'FATAL-LATCH-TESTS.json',receipt)
print(json.dumps(dict(status='PASS',tests=len(results),validator_sha256=receipt['validator_sha256'])))
