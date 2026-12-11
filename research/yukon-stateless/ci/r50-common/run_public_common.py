#!/usr/bin/env python3
"""Public809 proof-component prebuild; never a candidate/official certificate.

Commands prepare, batch and export operate on an unchanged trusted checkout,
the exact public809 source, and authentic compatible seed artifacts. Candidate
compiler processes receive a small explicit environment with no credentials.
"""
from pathlib import Path,PurePosixPath
import argparse,fcntl,hashlib,io,json,os,shutil,signal,subprocess,tarfile,time
import zstandard

PUBLIC='54398711633e6cc4ed9c821c6c32f5474100f076'
TRUSTED='4ec66126dec5d108f3a2cd3862802d3bc6b7131d'
LEAN='e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550'
LAKE='60330ab6f07dce20f3fa9ebb08e8b984ea9549eac172afeb15d9d2227060e2b3'
SEED='2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c'
R43='https://api.github.com/repos/syscoin/PVUGC/actions/runs/48669512933'
NOTICES=['LICENSE','THIRD_PARTY_NOTICES.md']
ap=argparse.ArgumentParser()
ap.add_argument('operation',choices=['prepare','batch','export','acknowledge','finalize'])
ap.add_argument('--package',type=Path,required=True)
ap.add_argument('--project',type=Path,required=True)
ap.add_argument('--public-source',type=Path)
ap.add_argument('--evidence',type=Path,required=True)
ap.add_argument('--batch-id',default='00')
ap.add_argument('--mode',choices=['full624','strict9'],default='full624')
args=ap.parse_args();P=args.package.resolve();Q=args.project.resolve();E=args.evidence.resolve();E.mkdir(parents=True,exist_ok=True)
STATE=E/'state.json';C=json.loads((P/'CLOSURE-809.json').read_text());M=C['source_modules']
def sha(p):
    with Path(p).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def save(x):STATE.write_text(json.dumps(x,indent=2)+'\n')
def assert_trusted():
    manifest=json.loads((P/'TRUSTED-MANIFEST.json').read_text())
    assert manifest['trusted_commit']==TRUSTED
    for row in manifest['files']:
        p=Q/row['path'];assert p.is_file() and not p.is_symlink()
        assert sha(p)==row['sha256'],('Trusted source changed',row['path'])
    assert json.loads((Q/'lake-manifest.json').read_text())==manifest['dependencies']
    for row in manifest['dependencies']['packages']:
        assert row['type']=='git'
        # This pinned manifest prints one Lean identifier with quotation marks;
        # Lake's directory for that package omits the identifier delimiters.
        directory='riscv-zkvm' if row['name']=='«riscv-zkvm»' else row['name']
        package=Q/'.lake/packages'/directory
        actual=subprocess.check_output(['git','rev-parse','HEAD'],cwd=package,text=True).strip()
        assert actual==row['rev'],('Dependency commit mismatch',row['name'])
        subprocess.run(['git','diff','--exit-code','HEAD'],cwd=package,check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
def reconstruct_seed():
    manifest_path=P/'SEED-CHUNKS.json'; archive=P/'public809-topP-seed150.tar.zst'
    if manifest_path.is_file():
        cm=json.loads(manifest_path.read_text());assert cm['archive_name']==archive.name
        assert cm['archive_bytes']==61018803 and cm['archive_sha256']==SEED
        digest=hashlib.sha256();offset=0
        temporary=archive.with_suffix(archive.suffix+'.join')
        with temporary.open('xb') as output:
          for index,row in enumerate(cm['chunks']):
            name=PurePosixPath(row['path'])
            assert not name.is_absolute() and '..' not in name.parts
            assert row['index']==index and row['offset']==offset
            part=P/name;assert part.is_file() and not part.is_symlink()
            data=part.read_bytes()
            assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
            blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            assert row.get('git_blob')==blob,('Chunk Git blob mismatch',index)
            output.write(data);digest.update(data);offset+=len(data)
        assert offset==cm['archive_bytes'] and digest.hexdigest()==SEED
        if archive.exists():assert sha(archive)==SEED;temporary.unlink()
        else:temporary.rename(archive)
        (E/'seed-chunk-verification.json').write_text(json.dumps(dict(
            manifest_sha256=sha(manifest_path),chunks=len(cm['chunks']),
            archive_sha256=SEED,archive_bytes=offset,all_chunk_hashes_verified=True,
            all_Git_blob_ids_verified=True),indent=2)+'\n')
    assert archive.is_file() and sha(archive)==SEED
def sources_unchanged():
    for n,r in M.items():assert sha(Q/r['path'])==r['sha256'],n
def preserve_notices(destination):
    trusted=json.loads((P/'TRUSTED-MANIFEST.json').read_text())
    by_path={row['path']:row for row in trusted['files']}
    for name in NOTICES:
        assert sha(P/name)==by_path[name]['sha256'],('Pinned upstream notice mismatch',name)
        shutil.copy2(P/name,destination/name)
    shutil.copy2(P/'PREBUILD-PLAN.md',destination/'PREBUILD-PLAN.md')
def clean_env(binpath):
    return dict(PATH=str(binpath)+':/usr/bin:/bin',LANG='C.UTF-8',LC_ALL='C.UTF-8',
                TMPDIR=str(Q/'.prebuild-tmp'),LEAN_NUM_THREADS='1',MIMALLOC_PURGE_DELAY='0')
def group_live(pgid):
    for p in Path('/proc').glob('[0-9]*/stat'):
        try:
            f=p.read_text().rsplit(')',1)[1].split()
            if int(f[2])==pgid and f[0]!='Z':return True
        except (OSError,ValueError):pass
    return False
def stop_group(proc):
    for sig in [signal.SIGINT,signal.SIGTERM,signal.SIGKILL]:
        if not group_live(proc.pid):break
        try:os.killpg(proc.pid,sig)
        except ProcessLookupError:break
        until=time.monotonic()+3
        while time.monotonic()<until and group_live(proc.pid):proc.poll();time.sleep(.1)
    proc.wait();assert not group_live(proc.pid),'Owned compiler group survived stop'
def run_guarded(cmd,log,env,deadline):
    cpu=min(os.sched_getaffinity(0));actual=['taskset','-c',str(cpu)]+cmd
    start=time.time();minimum=int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')))*1024;reason=None;maximum_workers=0
    with log.open('w') as output:
        proc=subprocess.Popen(actual,cwd=Q,env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
        last=0
        while proc.poll() is None:
            mem=int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')))*1024
            minimum=min(minimum,mem);workers=0
            for stat in Path('/proc').glob('[0-9]*/stat'):
                try:
                    f=stat.read_text().rsplit(')',1)[1].split()
                    if int(f[2])!=proc.pid or f[0]=='Z':continue
                    command=(stat.parent/'cmdline').read_bytes().split(b'\0')
                    if command and Path(command[0].decode(errors='replace')).name=='lean':workers+=1
                except (OSError,ValueError):pass
            maximum_workers=max(maximum_workers,workers)
            if mem<1536*1024**2:reason='memory_floor'
            elif shutil.disk_usage(Q).free<512*1024**2:reason='disk_floor'
            elif workers>1:reason='more_than_one_Lean_worker'
            elif time.time()>=deadline:reason='checkpoint_or_job_deadline'
            if reason:stop_group(proc);break
            if time.time()-last>=20:
                print(json.dumps(dict(event='prebuild_progress',elapsed=time.time()-start,mem_available_mib=mem//1024**2,Lean_workers=workers)),flush=True);last=time.time()
            time.sleep(.5)
        code=proc.wait();assert not group_live(proc.pid),'Owned compiler children remained after Lake exited'
    return dict(command=actual,exit_code=code,stopped_by=reason,elapsed_seconds=time.time()-start,
                minimum_available_memory_mib=minimum//1024**2,max_Lean_workers=maximum_workers,
                log=log.name,log_sha256=sha(log))
def roots_for_imports(state):
    return [Q/'.lake/build/lib/lean']+[p/'.lake/build/lib/lean' for p in sorted((Q/'.lake/packages').iterdir()) if p.is_dir()]+[Path(state['toolchain_bin']).parent/'lib/lean']
def external_inventory(state, expected):
    roots=roots_for_imports(state);rows=[]
    for module,digest in sorted(expected.items()):
        suffix=Path(*module.split('.')).with_suffix('.olean')
        path=next((root/suffix for root in roots if (root/suffix).is_file()),None)
        actual=sha(path) if path else None
        rows.append(dict(module=module,expected_sha256=digest,
            actual_sha256=actual,path=str(path) if path else None,
            status='missing' if path is None else 'match' if actual==digest else 'mismatch'))
    return rows
def prepare_external_imports(state, seed):
    external=json.loads((P/'EXTERNAL-IMPORTS.json').read_text())
    assert len(external)==98
    assert {row['module'] for row in external}==set(C['direct_external_imports'])
    expected={}
    for row in external+seed['external_import_objects']:
        assert row['module'] not in M,'External prerequisite must not be candidate code'
        assert row['module'] not in expected or expected[row['module']]==row['sha256']
        expected[row['module']]=row['sha256']
    before=external_inventory(state,expected)
    (E/'external-objects-before.json').write_text(json.dumps(before,indent=2)+'\n')
    unequal=[row['module'] for row in before if row['status']=='mismatch']
    assert not unequal,('Existing external object SHA mismatch; no overwrite attempted',unequal)
    missing=[row['module'] for row in before if row['status']=='missing']
    (Q/'.prebuild-tmp').mkdir(exist_ok=True)
    for module in missing:
        assert_trusted();sources_unchanged()
        receipt=run_guarded([str(Path(state['toolchain_bin'])/'lake'),'build',module],
            E/('external-build-'+module+'.log'),clean_env(Path(state['toolchain_bin'])),time.time()+600)
        receipt.update(module=module,expected_olean_sha256=expected[module],
                       scope='Pinned external prerequisite only; no candidate build target')
        (E/('external-build-'+module+'.json')).write_text(json.dumps(receipt,indent=2)+'\n')
        assert receipt['exit_code']==0 and not receipt['stopped_by'],receipt
        assert_trusted();sources_unchanged()
    after=external_inventory(state,expected)
    (E/'external-objects-after.json').write_text(json.dumps(after,indent=2)+'\n')
    wrong=[row for row in after if row['status']!='match']
    assert not wrong,('External imports remain absent or unequal after normal build',wrong)
    (E/'external-preparation.json').write_text(json.dumps(dict(
        required_modules=len(expected),normal_build_targets=missing,
        all_expected_olean_hashes_match=True,traces_rewritten=False,
        before_sha256=sha(E/'external-objects-before.json'),
        after_sha256=sha(E/'external-objects-after.json')),indent=2)+'\n')
def module_record(n,state):
    rel=Path(*n.split('.'));artifacts=[]
    for folder,exts in [('.lake/build/lib/lean',['.olean','.olean.hash','.ilean','.ilean.hash','.trace']),('.lake/build/ir',['.c','.c.hash'])]:
        for ext in exts:
            p=Q/folder/Path(str(rel)+ext);assert p.is_file() and not p.is_symlink(),str(p)
            artifacts.append(dict(path=str(p.relative_to(Q)),sha256=sha(p),bytes=p.stat().st_size))
    td=json.loads((Q/'.lake/build/lib/lean'/rel.with_suffix('.trace')).read_text());assert td.get('synthetic') is False
    lib=Q/'.lake/build/lib/lean';ir=Q/'.lake/build/ir'
    assert td['outputs']['o']==[(lib/Path(str(rel)+'.olean.hash')).read_text().strip()+'.olean']
    assert td['outputs']['i']==(lib/Path(str(rel)+'.ilean.hash')).read_text().strip()+'.ilean'
    assert td['outputs']['c']==(ir/Path(str(rel)+'.c.hash')).read_text().strip()+'.c'
    imports=[];roots=roots_for_imports(state)
    for dep in M[n]['imports']:
        suf=Path(*dep.split('.')).with_suffix('.olean');p=next((r/suf for r in roots if (r/suf).is_file()),None);assert p is not None,(n,dep)
        imports.append(dict(module=dep,sha256=sha(p)))
    return dict(module=n,source_sha256=M[n]['sha256'],public_git_blob=M[n]['git_blob'],imports=imports,artifacts=artifacts)

if args.operation=='prepare':
    assert not STATE.exists()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=Q,text=True).strip()==TRUSTED
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.public_source,text=True).strip()==PUBLIC
    subprocess.run(['git','diff','--exit-code','HEAD'],cwd=Q,check=True)
    subprocess.run(['git','diff','--exit-code','HEAD'],cwd=args.public_source,check=True)
    assert_trusted()
    preserve_notices(E)
    # Run the pinned source policy on the complete exact public submission,
    # before installing candidate objects or evaluating any candidate source.
    policy_command=['/usr/bin/python3',str(Q/'verifier/check_submission.py'),
                    str(args.public_source/'submission')]
    policy=subprocess.run(policy_command,cwd=Q,capture_output=True,text=True)
    policy_log=E/'public-source-policy.log';policy_log.write_text(policy.stdout+policy.stderr)
    (E/'public-source-policy.json').write_text(json.dumps(dict(command=policy_command,
        exit_code=policy.returncode,public_source_commit=PUBLIC,
        checker_sha256=sha(Q/'verifier/check_submission.py'),log_sha256=sha(policy_log)),indent=2)+'\n')
    assert policy.returncode==0,'The unchanged source policy rejected public809'
    # A prior metadata-only step reads the public API with its automatic
    # read-only Actions token. This compiler process receives only public JSON.
    observation=E/'r43-terminal-observation.json'
    r43=json.loads(observation.read_text())
    status_receipt=json.loads((E/'r43-status-read-receipt.json').read_text())
    assert r43['id']==status_receipt['run_id']==48669512933
    assert r43['head_sha']==status_receipt['head_sha']=='4bc43f08829af82402b110fe9a36d5bb163cc9e2'
    assert r43['repository']['full_name']=='syscoin/PVUGC'
    assert status_receipt['observation_sha256']==sha(observation)
    assert -5 <= time.time()-status_receipt['observed_epoch'] <= 1200,'Stale retirement observation'
    assert r43.get('status')=='completed','R43 is still live; do not duplicate its proof work'
    reconstruct_seed()
    seed=json.loads((P/'SEED-MANIFEST.json').read_text());members={r['path']:r for r in seed['members']}
    # Only source-exact public closure is installed; no native/VM2 modules.
    for n,row in M.items():
        data=(args.public_source/'submission'/row['path']).read_bytes()
        assert hashlib.sha256(data).hexdigest()==row['sha256']
        p=Q/row['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    for conf in seed['configs']:assert sha(Q/Path(conf['path']).name)==conf['sha256']
    bins=[]
    for lean in Path('/srv/sig/.elan/toolchains').glob('*/bin/lean'):
        if sha(lean)==LEAN and sha(lean.with_name('lake'))==LAKE:bins.append(lean.parent)
    assert len(bins)==1,'Pinned cached compiler was not found uniquely'
    state=dict(kind='PUBLIC_COMPONENT_PREBUILD_NOT_CERTIFICATE',public_source_commit=PUBLIC,
      trusted_commit=TRUSTED,mode=args.mode,toolchain_bin=str(bins[0]),started=time.time(),
      seed_modules=[r['module'] for r in seed['modules']],completed=[],exported=[],
      source_manifest_sha256=sha(P/'CLOSURE-809.json'),seed_archive_sha256=SEED,
      full_certificate=False,official_verification=False,stop_reason=None)
    # Stock setup can omit candidate-only external prerequisites. Build only
    # absent pinned external modules normally, then require exact import hashes.
    # Any already present unequal object stops before any attempted overwrite.
    prepare_external_imports(state,seed)
    seen=set()
    with (P/'public809-topP-seed150.tar.zst').open('rb') as raw:
      with zstandard.ZstdDecompressor().stream_reader(raw) as stream:
        with tarfile.open(fileobj=stream,mode='r|') as tar:
          for item in tar:
            assert item.isfile() and item.name not in seen
            name=PurePosixPath(item.name);assert not name.is_absolute() and '..' not in name.parts
            data=tar.extractfile(item).read()
            if item.name=='MANIFEST.json':assert json.loads(data)==seed
            else:
              rec=members[item.name];assert len(data)==rec['bytes'] and hashlib.sha256(data).hexdigest()==rec['sha256']
              if item.name.startswith('.lake/build/'):
                p=Q/item.name;assert not p.exists(),('Seed would overwrite an existing object',str(p))
                p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);os.utime(p,(item.mtime,item.mtime))
            seen.add(item.name)
    assert seen==set(members)|{'MANIFEST.json'}
    (Q/'.prebuild-tmp').mkdir(exist_ok=True);save(state);sources_unchanged()
    # Original traces must be accepted by normal Lake without any rebuild.
    command=[str(bins[0]/'lake'),'--rehash','--no-build','build']+state['seed_modules']
    receipt=run_guarded(command,E/'seed-normal-lake-validation.log',clean_env(bins[0]),time.time()+600)
    (E/'seed-normal-lake-validation.json').write_text(json.dumps(receipt,indent=2)+'\n')
    assert receipt['exit_code']==0 and receipt['stopped_by'] is None,receipt
    for row in seed['modules']:
        for f in row['artifacts']:assert sha(Q/f['path'])==f['sha256'],'Normal Lake changed a seed artifact'
    strict=json.loads((P/'strict9.json').read_text())
    state['targets']=strict if args.mode=='strict9' else [n for n in C['topological_order'] if n not in set(state['seed_modules'])]
    assert len(state['targets'])==(9 if args.mode=='strict9' else 624)
    state['seed_normal_lake_validated']=True;save(state)
elif args.operation=='batch':
    state=json.loads(STATE.read_text());assert state.get('seed_normal_lake_validated')
    if state['stop_reason']:print('Previous stop preserved; no retry.');raise SystemExit(0)
    lock=(E/'build.lock').open('a+');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    start=time.time();global_deadline=state['started']+300*60
    for n in state['targets']:
        if n in state['completed']:continue
        if time.time()-start>=600:break
        if time.time()>=global_deadline-60:state['stop_reason']='global_job_budget';break
        ready=set(state['seed_modules'])|set(state['completed'])
        assert all(d not in M or d in ready for d in M[n]['imports']),n
        assert_trusted();sources_unchanged();log=E/('build-'+n+'.log')
        receipt=run_guarded([str(Path(state['toolchain_bin'])/'lake'),'build',n],log,
          clean_env(Path(state['toolchain_bin'])),min(global_deadline,time.time()+1800))
        (E/('build-'+n+'.json')).write_text(json.dumps(receipt,indent=2)+'\n')
        if receipt['exit_code'] or receipt['stopped_by']:
            state['stop_reason']=dict(module=n,receipt=receipt);save(state);raise SystemExit(1)
        module_record(n,state);state['completed'].append(n);save(state)
    save(state);print(json.dumps(dict(completed=len(state['completed']),remaining=len(state['targets'])-len(state['completed']),stop_reason=state['stop_reason'])))
elif args.operation=='finalize':
    state=json.loads(STATE.read_text());assert state.get('seed_normal_lake_validated')
    assert not state['stop_reason'] and len(state['completed'])==len(state['targets'])
    assert_trusted();sources_unchanged()
    targets=[C['target']] if state['mode']=='full624' else state['targets']
    command=[str(Path(state['toolchain_bin'])/'lake'),'--rehash','--no-build','build']+targets
    receipt=run_guarded(command,E/'final-normal-lake-target.log',
                        clean_env(Path(state['toolchain_bin'])),time.time()+600)
    receipt['targets']=targets;receipt['full_certificate']=False
    (E/'final-normal-lake-target.json').write_text(json.dumps(receipt,indent=2)+'\n')
    assert receipt['exit_code']==0 and not receipt['stopped_by']
    state['final_normal_lake_target_validated']=True;save(state)
elif args.operation=='acknowledge':
    # Called by YAML only after the corresponding artifact upload succeeded.
    state=json.loads(STATE.read_text())
    manifest=json.loads((E/('checkpoint-'+args.batch_id)/'manifest.json').read_text())
    names=[row['module'] for row in manifest['modules']]
    assert all(n in state['completed'] for n in names)
    state['exported']+= [n for n in names if n not in state['exported']]
    state.setdefault('uploaded_checkpoint_ids',[]).append(args.batch_id);save(state)
else:
    if not STATE.exists():print('No candidate work to export.');raise SystemExit(0)
    state=json.loads(STATE.read_text());sources_unchanged()
    fresh=[n for n in state['completed'] if n not in state['exported']]
    out=E/('checkpoint-'+args.batch_id);out.mkdir(exist_ok=True)
    preserve_notices(out)
    records=[module_record(n,state) for n in fresh]
    manifest=dict(kind='GENUINE_NORMAL_LAKE_PUBLIC_COMPONENT_DELTA_NOT_CERTIFICATE',
      public_source_commit=PUBLIC,trusted_commit=TRUSTED,seed_archive_sha256=SEED,
      compiler=dict(lean_sha256=LEAN,lake_sha256=LAKE),modules=records,
      complete_target_built=(len(state.get('targets',[]))>0 and len(state['completed'])==len(state['targets'])),
      mode=state['mode'],state=state,source_manifest_sha256=sha(P/'CLOSURE-809.json'),
      traces_modified=False,private_engine_included=False,
      redistribution_notices=[dict(path=name,sha256=sha(P/name)) for name in NOTICES],
      attribution_plan_sha256=sha(P/'PREBUILD-PLAN.md'))
    payload=[(P/name,name) for name in NOTICES+['PREBUILD-PLAN.md']]
    for row in records:
        payload.append((Q/M[row['module']]['path'],'source/'+M[row['module']]['path']))
        payload.extend((Q/f['path'],f['path']) for f in row['artifacts'])
        for ext in ['log','json']:
            p=E/('build-'+row['module']+'.'+ext);payload.append((p,'evidence/'+p.name))
    if state['stop_reason'] and isinstance(state['stop_reason'],dict):
        for ext in ['log','json']:
            p=E/('build-'+state['stop_reason']['module']+'.'+ext)
            if p.is_file():payload.append((p,'evidence/'+p.name))
    if records:
      archive=out/'public-common-delta.tar.zst'
      with archive.open('wb') as raw:
       with zstandard.ZstdCompressor(level=3,threads=0).stream_writer(raw) as stream:
        with tarfile.open(fileobj=stream,mode='w|') as tar:
          for p,name in payload:tar.add(p,arcname=name,recursive=False)
          data=(json.dumps(manifest,indent=2)+'\n').encode();info=tarfile.TarInfo('MANIFEST.json');info.size=len(data);tar.addfile(info,io.BytesIO(data))
      manifest['archive_sha256']=sha(archive);manifest['archive_bytes']=archive.stat().st_size
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    for name in ['state.json','seed-normal-lake-validation.json','seed-normal-lake-validation.log',
                 'r43-terminal-observation.json','r43-status-read-receipt.json',
                 'public-source-policy.json','public-source-policy.log',
                 'seed-chunk-verification.json','final-normal-lake-target.json','final-normal-lake-target.log']:
        if (E/name).is_file():shutil.copy2(E/name,out/name)
    for path in sorted(E.glob('external-*.json'))+sorted(E.glob('external-*.log')):
        shutil.copy2(path,out/path.name)
    print(json.dumps(dict(checkpoint=args.batch_id,new_modules=len(fresh),total_completed=len(state['completed']),directory=str(out))))
