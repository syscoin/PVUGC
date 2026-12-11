#!/usr/bin/env python3
"""Exact reviewed common-runner functions, reused without changing their bodies.
The native driver supplies P,Q,M,TRUSTED explicitly before invoking them.
"""
from pathlib import Path
import hashlib,json,os,shutil,signal,subprocess,time

def sha(p):
    with Path(p).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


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


def sources_unchanged():
    for n,r in M.items():assert sha(Q/r['path'])==r['sha256'],n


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

