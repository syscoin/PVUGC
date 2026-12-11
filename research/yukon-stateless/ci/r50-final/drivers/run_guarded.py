#!/usr/bin/env python3
"""Run one development Lean task with durable identity/resource receipts."""
import argparse,contextlib,fcntl,hashlib,json,os,pathlib,re,shutil,signal,subprocess,time

root=pathlib.Path(__file__).resolve().parent
ap=argparse.ArgumentParser()
ap.add_argument('--cwd',type=pathlib.Path,required=True)
ap.add_argument('--label',required=True)
ap.add_argument('--split-logs',action='store_true',help='Preserve actual stdout and stderr separately, plus a combined evidence log')
ap.add_argument('command',nargs=argparse.REMAINDER)
a=ap.parse_args()
cmd=a.command[1:] if a.command and a.command[0]=='--' else a.command
assert cmd
lock=(root/'shared-build.lock').open('a+')
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
env=os.environ.copy()
env['PATH']=str(root/'lean-4.33.1-linux/bin')+os.pathsep+env.get('PATH','')
env['LEAN_NUM_THREADS']='1'
env['MIMALLOC_PURGE_DELAY']='0'
cpu=min(os.sched_getaffinity(0))
cmd=['taskset','-c',str(cpu)]+cmd
started=time.time()
manifest=a.cwd/'lake-manifest.json'
pin_before=hashlib.sha256(manifest.read_bytes()).hexdigest() if manifest.exists() else None
log=root/(a.label+('.stdout.log' if a.split_logs else '.log'))
stderr_log=root/(a.label+'.stderr.log') if a.split_logs else None
record={'label':a.label,'cwd':str(a.cwd),'command':cmd,'start_unix':started,'manifest_sha256_before':pin_before,'memory_floor_mib':1536,'disk_floor_mib':512,'cpu':cpu,'kind':'development_only_not_official_acceptance'}
state=root/'agent-state.json'
state.write_text(json.dumps(record,indent=2)+'\n')
last_print=0; minmem=10**30; stop=None

def group_live(pgid):
 for stat in pathlib.Path('/proc').glob('[0-9]*/stat'):
  try:
   # Fields after the final ')' begin with state, ppid, pgrp.
   fields=stat.read_text().rsplit(')',1)[1].split()
   if int(fields[2])==pgid and fields[0]!='Z':return True
  except (FileNotFoundError,ProcessLookupError,ValueError):pass
 return False

def active_lean_processes(pgid):
 # Inspect only this owned process group, in the guard's own process namespace.
 # Report source filenames, never arbitrary environment variables or arguments.
 processes=[]
 for stat in pathlib.Path('/proc').glob('[0-9]*/stat'):
  try:
   fields=stat.read_text().rsplit(')',1)[1].split()
   if int(fields[2])!=pgid or fields[0]=='Z':continue
   args=(stat.parent/'cmdline').read_bytes().split(b'\0')
   if not args or pathlib.Path(args[0].decode(errors='replace')).name!='lean':continue
   sources=[]
   for arg in args[1:]:
    value=arg.decode(errors='replace')
    if value.endswith('.lean'):sources.append(value)
   processes.append({'pid':int(stat.parent.name),'sources':sources,
                     'start_ticks':int(fields[19]),'process_state':fields[0],
                     'cpu_seconds':round((int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK'),3),
                     'rss_bytes':int(fields[21])*os.sysconf('SC_PAGE_SIZE')})
  except (FileNotFoundError,ProcessLookupError,PermissionError,ValueError):pass
 return processes

def active_lean_sources(pgid):
 return sorted({s for process in active_lean_processes(pgid) for s in process['sources']})

def process_age_seconds(process):
 uptime=float(pathlib.Path('/proc/uptime').read_text().split()[0])
 return uptime-process['start_ticks']/os.sysconf('SC_CLK_TCK')

def stop_owned_group(proc):
 # Lake may exit before its Lean child. Keep ownership until the whole group
 # has stopped, preventing a subsequent job from racing the inherited lock.
 actions=[]
 for sig,seconds in [(signal.SIGINT,3),(signal.SIGTERM,3),(signal.SIGKILL,3)]:
  if not group_live(proc.pid):break
  try:os.killpg(proc.pid,sig)
  except ProcessLookupError:break
  actions.append(signal.Signals(sig).name)
  deadline=time.monotonic()+seconds
  while group_live(proc.pid) and time.monotonic()<deadline:
   proc.poll()
   time.sleep(0.1)
 proc.wait()
 if group_live(proc.pid):raise RuntimeError('Owned compiler process group survived stop; keep lock and inspect')
 return actions

with contextlib.ExitStack() as stack:
 out=stack.enter_context(log.open('w'))
 err=stack.enter_context(stderr_log.open('w')) if stderr_log is not None else subprocess.STDOUT
 p=subprocess.Popen(cmd,cwd=a.cwd,env=env,stdout=out,stderr=err,start_new_session=True,pass_fds=(lock.fileno(),))
 record['pid']=p.pid
 state.write_text(json.dumps(record,indent=2)+'\n')
 boundary_path=root/(a.label+'.boundary-stop.json')
 seen_control=None;pending_boundary=None
 while p.poll() is None:
  mi={l.split(':')[0]:int(l.split()[1])*1024 for l in pathlib.Path('/proc/meminfo').read_text().splitlines() if ':' in l and l.split()[1].isdigit()}
  available=mi['MemAvailable'];minmem=min(minmem,available)
  free=shutil.disk_usage(a.cwd).free
  # A future caller can request a pause after the *currently running* normal
  # Lake module. This is cooperative orchestration, not a proof/checker change.
  # The already-running version of this guard cannot be retrofitted by editing
  # this script. Requests naming an inactive module or multiple Lean workers
  # are rejected, never interpreted as permission to kill a later long proof.
  if pending_boundary is None and boundary_path.is_file():
   control_bytes=boundary_path.read_bytes()
   control_sha=hashlib.sha256(control_bytes).hexdigest()
   if control_sha!=seen_control:
    seen_control=control_sha
    try:request=json.loads(control_bytes)
    except json.JSONDecodeError:request={}
    module=request.get('module','')
    active=active_lean_processes(p.pid)
    normal_lake=any(pathlib.Path(cmd[i]).name=='lake' and cmd[i+1]=='build' for i in range(len(cmd)-1))
    source=a.cwd/(module.replace('.','/')+'.lean')
    wanted=[worker for worker in active if any((pathlib.Path(s) if pathlib.Path(s).is_absolute() else a.cwd/s).resolve()==source.resolve() for s in worker['sources'])]
    if normal_lake and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.]*',module) and len(active)==1 and len(wanted)==1:
     pending_boundary={'module':module,'source':str(source),'pid':wanted[0]['pid'],
                       'requested_unix':time.time(),'log_offset':log.stat().st_size,
                       'request_sha256':control_sha,'reason':request.get('reason','module boundary requested')}
     record['pending_boundary_stop']=pending_boundary
     state.write_text(json.dumps(record,indent=2)+'\n')
    else:
     rejection={'request_sha256':control_sha,'module':module,'status':'not acted on',
                'reason':'Request must name the sole currently active normal-Lake Lean module',
                'active_lean_sources':[s for worker in active for s in worker['sources']]}
     (root/(a.label+'.boundary-stop-rejected.json')).write_text(json.dumps(rejection,indent=2)+'\n')
  if pending_boundary is not None:
   active=active_lean_processes(p.pid)
   if not any(worker['pid']==pending_boundary['pid'] for worker in active):
    module=pending_boundary['module'];rel=module.replace('.','/')+'.lean'
    trace=a.cwd/'.lake/build/lib/lean'/(module.replace('.','/')+'.trace')
    trace_complete=trace.is_file() and trace.stat().st_mtime>=pending_boundary['requested_unix']
    recent=log.read_bytes()[pending_boundary['log_offset']:].decode(errors='replace')
    failed=('error: '+rel+':') in recent or ('error: '+pending_boundary['source']+':') in recent
    if trace_complete or failed:
     if any(process_age_seconds(worker)>1.5 for worker in active):
      rejection=dict(pending_boundary,status='not acted on',reason='Next module has already run beyond the safe boundary window')
      (root/(a.label+'.boundary-stop-rejected.json')).write_text(json.dumps(rejection,indent=2)+'\n')
      pending_boundary=None;record.pop('pending_boundary_stop',None)
     else:
      stop='cooperative_module_boundary'
      record['boundary_stop']=dict(pending_boundary,completed_trace_observed=trace_complete,source_failure_observed=failed)
      record['stop_signals']=stop_owned_group(p)
      record['owned_group_stopped']=True
      break
  if available<1536*1024**2 or free<512*1024**2:
   stop='memory_guard' if available<1536*1024**2 else 'disk_guard'
   record['stop_signals']=stop_owned_group(p)
   record['owned_group_stopped']=True
   break
  if time.time()-last_print>=20:
   active=active_lean_processes(p.pid)
   data={'label':a.label,'pid':p.pid,'elapsed_seconds':round(time.time()-started,1),'mem_available_mib':available//1024**2,'disk_free_mib':free//1024**2,'log_bytes':log.stat().st_size+(stderr_log.stat().st_size if stderr_log is not None else 0),'active_lean_sources':sorted({s for worker in active for s in worker['sources']}),'active_lean_processes':active}
   record['last_progress']=data
   state.write_text(json.dumps(record,indent=2)+'\n')
   print(json.dumps(data),flush=True);last_print=time.time()
  time.sleep(0.5)
 rc=p.wait()
if stderr_log is not None:
 stdout_bytes=log.read_bytes();stderr_bytes=stderr_log.read_bytes()
 record.update({'stdout_file':str(log),'stdout_sha256':hashlib.sha256(stdout_bytes).hexdigest(),
                'stderr_file':str(stderr_log),'stderr_sha256':hashlib.sha256(stderr_bytes).hexdigest(),
                'combined_log_order':'stdout followed by a labeled stderr section; original streams are retained separately'})
 combined=root/(a.label+'.log')
 combined.write_bytes(stdout_bytes+b'\n--- original stderr stream ---\n'+stderr_bytes)
 log=combined
record.update({'exit_code':rc,'stopped_by':stop,'elapsed_seconds':round(time.time()-started,3),'minimum_available_memory_mib':minmem//1024**2,'manifest_sha256_after':hashlib.sha256(manifest.read_bytes()).hexdigest() if manifest.exists() else None,'log':str(log),'log_sha256':hashlib.sha256(log.read_bytes()).hexdigest(),'complete':True})
(root/(a.label+'.json')).write_text(json.dumps(record,indent=2)+'\n')
state.write_text(json.dumps(record,indent=2)+'\n')
print(log.read_text(errors='replace')[-10000:],flush=True)
print(json.dumps(record,indent=2),flush=True)
if record['manifest_sha256_after']!=pin_before:raise SystemExit('Manifest changed; inspect before proceeding')
raise SystemExit(rc if rc>=0 else 128-rc)
