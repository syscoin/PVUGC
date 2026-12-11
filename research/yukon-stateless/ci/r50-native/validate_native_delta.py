#!/usr/bin/env python3
"""Strict isolated return validation for the exact derivative native107 lane.

This program never downloads, runs Lean, edits a source/trace, or adopts a cache.
An actual root-reviewed run authorization is mandatory for checkpoint staging.
The source is an attributed 809/811 derivative, not pristine public809.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, re, shutil, stat, subprocess, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HELPER_SHA = '5d9e8ea97725041bb2faa6a143c83e5723bfba87362d29a23c3f673e3acce249'
SOURCE_SHA = '63f716d838451a6bcd289b55f20bc4eac1c39ebccc4f3a966c26b06befb25b32'
# Original immutable guest97 seed provenance; its source/import rows are checked
# against the selected closure separately. VfBoot is outside the guest seed dependency closure.
SEED_SOURCE_SHA = '1a1f6c5976339d5f7f823118192d94f0bde882a06f06394cde6f882019b3979c'
NATIVE_SEED = '6f518fdc2d9446f435c8ed8436ce9712d65d0da574781ed842176485742fae21'
NATIVE_SEED_MANIFEST = 'ab2f2fa958655e2525c3008653abd9817f8f4db1737ad9238e3f85f2f68e9f2c'
PUBLIC_SEED = '2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c'
PUBLIC_SEED_MANIFEST = 'd407de0b37faee2bdeb9a864a6e7cdfa8ea7a126f806edb28bf54bac49cbadec'
PUBLIC_RUN = 48750398977
PUBLIC_HEAD = 'ff3563d3fddf2fe77517b14acccb3917fb824921'
PUBLIC = '54398711633e6cc4ed9c821c6c32f5474100f076'
TRUSTED = '4ec66126dec5d108f3a2cd3862802d3bc6b7131d'
LEAN = 'e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550'
LAKE = '60330ab6f07dce20f3fa9ebb08e8b984ea9549eac172afeb15d9d2227060e2b3'
TOOLCHAIN = '819816b2e0a3bf405af45ae5c7af2491d8f5bee6'
FIXED = {
 'public_delta_validation.py': HELPER_SHA,
 'CLOSURE-NATIVE.json': SOURCE_SHA,
 'NATIVE-SEED-MANIFEST.json': NATIVE_SEED_MANIFEST,
 'EXTERNAL-IMPORTS-NATIVE.json': '4d9f46d449ee2cd02fa7261e753a54ed11955ec8bb2a9844185ee3fa802ad235',
 'TRUSTED-MANIFEST.json': '056a370e9502c5e8ee29eb6acd2af62c9590b64079b9d6a3fa1996f953d3dc99',
 'SOURCE-OVERLAY.json': '736d737f1b7ecfd58289846f325ddf6d5b3ded104838c33710d9c57395eb6a2c',
 'PUBLIC-SEED-MANIFEST.json': PUBLIC_SEED_MANIFEST,
 'PUBLIC-CHECKPOINT01-MANIFEST.json': '01700b2787dd1395c25c15565157597bdf9ba963248cc7908903a45073271520',
 'INITIAL-SEED-MODULES.json': 'd680fd47edd11dad48400dd0c7f2f224dd7b36b2f9aa29205558faf2c9acb9ce',
 'LICENSE': 'b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1',
 'THIRD_PARTY_NOTICES.md': '230ea128c95d6c1f0275fc1fdaa121ca7ef9db3ec3c1bb102cd93994a5d2a621',
}
PUBLIC_VALIDATORS = {
 'c82eec33e94faba5b7959153996bcb6936e6a519ddc03b288fc84b78f40dfe12',
 'af052d0d7e08432e78d0c1b61bcc39e39384553247458e7ba992c3613c13ba28',
 HELPER_SHA,
}
INNER = 'native-component-delta.tar.zst'
NATIVE_KIND = 'GENUINE_NORMAL_LAKE_DERIVATIVE_NATIVE_DELTA_NOT_CERTIFICATE'
STAGE_KIND = 'ISOLATED_DERIVATIVE_NATIVE107_STAGE_NOT_CERTIFICATE'
STATUS = 'STAGED_VALIDATED_PENDING_OWNER_LAKE'
HEX40 = re.compile('[0-9a-f]{40}\\Z')
HEX64 = re.compile('[0-9a-f]{64}\\Z')

def raw_sha(p):
    with Path(p).open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

if raw_sha(HERE/'public_delta_validation.py') != HELPER_SHA:
    raise RuntimeError('Reviewed archive/trace helper changed')
spec = importlib.util.spec_from_file_location('reviewed_public_helpers', HERE/'public_delta_validation.py')
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
need, sha, js, read_json, save = h.need, h.sha, h.js, h.read_json, h.save

def digest(v): return isinstance(v, str) and HEX64.fullmatch(v) is not None

def check_package(package):
    for n, v in FIXED.items(): h.check_file(package/n, v)
    c = read_json(package/'CLOSURE-NATIVE.json')
    seed = read_json(package/'NATIVE-SEED-MANIFEST.json')
    trusted = read_json(package/'TRUSTED-MANIFEST.json')
    need(c['kind']=='EXACT_DERIVATIVE_NATIVE_AND_GUEST_SOURCE_CLOSURE', 'Wrong derivative source kind')
    need(c['base_commit']==PUBLIC and c['trusted_commit']==TRUSTED, 'Source/contract pin differs')
    need(len(c['source_modules'])==978 and len(c['phase1'])==62 and len(c['phase2'])==45,
         'Native source/target scope differs')
    targets = c['phase1']+c['phase2']; source = c['source_modules']
    need(len(set(targets))==107 and len(c['guest_seed_modules'])==97 and len(c['public_unlockers'])==6,
         'Repeated or wrong native partition')
    need(not(set(targets)&(set(c['guest_seed_modules'])|set(c['public_unlockers']))), 'Overlapping build ownership')
    need(c['private_VM2_source_included'] is False and c['full_Solution_included'] is False, 'Private source included')
    need(set(c['topological_order'])==set(source) and len(c['topological_order'])==978, 'Source order differs')
    seen=set()
    for n in c['topological_order']:
        r=source[n]
        need(h.MOD.fullmatch(n) and r['path']==n.replace('.','/')+'.lean', 'Invalid module/source path')
        need(digest(r['sha256']) and HEX40.fullmatch(r['git_blob']) and type(r['bytes']) is int and r['bytes']>0,
             'Invalid frozen source identity')
        need(all(d not in source or d in seen for d in r['imports']), 'Not a topological source order: '+n)
        seen.add(n)
    need(seed['source_manifest_sha256']==SEED_SOURCE_SHA and seed['whole_guest_v4_passed'] is True and
         seed['full_Solution_checked'] is False and seed['private_VM2_source_included'] is False and
         seed['original_traces_preserved'] is True, 'Guest seed scope differs')
    need(seed['compiler']==dict(lean_sha256=LEAN,lake_sha256=LAKE,commit=TOOLCHAIN), 'Guest seed compiler differs')
    need([r['module'] for r in seed['modules']]==c['guest_seed_modules'], 'Guest seed module order differs')
    need(seed['dependency_pins']==trusted['dependencies'], 'Dependency pins differ')
    ext=read_json(package/'EXTERNAL-IMPORTS-NATIVE.json')
    need(len(ext)==102 and all(r['candidate'] is False and r['module'] not in source and digest(r['sha256']) for r in ext),
         'Noncandidate external102 scope differs')
    need(len({r['module'] for r in ext})==len(ext), 'Repeated external module')
    initial=read_json(package/'INITIAL-SEED-MODULES.json')
    public_seed=read_json(package/'PUBLIC-SEED-MANIFEST.json')
    public01=read_json(package/'PUBLIC-CHECKPOINT01-MANIFEST.json')
    need(initial==[r['module'] for r in public_seed['modules']]+[r['module'] for r in public01['modules']]+
         c['guest_seed_modules'] and len(initial)==len(set(initial))==312, 'Frozen initial seed partition differs')
    return c,seed,trusted,{r['module']:r['sha256'] for r in ext}

def check_authorization(path, expected_sha, package):
    need(digest(expected_sha), 'Explicit root-reviewed authorization hash is mandatory')
    h.check_file(path, expected_sha); a=read_json(path)
    need(a.get('kind')=='ROOT_AUTHORIZED_NATIVE_CI_RETURN_V1' and a.get('published') is True,
         'No actual published native-run authorization')
    need(type(a.get('run_id')) is int and a['run_id']>0 and a['run_id']!=PUBLIC_RUN,
         'Missing/invalid actual native run ID')
    need(type(a.get('run_attempt')) is int and a['run_attempt']>0, 'Invalid run attempt')
    need(isinstance(a.get('workflow_head'),str) and HEX40.fullmatch(a['workflow_head']) and
         a['workflow_head']!='0'*40 and a['workflow_head']!=PUBLIC_HEAD, 'Missing/invalid native workflow head')
    need(a.get('repository')=='syscoin/PVUGC' and a.get('source_manifest_sha256')==SOURCE_SHA and
         a.get('native_seed_archive_sha256')==NATIVE_SEED and a.get('public_seed_archive_sha256')==PUBLIC_SEED,
         'Authorization source/seed/repository differs')
    pins=a.get('package_files'); need(isinstance(pins,dict) and pins, 'Missing reviewed package allowlist')
    required=set(FIXED)|{'NATIVE-OUTPUT-SCHEMA.json','NATIVE-PREBUILD-PLAN.md','run_native_proofs.py',
                        'native_runner_functions.py','validate_native_delta.py','test_validate_native_delta.py'}
    need(required<=set(pins), 'Required reviewed package file pin absent')
    for n,v in pins.items():
        h.safe_name(n); need('/' not in n and '.private.' not in n and digest(v), 'Invalid/private package pin')
        h.check_file(package/n,v)
    return a

def check_record(row, c, index, get_bytes, output=True):
    n=row.get('module'); targets=set(c['phase1']+c['phase2'])
    need(n in (targets if output else set(c['guest_seed_modules'])), 'Out-of-scope native/guest module: '+str(n))
    need('public_git_blob' not in row and 'public_source_git_blob' not in row,
         'Derivative source incorrectly labelled pristine-public')
    need(row.get('selected_git_blob')==c['source_modules'][n]['git_blob'], 'Selected derivative Git blob differs')
    translated=dict(row); translated['public_git_blob']=row['selected_git_blob']
    h.check_record(translated,c['source_modules'],index,get_bytes)

def check_seed_archive(package,c,seed):
    archive=package/'native-guest97-seed.tar.zst'; h.check_file(archive,NATIVE_SEED,82501199)
    idx,small=h.tar_index(archive); need(js(small['MANIFEST.json'])==seed, 'Embedded guest seed manifest differs')
    members={r['path']:r for r in seed['members']}
    need(len(members)==len(seed['members']) and set(idx)==set(members)|{'MANIFEST.json'}, 'Guest seed member scope differs')
    for n,r in members.items():
        h.safe_name(n); need('.private.' not in n and idx[n]['sha256']==r['sha256'] and idx[n]['bytes']==r['bytes'],
                           'Guest seed original member differs: '+n)
    for row in seed['modules']: check_record(row,c,idx,small.__getitem__,output=False)
    # The immutable seed's packaging-plan snapshot is checked by its original
    # member hash above. Returned deltas use the separately reviewed current plan.
    return idx

def local_environment(c,seed,trusted,external,source,project,toolchain):
    need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=project,text=True).strip()==TRUSTED,
         'Local trusted checkout HEAD differs')
    h.check_file(toolchain/'bin/lean',LEAN); h.check_file(toolchain/'bin/lake',LAKE)
    for r in trusted['files']: h.check_file(project/r['path'],r['sha256'],r['bytes'])
    need(read_json(project/'lake-manifest.json')==trusted['dependencies']==seed['dependency_pins'], 'Local dependency manifest differs')
    for d in trusted['dependencies']['packages']:
        need(d['type']=='git', 'Unexpected dependency type')
        folder='riscv-zkvm' if d['name']=='«riscv-zkvm»' else d['name']
        need(re.fullmatch('[A-Za-z0-9_+-]+',folder), 'Invalid dependency path')
        p=project/'.lake/packages'/folder
        need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=p,text=True).strip()==d['rev'], 'Dependency revision differs')
        subprocess.run(['git','diff','--exit-code','HEAD'],cwd=p,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    for n,r in c['source_modules'].items():
        p=source/r['path']; h.check_file(p,r['sha256'],r['bytes'])
        need(h.git_blob(p.read_bytes())==r['git_blob'], 'Local derivative Git blob differs: '+n)
    roots=[project/'.lake/build/lib/lean']+[p/'.lake/build/lib/lean' for p in sorted((project/'.lake/packages').iterdir()) if p.is_dir()]+[toolchain/'lib/lean']
    actual={}
    for n,v in external.items():
        suf=Path(*n.split('.')).with_suffix('.olean'); p=next((r/suf for r in roots if (r/suf).is_file()),None)
        found=sha(p) if p else None
        actual[n]=dict(expected=v,actual=found,path=str(p) if p else None,compatible=found==v)
    return actual

def main_olean(row):
    found=[a for a in row['artifacts'] if a['path'].endswith('.olean')]
    need(len(found)==1, 'Expected exactly one main object'); return found[0]

def public_pool(pairs,c,project):
    """Consume exact root-pinned strict stage reports; no new provenance claim.

    The original report already validates source/trace/archive receipts. This
    function checks its immutable identity and its current main-object bytes.
    Only source-compatible, recursively-ready rows may satisfy native imports.
    """
    pool={}; reports=[]; initial65=None; public150=None
    for raw, expected in pairs:
        p=h.exact_absolute(str(Path(raw).resolve())); h.check_file(p,expected); r=read_json(p)
        need(r.get('status')==STATUS and r.get('run_id')==PUBLIC_RUN and r.get('workflow_head')==PUBLIC_HEAD and
             r.get('public_source_commit')==PUBLIC and r.get('validator_sha256') in PUBLIC_VALIDATORS,
             'Unqualified independent public stage')
        need(r.get('adopted') is False and r.get('Lean_executed') is False and r.get('traces_modified') is False and
             r.get('full_certificate') is False and r.get('official_verification') is False, 'Public stage scope differs')
        reports.append(dict(path=str(p),sha256=expected,validator_sha256=r['validator_sha256']))
        ready=set(r['ready_seed_modules'])|set(r['ready_delta_modules'])
        for n in ready:
            v=r['module_records'][n]; row=v['record']; source=c['source_modules'].get(n)
            need(source is not None and row['source_sha256']==source['sha256'], 'Public input source incompatible: '+n)
            key='public_source_git_blob' if v['kind']=='seed' else 'public_git_blob'
            need(row[key]==source['git_blob'] and [x['module'] for x in row['imports']]==source['imports'],
                 'Public input source/import mapping differs: '+n)
            a=main_olean(row); candidates=[project/a['path']]
            if v.get('artifact_locations',{}).get(a['path']): candidates.append(Path(v['artifact_locations'][a['path']]))
            if v.get('staged_root'): candidates.append(Path(v['staged_root'])/a['path'])
            matches=[]
            for x in candidates:
                if x.is_file() and not x.is_symlink() and x.stat().st_size==a['bytes'] and sha(x)==a['sha256']:
                    matches.append(str(x))
            item=dict(record=row,kind='independently_validated_public',source_report=str(p),source_report_sha256=expected,
                      original=v,main_object_paths=matches,main_object_available=bool(matches))
            if n in pool: need(pool[n]['record']==row, 'Conflicting independently validated public input')
            else: pool[n]=item
        seeds=[n for n,v in r['module_records'].items() if v['kind']=='seed']
        need(len(seeds)==150, 'Public seed scope differs')
        if public150 is None: public150=seeds
        else: need(public150==seeds,'Public seed order differs between validated reports')
        for inp in r['inputs']:
            if inp['artifact_name']==f'public809-common-01-{PUBLIC_RUN}-1':
                names=[n for n,v in r['module_records'].items() if v.get('kind')=='delta' and
                       v.get('archive_sha256')==inp['delta_archive_sha256']]
                need(len(names)==65,'Original public checkpoint01 module scope differs')
                if initial65 is None:initial65=names
                else:need(initial65==names,'Original checkpoint01 order differs')
    need(public150 is not None and initial65 is not None, 'Independent initial150+65 public inputs absent')
    return pool,public150+initial65,reports

def artifact_metadata(meta,auth):
    need(meta.get('expired') is False, 'Artifact expired or missing expiry state')
    wr=meta.get('workflow_run',{})
    need(wr.get('id')==auth['run_id'] and wr.get('head_sha')==auth['workflow_head'], 'Wrong native run or workflow head')
    pattern=rf"native-proof-(?:phase1-[0-9]{{2}}|phase2-[0-9]{{2}}|final)-{auth['run_id']}-{auth['run_attempt']}"
    need(re.fullmatch(pattern,meta.get('name','')), 'Wrong native artifact name/attempt')
    need(type(meta.get('id')) is int and meta['id']>0 and type(meta.get('size_in_bytes')) is int and meta['size_in_bytes']>0,
         'Invalid artifact identity/size')
    need(isinstance(meta.get('digest'),str) and meta['digest'].startswith('sha256:') and digest(meta['digest'][7:]),
         'Authenticated artifact digest required')

def outer_allowlist(package,external):
    schema=read_json(package/'NATIVE-OUTPUT-SCHEMA.json')
    required=set(schema['outer_files'])|{'external-objects-before.json','external-objects-after.json','external-preparation.json'}
    optional=set(schema['optional_outer_files'])
    optional.update('external-build-'+n+'.'+e for n in external for e in ['json','log'])
    need(INNER in required and not any('.private.' in n for n in required|optional), 'Invalid native outer schema')
    return required,optional

def unpack_outer(zpath,mpath,dest,package,auth,external,max_bytes):
    meta=read_json(mpath); artifact_metadata(meta,auth)
    h.check_file(zpath,meta['digest'][7:],meta['size_in_bytes'])
    required,optional=outer_allowlist(package,external); seen=set(); total=0
    dest.mkdir(parents=True,exist_ok=False)
    with zipfile.ZipFile(zpath) as z:
        for item in z.infolist():
            if item.is_dir(): h.safe_name(item.filename.rstrip('/')); continue
            n=str(h.safe_name(item.filename)); need(n not in seen and n in required|optional, 'Unexpected/duplicate outer member: '+n)
            mode=(item.external_attr>>16)&0xffff
            need(not stat.S_ISLNK(mode) and stat.S_IFMT(mode) in [0,stat.S_IFREG] and not item.flag_bits&1,
                 'Nonregular/encrypted ZIP member')
            seen.add(n);total+=item.file_size;need(total<=max_bytes,'Outer ZIP expansion limit')
            if n==INNER: continue  # Stream from authenticated ZIP; no redundant compressed copy.
            p=dest/n;p.parent.mkdir(parents=True,exist_ok=True)
            with z.open(item) as f: h.guarded_write(f,p,item.file_size,dict(total=0,max=max_bytes,member_max=64*1024**2))
    need(required<=seen, 'Missing native outer evidence: '+str(sorted(required-seen)))
    return meta

def index_inner(zpath,ext,max_bytes,dest=None):
    with zipfile.ZipFile(zpath) as z:
        item=z.getinfo(INNER);need(item.file_size==ext['archive_bytes'],'Inner compressed size differs')
        with z.open(item) as f:n,v=h.stream_copy(f)
        need(n==ext['archive_bytes'] and v==ext['archive_sha256'],'Inner compressed digest differs')
        with z.open(item) as f:return h.tar_index(None,dest,max_bytes,source_stream=f)

def check_state(ext,state,c,auth,initial):
    need(ext.get('kind')==NATIVE_KIND and state.get('kind')=='DERIVATIVE_NATIVE_COMPONENT_PREBUILD_NOT_CERTIFICATE',
         'Wrong derivative checkpoint kind')
    for k,v in [('public_source_commit',PUBLIC),('trusted_commit',TRUSTED),('source_manifest_sha256',SOURCE_SHA),
                ('native_seed_archive_sha256',NATIVE_SEED),('public_seed_archive_sha256',PUBLIC_SEED)]:
        need(ext.get(k)==v and state.get(k)==v, 'Native checkpoint pin differs: '+k)
    for k in ['run_id','workflow_head','run_attempt']: need(state.get(k)==auth[k], 'Native state/run authorization differs: '+k)
    need(ext.get('compiler')==dict(lean_sha256=LEAN,lake_sha256=LAKE), 'Native compiler identity differs')
    need(ext.get('traces_modified') is False and ext.get('private_engine_included') is False and
         ext.get('full_certificate') is False and state.get('full_certificate') is False and
         state.get('official_verification') is False, 'Invalid trace/private/qualification status')
    targets=c['phase1']+c['phase2']
    need(state.get('targets')==targets and state.get('seed_modules')==initial and
         state.get('seed_normal_lake_validated') is True, 'Native target or seed gate differs')
    done=state.get('completed'); exported=state.get('exported')
    need(isinstance(done,list) and done==targets[:len(done)], 'Native completed list is not exact prefix')
    need(isinstance(exported,list) and len(exported)==len(set(exported)) and set(exported)<=set(done),
         'Invalid native exported history')
    fresh=[n for n in done if n not in set(exported)]
    need([r['module'] for r in ext.get('modules',[])]==fresh and fresh, 'Fresh native delta rows differ or empty')
    need(ext.get('complete_target_built')==(len(done)==107), 'False complete-native marker')
    available=state.get('public_unlockers_available')
    need(isinstance(available,list) and available==[n for n in c['public_unlockers'] if n in available],
         'Public unlocker order or scope differs')
    unlocked=state.get('unlockers_normal_lake_validated')
    need(type(unlocked) is bool, 'Missing explicit unlocker gate status')
    if set(done)&set(c['phase2']):
        need(available==c['public_unlockers'] and unlocked, 'Phase2 built before all common unlockers passed no-build gate')
    if unlocked: need(available==c['public_unlockers'], 'Unlocker gate claims absent input')
    stop=state.get('stop_reason')
    if stop is not None:
        need(isinstance(stop,dict) and stop.get('module') in targets and stop['module'] not in done,
             'Invalid failed target or failed artifact promoted')
    check_fatal_shape(state,c)
    need(isinstance(state.get('started'),(int,float)) and state['started']>0 and
         isinstance(state.get('toolchain_bin'),str) and Path(state['toolchain_bin']).is_absolute(), 'Missing start/toolchain binding')
    return fresh

def check_fatal_shape(state,c):
    fatal=state.get('fatal_validation')
    if fatal is None:return
    targets=c['phase1']+c['phase2'];done=state['completed']
    need(isinstance(fatal,dict) and fatal.get('kind')=='NATIVE_POST_COMPILE_VALIDATION_FAILURE', 'Invalid fatal validation latch')
    need(state.get('stop_reason') is None and done==targets[:len(done)] and len(done)<len(targets) and
         fatal.get('module')==targets[len(done)] and fatal.get('successful_prefix')==done,
         'Fatal validation is not the exact unchecked next native target')
    n=fatal['module']
    need(fatal.get('compiler_receipt')=='build-'+n+'.json' and digest(fatal.get('compiler_receipt_sha256')) and
         type(fatal.get('compiler_exit_code')) is int and fatal['compiler_exit_code']==0 and
         fatal.get('failed_artifacts_exported') is False,
         'Fatal validation mislabels compiler exit or artifacts')
    need(isinstance(fatal.get('validation_exception_type'),str) and
         re.fullmatch('[A-Za-z_][A-Za-z0-9_.]{0,127}',fatal['validation_exception_type']) and
         isinstance(fatal.get('validation_message'),str) and len(fatal['validation_message'])<=2048,
         'Unbounded/invalid fatal validation diagnostic')

def check_fatal_evidence(checkpoint,state,c):
    check_fatal_shape(state,c);fatal=state.get('fatal_validation')
    paths=[checkpoint/n for n in ['fatal-validation.json','fatal-validation-build.json','fatal-validation-build.log']]
    if fatal is None:
        need(not any(p.exists() for p in paths),'Fatal evidence exists without its state latch');return None
    need(all(p.is_file() and not p.is_symlink() for p in paths),'Incomplete fatal-validation evidence')
    need(read_json(paths[0])==fatal,'Fatal-validation state/evidence differs')
    h.check_file(paths[1],fatal['compiler_receipt_sha256']);receipt=read_json(paths[1]);log=paths[2].read_bytes()
    n=fatal['module'];cmd=receipt.get('command',[])
    need(len(cmd)==6 and cmd[:2]==['taskset','-c'] and str(cmd[2]).isdigit() and Path(cmd[3]).name=='lake' and
         cmd[4:]==['build',n], 'Fatal original compiler command differs')
    need(receipt.get('exit_code')==0 and receipt.get('stopped_by') is None and
         0<=receipt.get('max_Lean_workers',99)<=1 and receipt.get('elapsed_seconds',-1)>=0,
         'Fatal original successful compiler receipt differs')
    need(receipt.get('log')=='build-'+n+'.log' and receipt.get('log_sha256')==hashlib.sha256(log).hexdigest(),
         'Fatal original compiler log differs')
    # This preserves the real exit0 evidence. The subsequent validator failed,
    # so this target is excluded from every checked record/artifact/readiness set.
    return fatal

def check_public_accepted(path,pool,initial,c):
    r=read_json(path)
    need(r.get('kind')=='INDEPENDENTLY_VALIDATED_PUBLIC_COMPONENT_INPUTS' and
         r.get('run_id')==PUBLIC_RUN and r.get('workflow_head')==PUBLIC_HEAD and
         r.get('public_source_commit')==PUBLIC, 'Public input provenance header differs')
    rows=r.get('modules');need(isinstance(rows,list),'Missing public input records')
    names=[x['module'] for x in rows];need(len(names)==len(set(names)), 'Repeated public input')
    need(set(initial[:215])<=set(names), 'Initial public150+65 input missing')
    origins={}
    for x in rows:
        n=x['module'];need(n in pool and n not in c['phase1']+c['phase2']+c['guest_seed_modules'],
                           'Public input has no independent validated scope: '+n)
        p=pool[n];need(x.get('record')==p['record'], 'Imported public row differs from independently validated bytes: '+n)
        o=x.get('origin');need(isinstance(o,dict),'Public origin missing')
        old=p['original']
        if old['kind']=='seed':
            need(o.get('kind')=='seed' and o.get('archive_sha256')==PUBLIC_SEED, 'Public seed origin differs')
        else:
            need(o.get('kind')=='artifact' and o.get('archive_sha256')==old['archive_sha256'] and
                 type(o.get('artifact_id')) is int and digest(o.get('zip_sha256')), 'Public artifact origin incomplete/different')
            report=read_json(p['source_report'])
            matches=[a for a in report['inputs'] if a['artifact_id']==o['artifact_id'] and
                     a['artifact_zip_sha256']==o['zip_sha256'] and a['delta_archive_sha256']==o['archive_sha256']]
            need(len(matches)==1, 'Public artifact origin not independently authenticated')
        origins[n]=o
    return names,origins

def check_build(receipt,log,target,c):
    need(target in c['phase1']+c['phase2'], 'Public unlocker/other candidate build is forbidden')
    h.successful_receipt(receipt,log,target=target)
    text=log.decode('utf-8')
    built=re.findall(r'\b(?:Built|Building) (ShrincsGolfCandidate(?:\.[A-Za-z_][A-Za-z0-9_]*)+)',text)
    need(set(built)<=set(c['phase1']+c['phase2']), 'Native log compiled non-owned candidate target: '+str(sorted(set(built)-set(c['phase1']+c['phase2']))))
    need(re.search(r'\b(?:Built|Replayed) '+re.escape(target)+r'(?:\s|$)',text), 'Positive exact-module Lake result absent')
    need('sorryAx' not in text, 'Sorry axiom in native build log')

def check_no_build(receipt,log,modules):
    h.successful_receipt(receipt,log,seed_modules=modules)
    need(not re.search(r'\b(?:Built|Building) ShrincsGolfCandidate\.',log.decode('utf-8')), 'No-build gate compiled candidate modules')
    need(receipt.get('max_Lean_workers')==0, 'No-build gate observed a candidate compiler')

def validate_evidence(checkpoint,ext,c,auth,package,external,pool,initial):
    state=ext['state']
    fatal=check_fatal_evidence(checkpoint,state,c)
    sr=read_json(checkpoint/'seed-normal-lake-validation.json')
    check_no_build(sr,(checkpoint/'seed-normal-lake-validation.log').read_bytes(),initial)
    need(sr['log']=='seed-normal-lake-validation.log','Seed receipt log path differs')
    pr=read_json(checkpoint/'source-policy.json'); log=(checkpoint/'source-policy.log').read_bytes()
    trusted=read_json(package/'TRUSTED-MANIFEST.json')
    checker=next(x['sha256'] for x in trusted['files'] if x['path']=='verifier/check_submission.py')
    need(pr.get('exit_code')==0 and pr.get('public_source_commit')==PUBLIC and
         pr.get('source_manifest_sha256')==SOURCE_SHA and pr.get('checker_sha256')==checker and
         pr.get('log_sha256')==hashlib.sha256(log).hexdigest(), 'Derivative source-policy gate differs/failed')
    h.validate_external_preparation(checkpoint,external)
    names,origins=check_public_accepted(checkpoint/'PUBLIC-INPUTS-ACCEPTED.json',pool,initial,c)
    need(set(state['public_unlockers_available'])<=set(names), 'Claimed unlocker was not imported')
    for stem,modules,present in [
        ('unlockers-normal-lake-validation',c['public_unlockers'],state['unlockers_normal_lake_validated']),
        ('final-normal-lake-target',c['phase1']+c['phase2'],state.get('final_normal_lake_target_validated',False))]:
        need(type(present) is bool,'Invalid explicit normal-Lake gate status')
        if stem=='final-normal-lake-target' and present:
            need(ext['complete_target_built'],'Final no-build gate claims incomplete native target set')
        pair=[checkpoint/(stem+'.'+e) for e in ['json','log']]
        if present:
            need(all(p.is_file() for p in pair),'Required normal-Lake gate evidence absent: '+stem)
            receipt=read_json(pair[0]); check_no_build(receipt,pair[1].read_bytes(),modules)
            need(receipt['log']==pair[1].name,'Normal-Lake receipt log path differs')
        else: need(not any(p.exists() for p in pair),'Unexpected normal-Lake success evidence: '+stem)
    return dict(imported_public_modules=names,public_origins=origins,source_policy_checked=True,
                seed_no_build_checked=True,external_preparation_checked=True,
                unlockers_no_build_checked=state['unlockers_normal_lake_validated'],
                final_native_no_build_checked=state.get('final_normal_lake_target_validated',False),
                post_compile_fatal_validation=fatal)

def validate_delta(checkpoint,payload,zpath,c,auth,package,external,pool,initial,max_bytes):
    ext=read_json(checkpoint/'manifest.json');state=read_json(checkpoint/'state.json')
    need(ext.get('state')==state,'Copied native state differs from embedded state')
    fresh=check_state(ext,state,c,auth,initial)
    expected={'MANIFEST.json','LICENSE','THIRD_PARTY_NOTICES.md','NATIVE-PREBUILD-PLAN.md'}
    for n in fresh:
        expected.add('source/'+c['source_modules'][n]['path']);expected.update(h.expected_artifacts(n))
        expected.update('evidence/build-'+n+'.'+e for e in ['json','log'])
    failed=state.get('stop_reason')
    if failed: expected.update('evidence/build-'+failed['module']+'.'+e for e in ['json','log'])
    idx,small=index_inner(zpath,ext,max_bytes)
    need(expected==set(idx), 'Unexpected/missing inner native members: '+str(sorted(set(idx)^expected)))
    clean=dict(ext);clean.pop('archive_sha256');clean.pop('archive_bytes')
    need(js(small['MANIFEST.json'])==clean,'Embedded/external native manifest differs')
    for n in ['LICENSE','THIRD_PARTY_NOTICES.md','NATIVE-PREBUILD-PLAN.md']:
        want=auth['package_files'][n]
        need(idx[n]['sha256']==want,'Inner attribution/license differs: '+n);h.check_file(checkpoint/n,want)
    need(ext.get('attribution_plan_sha256')==auth['package_files']['NATIVE-PREBUILD-PLAN.md'], 'Native attribution pin differs')
    need(ext.get('redistribution_notices')==[dict(path=n,sha256=auth['package_files'][n]) for n in ['LICENSE','THIRD_PARTY_NOTICES.md']],
         'Native redistribution notice manifest differs')
    evidence=validate_evidence(checkpoint,ext,c,auth,package,external,pool,initial)
    # Capacity is measured from exact streamed members before writing any payload.
    expansion=sum(x['bytes'] for x in idx.values())
    need(shutil.disk_usage(payload.parent).free>=expansion+640*1024**2,
         'Native staging would cross 512MiB disk floor plus128MiB concurrent reserve')
    payload.mkdir(parents=True,exist_ok=False)
    copied,_=index_inner(zpath,ext,max_bytes,payload);need(copied==idx,'Archive bytes/timestamps changed during staging')
    result={}
    for row in ext['modules']:
        n=row['module'];check_record(row,c,idx,lambda p:(payload/p).read_bytes())
        rn='evidence/build-'+n+'.json';ln='evidence/build-'+n+'.log'
        receipt=read_json(payload/rn);check_build(receipt,(payload/ln).read_bytes(),n,c)
        need(receipt['log']==Path(ln).name,'Native build receipt log path differs')
        result[n]=dict(record=row,kind='native_delta',staged_root=str(payload),archive_sha256=ext['archive_sha256'],
            receipt_path=str(payload/rn),receipt_sha256=sha(payload/rn),log_path=str(payload/ln),log_sha256=sha(payload/ln),
            artifact_locations={p:str(payload/p) for p in h.expected_artifacts(n)},main_object_available=True)
    if failed:
        n=failed['module'];rn='evidence/build-'+n+'.json';ln='evidence/build-'+n+'.log'
        receipt=read_json(payload/rn);log=(payload/ln).read_bytes();command=receipt.get('command',[])
        need(len(command)==6 and command[:2]==['taskset','-c'] and str(command[2]).isdigit() and
             Path(command[3]).name=='lake' and command[4:]==['build',n], 'Failed-target receipt command differs')
        need(receipt.get('exit_code')!=0 or receipt.get('stopped_by') is not None, 'Failed target has no failure/stop')
        need(receipt.get('log')==Path(ln).name and receipt.get('log_sha256')==hashlib.sha256(log).hexdigest(),
             'Failed-target evidence log differs')
    return result,ext,evidence

def guest_pool(c,seed,project):
    result={}
    for r in seed['modules']:
        n=r['module'];a=main_olean(r);p=project/a['path']
        ok=p.is_file() and not p.is_symlink() and p.stat().st_size==a['bytes'] and sha(p)==a['sha256']
        result[n]=dict(record=r,kind='guest97_seed',archive_sha256=NATIVE_SEED,
                       main_object_paths=[str(p)] if ok else [],main_object_available=ok)
    return result

def revalidate_prior(path,expected,c,auth):
    h.check_file(path,expected);r=read_json(path)
    need(r.get('kind')==STAGE_KIND and r.get('status')==STATUS and r.get('validator_sha256')==sha(__file__) and
         r.get('run_id')==auth['run_id'] and r.get('workflow_head')==auth['workflow_head'] and
         r.get('run_attempt')==auth['run_attempt'] and r.get('authorization_sha256')==auth['_sha256'],
         'Unqualified or incompatible prior native stage')
    for inp in r['inputs']:
        h.check_file(inp['artifact_metadata'],inp['artifact_metadata_sha256'])
        meta=read_json(inp['artifact_metadata']);artifact_metadata(meta,auth)
        h.check_file(inp['artifact_zip'],inp['artifact_zip_sha256'],meta['size_in_bytes'])
    pool={}
    for n,v in r['module_records'].items():
        if v['kind']!='native_delta': continue
        p=Path(v['staged_root']);row=v['record'];idx={}
        sp='source/'+c['source_modules'][n]['path'];data=(p/sp).read_bytes()
        idx[sp]=dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
        for a in row['artifacts']:
            location=Path(v['artifact_locations'][a['path']]);h.check_file(location,a['sha256'],a['bytes']);idx[a['path']]=a
        check_record(row,c,idx,lambda name:Path(v['artifact_locations'][name]).read_bytes())
        h.check_file(v['receipt_path'],v['receipt_sha256']);h.check_file(v['log_path'],v['log_sha256'])
        check_build(read_json(v['receipt_path']),Path(v['log_path']).read_bytes(),n,c)
        pool[n]=v
    return pool,r['inputs']

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--package',type=Path,default=HERE)
    ap.add_argument('--source',type=Path,required=True,help='Exact derivative source root, containing ShrincsGolfCandidate')
    ap.add_argument('--trusted-project',type=Path,required=True)
    ap.add_argument('--toolchain',type=Path,required=True)
    ap.add_argument('--authorization',type=Path)
    ap.add_argument('--authorization-sha256')
    ap.add_argument('--public-report',nargs=2,action='append',default=[],metavar=('STAGE_REPORT','ROOT_REVIEWED_SHA256'))
    ap.add_argument('--checkpoint',nargs=2,action='append',default=[],metavar=('ARTIFACT_ZIP','METADATA_JSON'))
    ap.add_argument('--prior-report',nargs=2,action='append',default=[],metavar=('NATIVE_STAGE_REPORT','ROOT_REVIEWED_SHA256'))
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--max-uncompressed-bytes',type=int,default=4*1024**3)
    ap.add_argument('--preflight-only',action='store_true')
    a=ap.parse_args();package=a.package.resolve();out=a.output.resolve()
    for forbidden in [package,a.source.resolve(),a.trusted_project.resolve(),a.toolchain.resolve()]:
        need(out!=forbidden and forbidden not in out.parents,'Staging overlaps package/source/project/toolchain')
    need('.lake' not in out.parts and not any((p/'lakefile.lean').exists() or (p/'lakefile.toml').exists() for p in out.parents),
         'Output is within a Lean project/cache')
    need(not out.exists(),'Output must be a fresh isolated directory');out.mkdir(parents=True)
    report=dict(kind=STAGE_KIND,status='IN_PROGRESS',validator_sha256=sha(__file__),source_manifest_sha256=SOURCE_SHA,
                selected_source_provenance='Attributed derivative of809 plus compatible811 safety proofs and R50 adaptations',
                adopted=False,Lean_executed=False,traces_modified=False,full_certificate=False,official_verification=False,inputs=[])
    try:
        c,seed,trusted,external=check_package(package)
        local_external=local_environment(c,seed,trusted,external,a.source.resolve(),a.trusted_project.resolve(),a.toolchain.resolve())
        check_seed_archive(package,c,seed)
        public,initial_public,public_reports=public_pool(a.public_report,c,a.trusted_project.resolve())
        initial=read_json(package/'INITIAL-SEED-MODULES.json')
        need(initial_public==initial[:215],'Independent common initial seed order differs from frozen package')
        pool=dict(public);pool.update(guest_pool(c,seed,a.trusted_project.resolve()))
        report.update(public_stage_inputs=public_reports,source_modules_checked=978,native_output_scope=107,
                      guest_seed_modules=97,external_imports=local_external)
        if a.preflight_only:
            need(not a.checkpoint and not a.prior_report and a.authorization is None and a.authorization_sha256 is None,
                 'Preflight cannot stage or imply actual run authorization')
        else:
            need(a.authorization is not None,'Root run authorization is required')
            auth=check_authorization(a.authorization.resolve(),a.authorization_sha256,package);auth['_sha256']=a.authorization_sha256
            report.update(run_id=auth['run_id'],workflow_head=auth['workflow_head'],run_attempt=auth['run_attempt'],
                          authorization_path=str(a.authorization.resolve()),authorization_sha256=a.authorization_sha256)
            for path,dig in a.prior_report:
                old,inputs=revalidate_prior(Path(path).resolve(),dig,c,auth)
                for n,v in old.items():need(n not in pool or pool[n]['record']==v['record'],'Conflicting prior native row');pool[n]=v
                report['inputs'].extend(inputs)
            need(a.checkpoint,'At least one new downloaded native checkpoint is required')
            for i,(zr,mr) in enumerate(a.checkpoint):
                z=Path(zr).resolve();m=Path(mr).resolve();dest=out/'checkpoints'/str(i);payload=out/'payloads'/str(i)
                payload.parent.mkdir(parents=True,exist_ok=True)
                meta=unpack_outer(z,m,dest,package,auth,external,a.max_uncompressed_bytes)
                rows,ext,evidence=validate_delta(dest,payload,z,c,auth,package,external,public,initial,a.max_uncompressed_bytes)
                for n,v in rows.items():need(n not in pool,'Repeated native output requires prior-stage reuse, not recopy');pool[n]=v
                report['inputs'].append(dict(artifact_id=meta['id'],artifact_name=meta['name'],artifact_zip=str(z),artifact_metadata=str(m),
                    artifact_zip_sha256=sha(z),artifact_metadata_sha256=sha(m),archive_sha256=ext['archive_sha256'],
                    checkpoint_root=str(dest),payload_root=str(payload),modules=len(rows),evidence=evidence,
                    complete_native_targets=ext['complete_target_built'],full_certificate=False))
        available={n:v for n,v in pool.items() if v.get('main_object_available')}
        ready,blocked=h.closure_readiness(c['topological_order'],c['source_modules'],available,local_external)
        targets=c['phase1']+c['phase2']
        report.update(status='PREFLIGHT_VALIDATED_NO_RUN_AUTHORIZATION' if a.preflight_only else STATUS,
            ready_native_modules=[n for n in targets if n in ready],
            blocked_native_modules={n:v for n,v in blocked.items() if n in targets},
            missing_native_modules=[n for n in targets if n not in pool],
            unavailable_local_main_objects=[n for n,v in pool.items() if not v.get('main_object_available')],
            module_records=pool,owner_requirements=[
                'Recheck exact source/import/artifact identities immediately before any adoption.',
                'Adopt a coherent closure only under the sole compiler lock; do not overwrite mismatched artifacts.',
                'Preserve every original artifact/trace/sidecar byte and timestamp; run pinned normal Lake --rehash --no-build.',
                'This stage is not full Solution, its exact export type/axiom audit, official verification or promotion.'])
        save(out/'STAGED-MANIFEST.json',report)
        print(json.dumps(dict(status=report['status'],ready_native=len(report['ready_native_modules']),
            blocked_native=len(report['blocked_native_modules']),missing_native=len(report['missing_native_modules']),
            report=str(out/'STAGED-MANIFEST.json'))))
    except Exception as e:
        report.update(status='REJECTED_NO_ADOPTION',error=type(e).__name__+': '+str(e));save(out/'STAGED-MANIFEST.json',report)
        print(json.dumps(dict(status=report['status'],error=report['error'],report=str(out/'STAGED-MANIFEST.json'))));raise

if __name__=='__main__':main()

