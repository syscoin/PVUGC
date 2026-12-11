#!/usr/bin/env python3
"""Disjoint derivative native107 component build; not a full certificate.

No network or credential use. Public artifact fetching is a separate process.
Original trusted files, source identities and traces are never rewritten.
"""
from pathlib import Path
import argparse, fcntl, hashlib, io, json, os, re, shutil, subprocess, tarfile, time
import zstandard
import public_delta_validation as V
import native_runner_functions as F
from native_seed_validation import validate_guest_seed, install_original_members, join_chunks

NOTICES=['LICENSE','THIRD_PARTY_NOTICES.md']
PLAN='NATIVE-PREBUILD-PLAN.md'

def save(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n')

def check_native_build_events(text, target, native_targets, approved_inputs):
    """Warnings may be replayed from seeds; compilation remains native-only."""
    pattern=r'ShrincsGolfCandidate(?:\.[A-Za-z_][A-Za-z0-9_]*)+'
    built=re.findall(r'\b(?:Built|Building) ('+pattern+r')',text)
    replayed=re.findall(r'\bReplayed ('+pattern+r')',text)
    V.need(set(built)<=set(native_targets),'A nonnative candidate target was built')
    V.need(set(replayed)<=set(native_targets)|set(approved_inputs),'An unapproved dependency was replayed')
    V.need(re.search(r'\b(?:Built|Replayed) '+re.escape(target)+r'(?:\s|$)',text),'No actual target completion event')

class NativeRun:
    def __init__(self,args):
        self.P=args.package.resolve();self.Q=args.project.resolve();self.E=args.evidence.resolve()
        self.CP=args.common_package.resolve();self.public=args.public_source.resolve() if args.public_source else None
        self.E.mkdir(parents=True,exist_ok=True);self.state_path=self.E/'state.json'
        self.request=V.read_json(self.P/'REQUEST.json')
        V.need(self.request['kind']=='NATIVE107_PROOF_COMPONENT_CI_REQUEST','Wrong request kind')
        for name,h in V.PINS.items():V.check_file(self.CP/name,h)
        for name,row in self.request['file_pins'].items():
            V.need(not name.endswith('.private.json') and not name.startswith('review/'),'Private/review file in publication allowlist')
            V.check_file(self.P/V.safe_name(name),row['sha256'],row['bytes'])
        self.closure=V.read_json(self.P/'CLOSURE-NATIVE.json');self.M=self.closure['source_modules']
        self.targets=self.closure['phase1']+self.closure['phase2']
        V.need(len(self.M)==978 and len(self.targets)==len(set(self.targets))==107,'Wrong native source/target scope')
        V.need(self.request['native_build_targets']==self.targets and self.request['public_unlocker_builds_allowed'] is False,'Build ownership differs')
        V.need(not self.closure['private_VM2_source_included'] and not self.closure['full_Solution_included'],'Private/full source in scope')
        F.P=self.P;F.Q=self.Q;F.M=self.M;F.TRUSTED=V.TRUSTED
        self.public_closure=V.read_json(self.CP/'CLOSURE-809.json')
        common=self.public_closure['source_modules'];guest=self.closure['guest_seed_modules']
        V.need(len(common)==774 and len(guest)==len(set(guest))==97,'Wrong seed/common partition')
        V.need(not(set(common)&set(guest) or set(common)&set(self.targets) or set(guest)&set(self.targets)),'Build partitions overlap')
        V.need(set(self.M)==set(common)|set(guest)|set(self.targets),'Incomplete source partition')
        for n,row in common.items():
            V.need(all(self.M[n][k]==row[k] for k in ['path','bytes','sha256','git_blob','imports']),'Common source changed: '+n)
        V.need(len(self.closure['public_unlockers'])==6 and set(self.closure['public_unlockers'])<=set(common),'Invalid public unlocker ownership')
        self.public_seed=V.read_json(self.P/'PUBLIC-SEED-MANIFEST.json')
        self.guest_seed=V.read_json(self.P/'NATIVE-SEED-MANIFEST.json')
        self.seed_receipt=V.read_json(self.P/'SEED-PREPARATION-RECEIPT.json')
        self.initial=V.read_json(self.P/'INITIAL-SEED-MODULES.json')
        self.expected_external={r['module']:r['sha256'] for r in V.read_json(self.P/'EXTERNAL-IMPORTS-NATIVE.json')}
        for row in self.public_seed['external_import_objects']:
            n=row['module'];V.need(n not in self.M,'Public seed boundary cannot be classified as trusted external')
            V.need(n not in self.expected_external or self.expected_external[n]==row['sha256'],'External import hashes disagree')
            self.expected_external[n]=row['sha256']
        V.need(len(self.expected_external)==102 and not(set(self.expected_external)&set(self.M)),'Trusted external scope differs')

    def state(self):return V.read_json(self.state_path)
    def persist(self,s):save(self.state_path,s)
    def no_fatal_validation(self,s):
        V.need(not s.get('fatal_validation'),'Latched post-compile validation failure; explicit review required')
    def pins(self):
        F.assert_trusted();F.sources_unchanged()
        for name,row in self.request['file_pins'].items():V.check_file(self.P/name,row['sha256'],row['bytes'])
        for name,h in V.PINS.items():V.check_file(self.CP/name,h)

    def binary_directory(self):
        found=[]
        for lean in Path('/srv/sig/.elan/toolchains').glob('*/bin/lean'):
            if V.sha(lean)==V.LEAN and V.sha(lean.with_name('lake'))==V.LAKE:found.append(lean.parent)
        V.need(len(found)==1,'Pinned compiler not found uniquely');return found[0]

    def compile_external(self,s):
        before=F.external_inventory(s,self.expected_external);save(self.E/'external-objects-before.json',before)
        V.need(not [r for r in before if r['status']=='mismatch'],'Unequal existing external import')
        missing=[r['module'] for r in before if r['status']=='missing']
        for n in missing:
            V.need(n not in self.M,'External preparation may not build candidate modules');self.pins()
            rec=F.run_guarded([str(Path(s['toolchain_bin'])/'lake'),'build',n],self.E/('external-build-'+n+'.log'),F.clean_env(Path(s['toolchain_bin'])),time.time()+600)
            rec.update(module=n,expected_olean_sha256=self.expected_external[n],scope='Pinned external prerequisite only; no candidate build target')
            save(self.E/('external-build-'+n+'.json'),rec)
            V.need(rec['exit_code']==0 and rec['stopped_by'] is None,'External preparation failed');self.pins()
        after=F.external_inventory(s,self.expected_external);save(self.E/'external-objects-after.json',after)
        V.need(all(r['status']=='match' for r in after),'External imports remain missing/unequal')
        save(self.E/'external-preparation.json',dict(required_modules=len(self.expected_external),normal_build_targets=missing,
             all_expected_olean_hashes_match=True,traces_rewritten=False,before_sha256=V.sha(self.E/'external-objects-before.json'),after_sha256=V.sha(self.E/'external-objects-after.json')))

    def original_public_seed(self):
        archive=join_chunks(self.CP,'public809-topP-seed150.tar.zst',61018803,V.SEED)
        records=V.validate_seed(self.CP,self.public_closure,self.public_seed)
        idx,_=V.tar_index(archive,max_bytes=1024*1024**2)
        names=[a['path'] for w in records.values() for a in w['record']['artifacts']]
        install_original_members(archive,self.Q,idx,names)
        accepted=[]
        for row in self.public_seed['modules']:
            accepted.append(dict(module=row['module'],record=row,origin=dict(kind='seed',archive_sha256=V.SEED)))
        return accepted

    def public_inputs(self,phase,existing):
        fetch=V.read_json(self.E/('COMMON-INPUT-FETCH-'+phase+'.json'))
        V.need(fetch['run_id']==V.RUN and fetch['workflow_head']==V.HEAD and fetch['run_attempt']==1,'Wrong common input identity')
        wanted=set(self.closure['public_unlockers']) if phase=='unlockers' else None
        old={row['module']:row for row in existing};found={}
        for inp in fetch['artifacts']:
            zp=Path(inp['zip_path']);mp=Path(inp['metadata_path'])
            V.check_file(zp,inp['zip_sha256']);V.check_file(mp,inp['metadata_sha256'])
            meta=V.read_json(mp);V.need(meta['id']==inp['artifact_id'],'Artifact ID differs')
            where=self.E/'validated-public-inputs'/str(meta['id']);outer=where/'checkpoint';payload=where/'payload'
            if where.exists():V.need(False,'Input artifact was already staged; do not silently reuse a mutable directory')
            where.mkdir(parents=True)
            metadata,storage=V.unpack_checkpoint(zp,mp,outer,2*1024**3,external_modules=self.public_closure['direct_external_imports'],stream_inner=True)
            public_external={r['module']:r['sha256'] for r in V.read_json(self.CP/'EXTERNAL-IMPORTS.json')}
            records,manifest=V.validate_delta(outer,payload,self.public_closure,self.public_seed,2*1024**3,external_expected=public_external,archive_storage=storage)
            if phase=='initial':
                V.need(metadata['id']==16503334698 and metadata['digest']=='sha256:5a106a98a2a480767b9a598879b237f9c6493668a29c4c9e4ec3f54d5b84805c','Wrong initial checkpoint')
                V.need(manifest==V.read_json(self.P/'PUBLIC-CHECKPOINT01-MANIFEST.json'),'Initial checkpoint manifest differs')
            for n,wrapper in records.items():
                if wanted is not None and n not in wanted:continue
                V.need(n not in old and n not in found,'Duplicate public module input')
                row=wrapper['record'];found[n]=(wrapper,dict(module=n,record=row,origin=dict(kind='artifact',artifact_id=metadata['id'],zip_sha256=inp['zip_sha256'],archive_sha256=manifest['archive_sha256'],run_id=V.RUN,workflow_head=V.HEAD,metadata_sha256=inp['metadata_sha256'])))
        names=[n for n in self.public_closure['topological_order'] if n in found]
        if phase=='unlockers':V.need(set(names)==wanted,'Not all6 public unlockers have genuine artifacts')
        if phase=='initial':V.need(names==[r['module'] for r in V.read_json(self.P/'PUBLIC-CHECKPOINT01-MANIFEST.json')['modules']],'Initial module order differs')
        all_rows={n:dict(record=x['record']) for n,x in old.items()}
        all_rows.update({n:dict(record=x[1]['record']) for n,x in found.items()})
        external={n:dict(expected=h,actual=h,compatible=True) for n,h in self.expected_external.items()}
        ready,blocked=V.closure_readiness(self.public_closure['topological_order'],self.public_closure['source_modules'],all_rows,external)
        V.need(not blocked and all(n in ready for n in names),'Public input import closure differs')
        accepted=list(existing)
        for n in names:
            wrapper,row=found[n]
            for art in wrapper['record']['artifacts']:
                source=Path(wrapper['artifact_locations'][art['path']]);dest=self.Q/Path(art['path'])
                V.need(dest.resolve(strict=False)==dest,'Symlinked artifact target');dest.parent.mkdir(parents=True,exist_ok=True)
                if dest.exists():V.check_file(dest,art['sha256'],art['bytes'])
                else:os.replace(source,dest)
                V.check_file(dest,art['sha256'],art['bytes'])
            accepted.append(row)
        save(self.E/'PUBLIC-INPUTS-ACCEPTED.json',dict(kind='INDEPENDENTLY_VALIDATED_PUBLIC_COMPONENT_INPUTS',run_id=V.RUN,workflow_head=V.HEAD,public_source_commit=V.PUBLIC,modules=accepted))
        return accepted

    def normal_no_build(self,s,names,stem):
        before={}
        for n in names:
            for rel in V.expected_artifacts(n):before[rel]=V.sha(self.Q/rel)
        rec=F.run_guarded([str(Path(s['toolchain_bin'])/'lake'),'--rehash','--no-build','build']+names,self.E/(stem+'.log'),F.clean_env(Path(s['toolchain_bin'])),time.time()+900)
        save(self.E/(stem+'.json'),rec)
        V.need(rec['exit_code']==0 and rec['stopped_by'] is None and rec['max_Lean_workers']==0,'Normal Lake no-build failed or compiled')
        for rel,h in before.items():V.check_file(self.Q/rel,h)
        self.pins()

    def prepare(self):
        V.need(not self.state_path.exists(),'Preparation already exists');V.need(self.public is not None,'Public source checkout required')
        V.need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.Q,text=True).strip()==V.TRUSTED,'Trusted commit differs')
        V.need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.public,text=True).strip()==V.PUBLIC,'Public commit differs')
        F.assert_trusted()
        observation=V.read_json(self.E/'native-run-observation.json')
        V.need(observation['repository']=='syscoin/PVUGC' and observation['run_id']==int(os.environ['GITHUB_RUN_ID']) and observation['workflow_head']==os.environ['GITHUB_SHA'] and observation['run_attempt']==int(os.environ['GITHUB_RUN_ATTEMPT']),'Native run observation differs')
        overlay=V.read_json(self.P/'SOURCE-OVERLAY.json');oa=self.P/'native-source-overlay.tar.zst'
        V.check_file(oa,self.request['file_pins']['native-source-overlay.tar.zst']['sha256'],self.request['file_pins']['native-source-overlay.tar.zst']['bytes'])
        ix,_=V.tar_index(oa,max_bytes=8*1024**2);V.need(set(ix)=={r['path'] for r in overlay['files']},'Overlay scope differs')
        stage=self.E/'overlay-source';stage.mkdir();V.tar_index(oa,stage,max_bytes=8*1024**2)
        for row in overlay['files']:V.check_file(stage/row['path'],row['sha256'],row['bytes'])
        for n,row in self.M.items():
            src=stage/row['path'] if (stage/row['path']).is_file() else self.public/'submission'/row['path']
            V.check_file(src,row['sha256'],row['bytes']);data=src.read_bytes();V.need(V.git_blob(data)==row['git_blob'],'Selected source Git blob differs')
            dest=self.Q/row['path'];dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
        policy_source=self.E/'selected-policy-source';shutil.copytree(self.public/'submission',policy_source)
        for row in overlay['files']:
            dest=policy_source/row['path'];dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(stage/row['path'],dest)
        cmd=['/usr/bin/python3',str(self.Q/'verifier/check_submission.py'),str(policy_source)]
        bins=self.binary_directory();(self.Q/'.prebuild-tmp').mkdir(exist_ok=True)
        result=subprocess.run(cmd,cwd=self.Q,env=F.clean_env(bins),capture_output=True,text=True);log=self.E/'source-policy.log';log.write_text(result.stdout+result.stderr)
        save(self.E/'source-policy.json',dict(command=cmd,exit_code=result.returncode,public_source_commit=V.PUBLIC,source_manifest_sha256=V.sha(self.P/'CLOSURE-NATIVE.json'),checker_sha256=V.sha(self.Q/'verifier/check_submission.py'),log_sha256=V.sha(log),scope='Derivative component source policy only; not a candidate or score'))
        V.need(result.returncode==0,'Unchanged source policy rejected selected derivative source')
        s=dict(kind='DERIVATIVE_NATIVE_COMPONENT_PREBUILD_NOT_CERTIFICATE',run_id=observation['run_id'],workflow_head=observation['workflow_head'],run_attempt=observation['run_attempt'],public_source_commit=V.PUBLIC,trusted_commit=V.TRUSTED,
               source_manifest_sha256=V.sha(self.P/'CLOSURE-NATIVE.json'),native_seed_archive_sha256=self.seed_receipt['sha256'],public_seed_archive_sha256=V.SEED,
               targets=self.targets,seed_modules=self.initial,completed=[],exported=[],public_unlockers_available=[],seed_normal_lake_validated=False,unlockers_normal_lake_validated=False,stop_reason=None,fatal_validation=None,started=time.time(),toolchain_bin=str(bins),full_certificate=False,official_verification=False,available_objects={})
        self.compile_external(s);accepted=self.original_public_seed();accepted=self.public_inputs('initial',accepted)
        archive=join_chunks(self.P,self.seed_receipt['archive'],self.seed_receipt['bytes'],self.seed_receipt['sha256'])
        seed,index=validate_guest_seed(self.P,archive)
        for row in seed['configs']:V.check_file(self.Q/Path(row['path']).name,row['sha256'])
        names=[a['path'] for row in seed['modules'] for a in row['artifacts']]
        install_original_members(archive,self.Q,index,names)
        for row in accepted:
            s['available_objects'][row['module']]=next(a['sha256'] for a in row['record']['artifacts'] if a['path'].endswith('.olean'))
        for row in seed['modules']:
            s['available_objects'][row['module']]=next(a['sha256'] for a in row['artifacts'] if a['path'].endswith('.olean'))
        V.need(list(s['available_objects'])==self.initial,'Initial seed order differs')
        for row in seed['modules']:
            for dep in row['imports']:V.need((s['available_objects']|self.expected_external).get(dep['module'])==dep['sha256'],'Guest seed import differs')
        self.normal_no_build(s,self.initial,'seed-normal-lake-validation');s['seed_normal_lake_validated']=True;self.persist(s)

    def unlockers(self):
        s=self.state();self.no_fatal_validation(s);V.need(s['completed']==self.closure['phase1'],'Native phase1 incomplete')
        V.need(not s['stop_reason'] and not s['unlockers_normal_lake_validated'],'Unlocker gate state differs')
        accepted=V.read_json(self.E/'PUBLIC-INPUTS-ACCEPTED.json')['modules'];accepted=self.public_inputs('unlockers',accepted)
        for row in accepted:s['available_objects'][row['module']]=next(a['sha256'] for a in row['record']['artifacts'] if a['path'].endswith('.olean'))
        self.normal_no_build(s,self.closure['public_unlockers'],'unlockers-normal-lake-validation')
        s['public_unlockers_available']=self.closure['public_unlockers'];s['unlockers_normal_lake_validated']=True;self.persist(s)

    def accept_compiled_target(self,n,s,log):
        """Keep real compiler receipts intact if subsequent validation fails."""
        try:
            check_native_build_events(log.read_text(),n,self.targets,s['available_objects'])
            row=F.module_record(n,s);row['selected_git_blob']=row.pop('public_git_blob')
            for dep in row['imports']:V.need((s['available_objects']|self.expected_external).get(dep['module'])==dep['sha256'],'Result import differs')
        except Exception as error:
            failure=dict(kind='NATIVE_POST_COMPILE_VALIDATION_FAILURE',module=n,
                compiler_receipt='build-'+n+'.json',compiler_receipt_sha256=V.sha(self.E/('build-'+n+'.json')),
                compiler_exit_code=0,validation_exception_type=type(error).__name__,
                validation_message=str(error)[:2048],successful_prefix=list(s['completed']),failed_artifacts_exported=False)
            s['fatal_validation']=failure;self.persist(s);save(self.E/'fatal-validation.json',failure)
            raise
        s['available_objects'][n]=next(a['sha256'] for a in row['artifacts'] if a['path'].endswith('.olean'))
        s['completed'].append(n);self.persist(s)

    def batch(self,phase):
        s=self.state();self.no_fatal_validation(s);V.need(s['seed_normal_lake_validated'],'Seeds not validated')
        if s['stop_reason']:return
        V.need(phase in ['phase1','phase2'],'Wrong phase')
        if phase=='phase2':V.need(s['unlockers_normal_lake_validated'],'Public unlockers not ready')
        with (self.E/'build.lock').open('a+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);start=time.time()
            for n in self.closure[phase]:
                if n in s['completed']:continue
                if time.time()-start>=600:break
                V.need(s['targets'][len(s['completed'])]==n,'Native completion prefix differs');self.pins()
                for dep in self.M[n]['imports']:
                    expected=(s['available_objects']|self.expected_external).get(dep);V.need(expected is not None,'Unbuilt target prerequisite: '+dep)
                    rows=F.external_inventory(s,{dep:expected});V.need(rows[0]['status']=='match','Import object changed: '+dep)
                log=self.E/('build-'+n+'.log');rec=F.run_guarded([str(Path(s['toolchain_bin'])/'lake'),'build',n],log,F.clean_env(Path(s['toolchain_bin'])),min(s['started']+300*60,time.time()+1800))
                save(self.E/('build-'+n+'.json'),rec)
                if rec['exit_code'] or rec['stopped_by']:
                    s['stop_reason']=dict(module=n,receipt=rec);self.persist(s);raise V.Rejected('Native build stopped: '+n)
                self.accept_compiled_target(n,s,log)
            self.persist(s)
        if s['completed']==self.targets and not s.get('final_normal_lake_target_validated'):
            self.finalize()

    def export(self,batch_id):
        if not self.state_path.exists():return False
        s=self.state();self.pins();fresh=[n for n in s['completed'] if n not in s['exported']]
        if not fresh:return False
        out=self.E/('checkpoint-'+batch_id);out.mkdir(exist_ok=False)
        records=[]
        for n in fresh:
            row=F.module_record(n,s);row['selected_git_blob']=row.pop('public_git_blob');records.append(row)
        manifest=dict(kind='GENUINE_NORMAL_LAKE_DERIVATIVE_NATIVE_DELTA_NOT_CERTIFICATE',public_source_commit=V.PUBLIC,trusted_commit=V.TRUSTED,source_manifest_sha256=V.sha(self.P/'CLOSURE-NATIVE.json'),native_seed_archive_sha256=self.seed_receipt['sha256'],public_seed_archive_sha256=V.SEED,compiler=dict(lean_sha256=V.LEAN,lake_sha256=V.LAKE),modules=records,state=s,complete_target_built=len(s['completed'])==107,traces_modified=False,private_engine_included=False,full_certificate=False,redistribution_notices=[dict(path=n,sha256=V.sha(self.P/n)) for n in NOTICES],attribution_plan_sha256=V.sha(self.P/PLAN))
        payload=[(self.P/n,n) for n in NOTICES+[PLAN]]
        for row in records:
            payload.append((self.Q/self.M[row['module']]['path'],'source/'+self.M[row['module']]['path']))
            payload.extend((self.Q/a['path'],a['path']) for a in row['artifacts'])
            payload.extend((self.E/('build-'+row['module']+'.'+ext),'evidence/build-'+row['module']+'.'+ext) for ext in ['json','log'])
        if isinstance(s['stop_reason'],dict):
            failed=s['stop_reason']['module'];payload.extend((self.E/('build-'+failed+'.'+ext),'evidence/build-'+failed+'.'+ext) for ext in ['json','log'])
        archive=out/'native-component-delta.tar.zst'
        with archive.open('xb') as raw,zstandard.ZstdCompressor(level=3,threads=0).stream_writer(raw) as z,tarfile.open(fileobj=z,mode='w|') as tar:
            for p,name in payload:tar.add(p,arcname=name,recursive=False)
            data=(json.dumps(manifest,indent=2)+'\n').encode();info=tarfile.TarInfo('MANIFEST.json');info.size=len(data);tar.addfile(info,io.BytesIO(data))
        manifest.update(archive_sha256=V.sha(archive),archive_bytes=archive.stat().st_size);save(out/'manifest.json',manifest)
        for n in NOTICES+[PLAN]:shutil.copy2(self.P/n,out/n)
        for n in ['state.json','seed-normal-lake-validation.json','seed-normal-lake-validation.log','source-policy.json','source-policy.log','PUBLIC-INPUTS-ACCEPTED.json','unlockers-normal-lake-validation.json','unlockers-normal-lake-validation.log','final-normal-lake-target.json','final-normal-lake-target.log']:
            if (self.E/n).is_file():shutil.copy2(self.E/n,out/n)
        for p in sorted(self.E.glob('external-*.json'))+sorted(self.E.glob('external-*.log')):shutil.copy2(p,out/p.name)
        if s.get('fatal_validation'):
            failure=s['fatal_validation'];V.need(V.read_json(self.E/'fatal-validation.json')==failure,'Fatal validation receipt differs')
            shutil.copy2(self.E/'fatal-validation.json',out/'fatal-validation.json')
            for ext in ['json','log']:
                shutil.copy2(self.E/('build-'+failure['module']+'.'+ext),out/('fatal-validation-build.'+ext))
        return True

    def acknowledge(self,batch_id):
        s=self.state();manifest=V.read_json(self.E/('checkpoint-'+batch_id)/'manifest.json')
        for row in manifest['modules']:
            V.need(row['module'] in s['completed'],'Acknowledgement is not completed')
            if row['module'] not in s['exported']:s['exported'].append(row['module'])
        s.setdefault('uploaded_checkpoint_ids',[]).append(batch_id);self.persist(s)

    def finalize(self):
        s=self.state();self.no_fatal_validation(s);V.need(s['completed']==self.targets and not s['stop_reason'],'Native target set incomplete')
        if s.get('final_normal_lake_target_validated'):
            self.pins();return
        self.normal_no_build(s,self.targets,'final-normal-lake-target');s['final_normal_lake_target_validated']=True;self.persist(s)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('operation',choices=['prepare','batch','export','acknowledge','unlockers','phase1-done','finalize'])
    for n in ['package','common-package','project','evidence']:ap.add_argument('--'+n,type=Path,required=True)
    ap.add_argument('--public-source',type=Path);ap.add_argument('--phase',choices=['phase1','phase2']);ap.add_argument('--batch-id')
    a=ap.parse_args();run=NativeRun(a)
    if a.operation=='prepare':run.prepare()
    elif a.operation=='batch':run.batch(a.phase)
    elif a.operation=='export':
        V.need(re.fullmatch(r'phase[12]-[0-9]{2}',a.batch_id or ''),'Bad checkpoint label');yes=run.export(a.batch_id)
        if 'GITHUB_OUTPUT' in os.environ:
            with Path(os.environ['GITHUB_OUTPUT']).open('a') as f:f.write('has_modules='+str(yes).lower()+'\n')
    elif a.operation=='acknowledge':run.acknowledge(a.batch_id)
    elif a.operation=='unlockers':run.unlockers()
    elif a.operation=='phase1-done':
        s=run.state();run.no_fatal_validation(s);V.need(s['completed']==run.closure['phase1'],'Phase1 not complete')
    else:run.finalize()

if __name__=='__main__':main()
