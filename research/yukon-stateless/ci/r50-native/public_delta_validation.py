#!/usr/bin/env python3
"""Strict read-only validation / isolated staging of run48750398977 deltas.

No network, Lean execution, cache adoption, trace edits, or source mutations.
Pass every downloaded prior/current checkpoint, or a prior report whose exact
archives remain available. Output must be a new directory outside all projects.
"""
from __future__ import annotations
import argparse, contextlib, hashlib, json, os, re, shutil, stat, subprocess, sys, tarfile, zipfile
from decimal import Decimal
from pathlib import Path, PurePosixPath
import zstandard

RUN = 48750398977
HEAD = 'ff3563d3fddf2fe77517b14acccb3917fb824921'
PUBLIC = '54398711633e6cc4ed9c821c6c32f5474100f076'
TRUSTED = '4ec66126dec5d108f3a2cd3862802d3bc6b7131d'
LEAN = 'e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550'
LAKE = '60330ab6f07dce20f3fa9ebb08e8b984ea9549eac172afeb15d9d2227060e2b3'
SEED = '2f7a89222cbc69f48b4643f39d96adb4f6ed1e583d558cf694f5b48af598f28c'
TOOLCHAIN = '819816b2e0a3bf405af45ae5c7af2491d8f5bee6'
PINS = {
 'CLOSURE-809.json': 'f844107e7d4da6157d5a9ca0ca240d605e15273e132b46503db871bd59a7781e',
 'TRUSTED-MANIFEST.json': '056a370e9502c5e8ee29eb6acd2af62c9590b64079b9d6a3fa1996f953d3dc99',
 'SEED-MANIFEST.json': 'd407de0b37faee2bdeb9a864a6e7cdfa8ea7a126f806edb28bf54bac49cbadec',
 'EXTERNAL-IMPORTS.json': '4bab389d11009b80669e60ab6fdb1b83bbfe823e5e625eacd1436917ee8cda5b',
 'run_public_common.py': 'e7077ed67ff81a444cf47d323729b592db4d0246cdd6c8e4f46d3f916c3a69a6',
 'yukon-public-common.yml': '8d9dd3717b85faf0f13bdf83eab92cc45160a7c6aab78dae8435f20ea899da75',
 'read_retired_run.py': 'f14cb0a8775de8565317a97019f6c23c10c91e65ad14dc2bb2aa72904de66313',
 'PREBUILD-PLAN.md': '7d54d6e29d9f6005855a69ed378240bb194c977b22f3920adf71a79c9e312c05',
 'REVIEW-MANIFEST.json': '2976f69bd705956c7944a401e2397e62356574f1d5962ca52bc904a52df3312d',
 'LICENSE': 'b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1',
 'THIRD_PARTY_NOTICES.md': '230ea128c95d6c1f0275fc1fdaa121ca7ef9db3ec3c1bb102cd93994a5d2a621',
}
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
MOD = re.compile(r'ShrincsGolfCandidate(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z')

class Rejected(Exception): pass
def need(ok, message):
    if not ok: raise Rejected(str(message))
def sha(path):
    with Path(path).open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()
def git_blob(data): return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def no_dupes(pairs):
    d = {}
    for k,v in pairs:
        need(k not in d, f'Duplicate JSON key: {k}'); d[k]=v
    return d
def js(data): return json.loads(data, object_pairs_hook=no_dupes)
def read_json(p): return js(Path(p).read_bytes())
def save(p, x): Path(p).write_text(json.dumps(x, indent=2)+'\n')
def regular(p):
    p=Path(p); need(p.is_file() and not p.is_symlink(), f'Not a regular file: {p}'); return p
def check_file(p, expected, size=None):
    p=regular(p); need(sha(p)==expected, f'SHA256 mismatch: {p}')
    if size is not None: need(p.stat().st_size==size, f'Size mismatch: {p}')

HISTORICAL_VALIDATOR = 'c82eec33e94faba5b7959153996bcb6936e6a519ddc03b288fc84b78f40dfe12'
SUPPORTED_STAGE_VALIDATORS = {
    HISTORICAL_VALIDATOR,
    'af052d0d7e08432e78d0c1b61bcc39e39384553247458e7ba992c3613c13ba28',
}
STAT_FIELDS = ('st_dev','st_ino','st_mode','st_size','st_mtime_ns')

def exact_absolute(raw):
    need(isinstance(raw,str) and '\\' not in raw and '\0' not in raw,'Invalid absolute path')
    p=Path(raw)
    need(p.is_absolute() and str(p)==raw and '..' not in p.parts and '.' not in raw.split('/'),
         'Noncanonical absolute path: '+raw)
    need(p.resolve(strict=False)==p,'Symlinked or aliased absolute path: '+raw)
    return p

def stable_stat(path):
    s=regular(path).stat()
    return {k:getattr(s,k) for k in STAT_FIELDS}

class Relocations:
    """Read-only exact mappings; never search another project or repair a cache."""
    def __init__(self, paths=(), target_project=None):
        self.entries={}; self.used=set(); self.receipts=[]
        need(bool(paths)==(target_project is not None),
             'Relocation receipts and explicit target project must be supplied together')
        if not paths:return
        target=exact_absolute(str(target_project))
        need(target.is_dir() and not target.is_symlink(),'Missing relocation target project')
        targets=set()
        for raw in paths:
            path=exact_absolute(str(raw)); data=read_json(regular(path))
            need(data.get('kind')=='EXPLICIT_VALIDATED_DELTA_ARTIFACT_RELOCATION_V1','Wrong relocation receipt kind')
            need(data.get('run_id')==RUN and data.get('workflow_head')==HEAD and
                 data.get('public_source_commit')==PUBLIC,'Relocation provenance differs')
            need(data.get('completed') is True and data.get('traces_modified') is False,
                 'Incomplete relocation or modified traces')
            need(data.get('target_project')==str(target),'Relocation target project differs')
            stage=data.get('source_stage_report',{})
            report_path=exact_absolute(stage.get('path'))
            check_file(report_path,stage.get('sha256'))
            report=read_json(report_path)
            need(report.get('status')=='STAGED_VALIDATED_PENDING_OWNER_LAKE' and
                 report.get('run_id')==RUN and report.get('workflow_head')==HEAD and
                 report.get('public_source_commit')==PUBLIC,'Relocation source stage is not qualified')
            need(report.get('validator_sha256') in SUPPORTED_STAGE_VALIDATORS|{sha(__file__)},
                 'Relocation source stage validator is not an explicitly supported version')
            rows=data.get('entries'); need(isinstance(rows,list) and rows,'Empty/invalid relocation receipt')
            summary={'path':str(path),'sha256':sha(path),'source_stage_report':stage,
                     'target_project':str(target),'entries':len(rows)}
            self.receipts.append(summary)
            checked_sources=set()
            for row in rows:
                n=row.get('module'); need(isinstance(n,str) and MOD.fullmatch(n),'Invalid relocated module')
                member=row.get('artifact_path'); need(member in expected_artifacts(n),'Relocation is not an original compiler artifact')
                record=report.get('module_records',{}).get(n,{})
                need(record.get('kind')=='delta','Only validated delta artifacts may relocate')
                need(n in report.get('ready_delta_modules',[]),'Relocated module was not ready')
                original=next((a for a in record['record']['artifacts'] if a['path']==member),None)
                need(original is not None and row.get('sha256')==original['sha256'] and
                     row.get('bytes')==original['bytes'],'Relocation original artifact identity differs')
                source=exact_absolute(row.get('source_path')); destination=exact_absolute(row.get('target_path'))
                need(source==exact_absolute(record['staged_root'])/member,'Relocation source is not the original staged artifact')
                need(destination==target/member,'Relocation target is not the exact original relative path')
                need(str(source) not in self.entries and str(destination) not in targets,'Duplicate relocation source or target')
                before=row.get('source_stat_before',{}); after=row.get('target_stat_after',{})
                need(all(type(before.get(k)) is int and type(after.get(k)) is int for k in STAT_FIELDS),
                     'Incomplete relocation stat identity')
                need(all(before[k]==after[k] for k in STAT_FIELDS),
                     'Relocation was not an identity-preserving same-filesystem move')
                need(before['st_size']==row['bytes'] and before['st_mtime_ns']==row.get('mtime_ns') and
                     stat.S_ISREG(before['st_mode']),'Relocation size/type/timestamp differs')
                need(not source.exists() and not source.is_symlink(),'Completed relocation source still exists')
                self._check_target(destination,row,after)
                if n not in checked_sources:
                    target_source=exact_absolute(str(target/Path(*n.split('.')).with_suffix('.lean')))
                    check_file(target_source,record['record']['source_sha256'])
                    need(git_blob(target_source.read_bytes())==record['record']['public_git_blob'],
                         'Target project public source Git blob differs')
                    checked_sources.add(n)
                item=dict(row,receipt=summary,expected_target_stat={k:after[k] for k in STAT_FIELDS})
                self.entries[str(source)]=item; targets.add(str(destination))

    @staticmethod
    def _check_target(path,row,expected_stat):
        before=stable_stat(path)
        need(all(before[k]==expected_stat[k] for k in STAT_FIELDS),'Relocated target stat identity changed: '+str(path))
        check_file(path,row['sha256'],row['bytes'])
        need(stable_stat(path)==before,'Relocated target changed during validation: '+str(path))

    def members(self,payload):
        root=exact_absolute(str(payload)); result={}
        for original,row in self.entries.items():
            p=Path(original)
            if root in p.parents:
                member=str(p.relative_to(root)); need(member==row['artifact_path'],'Relocation payload relative path differs')
                result[member]=row
        return result

    def resolve(self,path,expected):
        path=exact_absolute(str(path)); key=str(path); row=self.entries.get(key)
        if path.exists() or path.is_symlink():
            need(row is None,'Relocation ambiguously keeps both original and target')
            check_file(path,expected['sha256'],expected['bytes'])
            need(path.stat().st_mtime_ns==expected['mtime_ns'],'Prior staged timestamp changed: '+key)
            return path
        need(row is not None,'Missing staged artifact without an explicit relocation: '+key)
        need(all(row[k]==expected[k] for k in ('sha256','bytes','mtime_ns')),
             'Relocation differs from original archive member: '+key)
        target=exact_absolute(row['target_path']); self._check_target(target,row,row['expected_target_stat'])
        self.used.add(key); return target

    def finish(self):
        need(self.used==set(self.entries),'Relocation receipt contains unused/out-of-scope mappings')

class ArchiveSources:
    """Completed, explicit retirement of redundant compressed archive copies.

    Only the original authenticated ZIP/member can replace the compressed copy.
    This class never deletes a file and never substitutes a tar payload member.
    """
    def __init__(self, paths=()):
        self.entries={};self.used=set();self.receipts=[]
        for raw in paths:
            path=exact_absolute(str(raw));data=read_json(regular(path))
            need(data.get('kind')=='EXPLICIT_VALIDATED_DELTA_ARCHIVE_ZIP_SOURCE_V1','Wrong ZIP-source receipt kind')
            need(data.get('run_id')==RUN and data.get('workflow_head')==HEAD and
                 data.get('public_source_commit')==PUBLIC,'ZIP-source receipt provenance differs')
            need(data.get('completed') is True and data.get('originals_removed') is True and
                 data.get('payloads_modified') is False,'Incomplete archive retirement or modified payloads')
            stage=data.get('source_stage_report',{});rp=exact_absolute(stage.get('path'));check_file(rp,stage.get('sha256'))
            report=read_json(rp)
            need(report.get('status')=='STAGED_VALIDATED_PENDING_OWNER_LAKE' and report.get('run_id')==RUN and
                 report.get('workflow_head')==HEAD and report.get('public_source_commit')==PUBLIC,
                 'ZIP-source receipt has an unqualified original stage')
            need(report.get('validator_sha256') in SUPPORTED_STAGE_VALIDATORS|{sha(__file__)},
                 'ZIP-source stage validator is not an explicitly supported version')
            rows=data.get('entries');need(isinstance(rows,list) and rows,'Empty ZIP-source receipt')
            summary={'path':str(path),'sha256':sha(path),'source_stage_report':stage,'entries':len(rows)}
            self.receipts.append(summary)
            for row in rows:
                source=exact_absolute(row.get('source_path'));zip_path=exact_absolute(row.get('artifact_zip'))
                meta_path=exact_absolute(row.get('artifact_metadata'))
                matches=[x for x in report['inputs'] if source==exact_absolute(x['checkpoint_root'])/'public-common-delta.tar.zst']
                need(len(matches)==1,'Retired archive is not an exact original checkpoint copy');old=matches[0]
                need(str(zip_path)==old['artifact_zip'] and str(meta_path)==old['artifact_metadata'],
                     'ZIP source or metadata differs from original checkpoint')
                need(row.get('zip_member')=='public-common-delta.tar.zst','Wrong ZIP member source')
                need(row.get('artifact_zip_sha256')==old['artifact_zip_sha256'] and
                     row.get('artifact_metadata_sha256')==old['artifact_metadata_sha256'] and
                     row.get('sha256')==old['delta_archive_sha256'],'ZIP-source original digest differs')
                check_file(meta_path,row['artifact_metadata_sha256']);meta=read_json(meta_path)
                need(meta['workflow_run']['id']==RUN and meta['workflow_run']['head_sha']==HEAD and
                     meta['digest']=='sha256:'+row['artifact_zip_sha256'],'ZIP-source authenticated metadata differs')
                check_file(zip_path,row['artifact_zip_sha256'],meta['size_in_bytes'])
                manifest=read_json(source.parent/'manifest.json')
                need(row.get('bytes')==manifest['archive_bytes'] and row['sha256']==manifest['archive_sha256'],
                     'Retired archive does not match original external manifest')
                before=row.get('source_stat_before',{})
                need(all(type(before.get(k)) is int for k in STAT_FIELDS) and stat.S_ISREG(before['st_mode']) and
                     before['st_size']==row['bytes'] and before['st_mtime_ns']==row.get('mtime_ns'),
                     'Retired archive stat record is incomplete or inconsistent')
                need(not source.exists() and not source.is_symlink(),'Completed retired archive still exists')
                need(str(source) not in self.entries,'Duplicate retired archive source')
                self.entries[str(source)]=dict(row,receipt=summary)

    def resolve_missing(self,source,zip_path,metadata_path,inner,prior_storage=None):
        source=exact_absolute(str(source));key=str(source);row=self.entries.get(key)
        if row is not None:
            need(row['artifact_zip']==str(zip_path) and row['artifact_metadata']==str(metadata_path) and
                 row['sha256']==inner['sha256'] and row['bytes']==inner['bytes'],
                 'Retired archive mapping differs from exact authenticated ZIP member')
            self.used.add(key)
            return {'kind':'zip-member','local_copy':'retired-by-receipt','artifact_zip':str(zip_path),
                    'zip_member':'public-common-delta.tar.zst',**inner,'receipt':row['receipt']}
        need(isinstance(prior_storage,dict) and prior_storage.get('kind')=='zip-member' and
             prior_storage.get('local_copy')=='never-created' and prior_storage.get('artifact_zip')==str(zip_path) and
             prior_storage.get('zip_member')=='public-common-delta.tar.zst' and
             all(prior_storage.get(k)==inner[k] for k in ('sha256','bytes')),
             'Missing extracted archive without explicit retirement receipt or original ZIP-only staging record')
        return dict(prior_storage)

    def finish(self):
        need(self.used==set(self.entries),'ZIP-source receipt contains unused/out-of-scope mappings')

def safe_name(raw):
    need(isinstance(raw,str) and raw and '\\' not in raw and '\0' not in raw, 'Invalid archive name')
    p=PurePosixPath(raw)
    need(not p.is_absolute() and '..' not in p.parts and '.' not in raw.split('/') and str(p)==raw,
         f'Unsafe/noncanonical archive path: {raw}')
    need(all(re.fullmatch(r'[A-Za-z0-9_.+-]+', part) for part in p.parts), f'Unexpected path characters: {raw}')
    return p
def stream_copy(src, dst=None):
    h=hashlib.sha256(); n=0
    for b in iter(lambda:src.read(1024*1024),b''):
        h.update(b); n+=len(b)
        if dst is not None: dst.write(b)
    return n,h.hexdigest()
def guarded_write(stream, path, size, budget):
    need(size>=0 and size<=budget['member_max'], f'Member size limit: {path}')
    budget['total']+=size
    need(budget['total']<=budget['max'], 'Uncompressed staging budget exceeded')
    need(shutil.disk_usage(path.parent).free>=size+512*1024**2, 'Disk floor would be crossed')
    with path.open('xb') as f: n,h=stream_copy(stream,f)
    need(n==size, f'Truncated member: {path}')
    return {'bytes':n,'sha256':h}

def tar_index(archive, destination=None, max_bytes=4*1024**3, source_stream=None):
    """Original member bytes and tar timestamps, no extractall or links."""
    index={}; special={}; total=0
    budget={'total':0,'max':max_bytes,'member_max':512*1024**2}
    source=contextlib.nullcontext(source_stream) if source_stream is not None else regular(archive).open('rb')
    with source as raw:
      with zstandard.ZstdDecompressor().stream_reader(raw) as z:
       with tarfile.open(fileobj=z,mode='r|') as tar:
        for item in tar:
            name=str(safe_name(item.name)); need(item.isfile() and not item.issparse(), f'Nonregular tar member: {name}')
            need(name not in index, f'Duplicate tar member: {name}')
            total+=item.size; need(total<=max_bytes and item.size<=512*1024**2, 'Tar size budget exceeded')
            source=tar.extractfile(item); need(source is not None, name)
            if destination is not None:
                path=destination/name; path.parent.mkdir(parents=True,exist_ok=True)
                record=guarded_write(source,path,item.size,budget)
                ns=int(Decimal(item.pax_headers.get('mtime',str(item.mtime)))*10**9)
                os.utime(path,ns=(ns,ns)); record['mtime_ns']=ns
            elif name=='MANIFEST.json' or name.endswith('.trace') or name.endswith('.hash'):
                need(item.size<=16*1024**2, 'Oversized metadata member')
                data=source.read(); need(len(data)==item.size,name)
                record={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}; special[name]=data
            else:
                n,h=stream_copy(source); need(n==item.size,name); record={'bytes':n,'sha256':h}
            record['mtime_ns']=int(Decimal(item.pax_headers.get('mtime',str(item.mtime)))*10**9)
            index[name]=record
    return index,special

def zip_tar_index(zip_path, expected, destination=None, max_bytes=4*1024**3):
    """Same parser/member checks, using one exact already-authenticated ZIP member."""
    before=stable_stat(exact_absolute(str(zip_path)))
    with zipfile.ZipFile(zip_path) as z:
        item=z.getinfo('public-common-delta.tar.zst')
        need(item.file_size==expected['bytes'],'ZIP inner compressed size differs')
        with z.open(item) as stream:n,h=stream_copy(stream)
        need(n==expected['bytes'] and h==expected['sha256'],'ZIP inner compressed hash differs')
        with z.open(item) as stream:result=tar_index(None,destination,max_bytes,source_stream=stream)
    need(stable_stat(zip_path)==before,'Original ZIP changed during inner streaming')
    return result

def expected_artifacts(module):
    rel=module.replace('.','/')
    return [f'.lake/build/lib/lean/{rel}{x}' for x in ['.olean','.olean.hash','.ilean','.ilean.hash','.trace']]+[
        f'.lake/build/ir/{rel}{x}' for x in ['.c','.c.hash']]

def check_trace(module, index, get_bytes):
    rel=module.replace('.','/'); lib=f'.lake/build/lib/lean/{rel}'; ir=f'.lake/build/ir/{rel}'
    trace=js(get_bytes(lib+'.trace'))
    need(trace.get('synthetic') is False, f'Synthetic/missing trace flag: {module}')
    need(trace.get('schemaVersion')=='2025-09-10', f'Unexpected trace schema: {module}')
    for extension,base,key in [('olean',lib,'o'),('ilean',lib,'i'),('c',ir,'c')]:
        side=get_bytes(base+'.'+extension+'.hash').decode('ascii').strip()
        need(re.fullmatch('[0-9a-f]{16}',side), f'Invalid Lake hash sidecar: {module}/{extension}')
        expected=[side+'.olean'] if key=='o' else side+'.'+extension
        need(trace['outputs'][key]==expected, f'Trace/sidecar disagreement: {module}/{extension}')
    need(trace['outputs'].get('m') is False, f'Unexpected module artifacts: {module}')
    inputs=trace.get('inputs'); need(isinstance(inputs,list), f'Missing trace inputs: {module}')
    labels=[x[0] for x in inputs if isinstance(x,list) and len(x)==2]
    need('Lean 4.33.1, commit '+TOOLCHAIN in labels, f'Trace toolchain mismatch: {module}')
    need('Module.name: '+module in labels, f'Trace module mismatch: {module}')
    need(any(isinstance(x,str) and x.endswith('/'+rel+'.lean') for x in labels), f'Trace source missing: {module}')
    need('isModule: false' in labels, f'Trace module mode differs: {module}')
    need('-DautoImplicit=false' in json.dumps(inputs), f'Trusted option absent: {module}')
    need(not any(x.get('level')=='error' for x in trace.get('log',[])), f'Error in trace: {module}')
    need(re.fullmatch('[0-9a-f]{16}',trace.get('depHash','')), f'Missing dependency trace hash: {module}')

def check_record(row, closure, index, get_bytes, seed=False):
    n=row['module']; need(MOD.fullmatch(n) and n in closure, f'Out-of-scope module: {n}')
    public=closure[n]; source='source/'+public['path']
    need(row['source_sha256']==public['sha256'], f'Source pin mismatch: {n}')
    blobkey='public_source_git_blob' if seed else 'public_git_blob'
    need(row[blobkey]==public['git_blob'], f'Git source blob mismatch: {n}')
    need(index.get(source,{}).get('sha256')==public['sha256'] and index[source]['bytes']==public['bytes'], f'Archived source mismatch: {n}')
    need([x['module'] for x in row['imports']]==public['imports'], f'Direct import list mismatch: {n}')
    need(all(HEX64.fullmatch(x['sha256']) for x in row['imports']), f'Invalid import digest: {n}')
    arts=row['artifacts']; need([x['path'] for x in arts]==expected_artifacts(n), f'Artifact path set mismatch: {n}')
    for a in arts:
        safe_name(a['path']); actual=index.get(a['path'],{})
        need(actual.get('bytes')==a['bytes'] and actual.get('sha256')==a['sha256'], f'Artifact bytes differ: {n}/{a["path"]}')
    check_trace(n,index,get_bytes)

def successful_receipt(receipt, log_bytes, target=None, seed_modules=None):
    need('stopped_by' in receipt and receipt.get('exit_code')==0 and receipt['stopped_by'] is None, 'Build did not complete successfully')
    need(receipt['log_sha256']==hashlib.sha256(log_bytes).hexdigest(), 'Build-log hash mismatch')
    command=receipt['command']; need(isinstance(command,list) and command[:2]==['taskset','-c'], 'Unexpected build wrapper')
    need(str(command[2]).isdigit() and Path(command[3]).name=='lake', 'Unexpected build executable')
    if target is not None: need(command[4:]==['build',target], 'Build receipt target differs')
    if seed_modules is not None: need(command[4:]==['--rehash','--no-build','build']+seed_modules, 'Seed validation command differs')
    need(0<=receipt.get('max_Lean_workers',99)<=1 and receipt.get('elapsed_seconds',-1)>=0, 'Invalid worker/elapsed receipt')
    text=log_bytes.decode('utf-8'); need(not re.search(r'(?m)^error:|\bdeclaration uses .sorry.',text), 'Build log records an error/sorry')

def unpack_checkpoint(zip_path, metadata_path, output, max_bytes, reuse=False, external_modules=(),
                      archive_sources=None, prior_storage=None, stream_inner=False):
    archive_sources=archive_sources or ArchiveSources()
    meta=read_json(regular(metadata_path)); need(meta.get('expired') is False, 'Artifact is expired or lacks expiry status')
    wr=meta.get('workflow_run',{}); need(wr.get('id')==RUN and wr.get('head_sha')==HEAD, 'Wrong Actions run/workflow commit')
    need(re.fullmatch(r'public809-common-(?:[0-9]{2}|final)-'+str(RUN)+r'-1',meta.get('name','')), 'Wrong artifact name/attempt')
    digest=meta.get('digest',''); need(digest.startswith('sha256:') and HEX64.fullmatch(digest[7:]), 'Authenticated artifact SHA256 is required')
    check_file(zip_path,digest[7:],meta['size_in_bytes'])
    if reuse:need(output.is_dir() and not output.is_symlink(),'Missing prior checkpoint directory')
    else:output.mkdir(parents=True,exist_ok=False)
    seen=set(); omitted=set(); storage=None
    budget={'total':0,'max':max_bytes,'member_max':max_bytes}
    with zipfile.ZipFile(zip_path) as z:
      for item in z.infolist():
        if item.is_dir():
            safe_name(item.filename.rstrip('/')); continue
        name=str(safe_name(item.filename)); need(name not in seen, f'Duplicate ZIP member: {name}'); seen.add(name)
        mode=(item.external_attr>>16)&0xffff
        need(not stat.S_ISLNK(mode) and (stat.S_IFMT(mode) in [0,stat.S_IFREG]), f'Nonregular ZIP member: {name}')
        need(not item.flag_bits&1, 'Encrypted ZIP member')
        path=output/name
        is_inner=name=='public-common-delta.tar.zst'
        missing_inner=reuse and is_inner and not path.exists() and not path.is_symlink()
        if is_inner and (stream_inner or missing_inner):
            budget['total']+=item.file_size;need(budget['total']<=max_bytes,'ZIP size budget exceeded')
            with z.open(item) as stream:n,h=stream_copy(stream)
            need(n==item.file_size,'Truncated ZIP inner member');inner={'bytes':n,'sha256':h}
            if reuse:
                if missing_inner:
                    storage=archive_sources.resolve_missing(path,zip_path,metadata_path,inner,prior_storage)
                    omitted.add(name)
                else:
                    need(str(path) not in archive_sources.entries,'Retirement receipt ambiguously keeps its compressed source')
                    check_file(path,h,n)
                    storage={'kind':'zip-member','local_copy':'preserved-validated-file',
                             'artifact_zip':str(zip_path),'zip_member':name,**inner}
            else:
                omitted.add(name)
                storage={'kind':'zip-member','local_copy':'never-created',
                         'artifact_zip':str(zip_path),'zip_member':name,**inner}
            continue
        if reuse:
            budget['total']+=item.file_size;need(budget['total']<=max_bytes,'ZIP size budget exceeded')
            with z.open(item) as stream:n,h=stream_copy(stream)
            need(n==item.file_size,'Truncated ZIP member');check_file(path,h,n)
        else:
            path.parent.mkdir(parents=True,exist_ok=True)
            with z.open(item) as stream: member=guarded_write(stream,path,item.file_size,budget)
            n,h=member['bytes'],member['sha256']
        if is_inner:storage={'kind':'local-file','path':str(path),'bytes':n,'sha256':h}
    allowed={'manifest.json','public-common-delta.tar.zst','LICENSE','THIRD_PARTY_NOTICES.md','PREBUILD-PLAN.md',
      'state.json','seed-normal-lake-validation.json','seed-normal-lake-validation.log','r43-terminal-observation.json',
      'r43-status-read-receipt.json','external-objects-before.json','external-objects-after.json','external-preparation.json',
      'public-source-policy.json','public-source-policy.log','seed-chunk-verification.json',
      'final-normal-lake-target.json','final-normal-lake-target.log'}
    allowed.update('external-build-'+n+'.'+ext for n in external_modules for ext in ['json','log'])
    need(seen<=allowed,'Unexpected outer checkpoint members: '+str(sorted(seen-allowed)))
    actual={str(p.relative_to(output)) for p in output.rglob('*') if p.is_file() or p.is_symlink()}
    need(actual==seen-omitted,'Prior checkpoint files changed without an explicit ZIP source')
    need((output/'manifest.json').is_file(), 'Expected checkpoint root manifest.json is absent')
    need(storage is not None,'Expected compressed inner archive is absent from ZIP')
    return meta,storage

def local_environment(package, public_source, project, toolchain):
    for name,h in PINS.items(): check_file(package/name,h)
    c=read_json(package/'CLOSURE-809.json'); m=c['source_modules']; seed=read_json(package/'SEED-MANIFEST.json')
    trusted=read_json(package/'TRUSTED-MANIFEST.json')
    need(c['base_commit']==PUBLIC and len(m)==774 and trusted['trusted_commit']==TRUSTED,'Package scope differs')
    need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=project,text=True).strip()==TRUSTED,'Trusted checkout HEAD differs')
    check_file(toolchain/'bin/lean',LEAN); check_file(toolchain/'bin/lake',LAKE)
    for row in trusted['files']: check_file(project/row['path'],row['sha256'],row['bytes'])
    need(read_json(project/'lake-manifest.json')==trusted['dependencies']==seed['dependency_pins'],'Dependency manifest differs')
    deps=[]
    for dep in trusted['dependencies']['packages']:
        need(dep['type']=='git','Unexpected dependency type')
        name=dep['name']; folder='riscv-zkvm' if name=='«riscv-zkvm»' else name
        need(re.fullmatch(r'[A-Za-z0-9_+-]+',folder),'Invalid dependency directory')
        where=project/'.lake/packages'/folder
        head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=where,text=True).strip()
        need(head==dep['rev'],f'Dependency revision differs: {dep["name"]}')
        subprocess.run(['git','diff','--exit-code','HEAD'],cwd=where,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        deps.append({'name':dep['name'],'revision':head})
    for n,row in m.items():
        need(MOD.fullmatch(n) and row['path']==n.replace('.','/')+'.lean','Invalid source mapping')
        p=regular(public_source/row['path']); data=p.read_bytes()
        need(len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256'] and git_blob(data)==row['git_blob'],f'Local exact-public source differs: {n}')
    roots=[project/'.lake/build/lib/lean']+[p/'.lake/build/lib/lean' for p in sorted((project/'.lake/packages').iterdir()) if p.is_dir()]+[toolchain/'lib/lean']
    external={}
    for row in read_json(package/'EXTERNAL-IMPORTS.json'):
        suffix=Path(*row['module'].split('.')).with_suffix('.olean'); found=next((r/suffix for r in roots if (r/suffix).is_file()),None)
        actual=sha(found) if found is not None else None
        external[row['module']]={'expected':row['sha256'],'actual':actual,'path':str(found) if found else None,'compatible':actual==row['sha256']}
    need(set(external)==set(c['direct_external_imports']), 'External import scope differs')
    return c,seed,trusted,external,deps

def validate_seed(package, c, seed):
    archive=package/'public809-topP-seed150.tar.zst'; check_file(archive,SEED,61018803)
    idx,small=tar_index(archive); need(js(small['MANIFEST.json'])==seed,'Embedded seed manifest differs')
    need(seed['compiler']=={'lean_sha256':LEAN,'lake_sha256':LAKE,'commit':TOOLCHAIN},'Seed toolchain differs')
    expected={x['path']:x for x in seed['members']}; need(len(expected)==len(seed['members']),'Duplicate seed manifest member')
    need(set(idx)==set(expected)|{'MANIFEST.json'},'Seed member set differs')
    for name,row in expected.items(): need(idx[name]['sha256']==row['sha256'] and idx[name]['bytes']==row['bytes'],f'Seed member mismatch: {name}')
    need(len(seed['modules'])==150 and not seed['traces_modified'] and not seed['private_engine_included'],'Invalid seed status')
    for row in seed['modules']: check_record(row,c['source_modules'],idx,lambda name:small[name],seed=True)
    return {x['module']:{'record':x,'kind':'seed','archive':str(archive),'archive_sha256':SEED} for x in seed['modules']}

def validate_external_rows(rows, expected, after=False):
    need(isinstance(rows,list) and [r['module'] for r in rows]==sorted(expected), 'External inventory module scope/order differs')
    for row in rows:
        n=row['module']; digest=expected[n]
        need(row['expected_sha256']==digest, 'External inventory expected hash differs: '+n)
        if row['status']=='missing' and not after:
            need(row['actual_sha256'] is None and row['path'] is None, 'Missing external inventory has an artifact: '+n)
        else:
            need(row['status']=='match' and row['actual_sha256']==digest, 'External inventory mismatch: '+n)
            need(isinstance(row['path'],str) and Path(row['path']).is_absolute(), 'External object path absent: '+n)

def validate_external_preparation(checkpoint, expected):
    before=read_json(checkpoint/'external-objects-before.json')
    after=read_json(checkpoint/'external-objects-after.json')
    validate_external_rows(before,expected,after=False)
    validate_external_rows(after,expected,after=True)
    missing=[x['module'] for x in before if x['status']=='missing']
    prep=read_json(checkpoint/'external-preparation.json')
    need(prep['required_modules']==len(expected) and prep['normal_build_targets']==missing, 'External preparation target scope differs')
    need(prep['all_expected_olean_hashes_match'] is True and prep['traces_rewritten'] is False, 'External preparation status invalid')
    need(prep['before_sha256']==sha(checkpoint/'external-objects-before.json') and
         prep['after_sha256']==sha(checkpoint/'external-objects-after.json'), 'External inventory receipt hashes differ')
    exact={'external-objects-before.json','external-objects-after.json','external-preparation.json'}
    for module in missing:
        stem='external-build-'+module
        receipt=read_json(checkpoint/(stem+'.json')); log=(checkpoint/(stem+'.log')).read_bytes()
        successful_receipt(receipt,log,target=module)
        need(receipt['module']==module and receipt['expected_olean_sha256']==expected[module], 'External build identity differs')
        need(receipt['scope']=='Pinned external prerequisite only; no candidate build target', 'External build scope differs')
        need(receipt['log']==stem+'.log', 'External receipt log name differs')
        exact.update(stem+'.'+ext for ext in ['json','log'])
    actual={p.name for p in checkpoint.iterdir() if p.name.startswith('external-')}
    need(actual==exact, 'Unexpected/missing external preparation evidence: '+str(sorted(actual^exact)))
    return {'required_modules':len(expected),'normally_built_modules':missing,
            'all_expected_olean_hashes_match':True,'traces_rewritten':False}

def validate_delta(checkpoint, payload, c, seed, max_bytes, reuse=False, external_expected=None,
                   relocations=None, archive_storage=None):
    relocations=relocations or Relocations()
    ext=read_json(checkpoint/'manifest.json'); archive=checkpoint/'public-common-delta.tar.zst'
    need(ext['kind']=='GENUINE_NORMAL_LAKE_PUBLIC_COMPONENT_DELTA_NOT_CERTIFICATE','Wrong delta kind')
    need(ext['public_source_commit']==PUBLIC and ext['trusted_commit']==TRUSTED and ext['seed_archive_sha256']==SEED,'Delta contract/source/seed pin differs')
    need(ext['compiler']=={'lean_sha256':LEAN,'lake_sha256':LAKE},'Delta compiler differs')
    need(ext['source_manifest_sha256']==PINS['CLOSURE-809.json'],'Delta source manifest differs')
    need(ext['traces_modified'] is False and ext['private_engine_included'] is False and ext['mode']=='full624','Invalid delta scope')
    state=ext['state']; seeds=[x['module'] for x in seed['modules']]
    need(read_json(checkpoint/'state.json')==state,'Copied checkpoint state differs from embedded state')
    targets=[x for x in c['topological_order'] if x not in set(seeds)]
    need(len(targets)==624 and state['seed_modules']==seeds and state['targets']==targets,'Delta partition differs')
    need(state['public_source_commit']==PUBLIC and state['trusted_commit']==TRUSTED and state['mode']=='full624'
      and state['seed_archive_sha256']==SEED and state['source_manifest_sha256']==PINS['CLOSURE-809.json'],'State pins differ')
    need(state.get('full_certificate') is False and state.get('official_verification') is False and state.get('seed_normal_lake_validated') is True,'Invalid qualification claims')
    need(state['completed']==targets[:len(state['completed'])],'Completed modules are not the expected topological prefix')
    need(ext['complete_target_built']==(len(state['completed'])==len(targets)),'Complete-target marker differs from actual completed list')
    need(len(state['exported'])==len(set(state['exported'])) and set(state['exported'])<=set(state['completed']),'Invalid exported history')
    fresh=[x for x in state['completed'] if x not in state['exported']]
    need([r['module'] for r in ext['modules']]==fresh and all(x in targets for x in fresh),'Delta module list differs from state')
    need(bool(fresh),'Empty checkpoint: no delta artifact to stage')
    if archive_storage is None:archive_storage={'kind':'local-file','path':str(archive),
      'sha256':ext['archive_sha256'],'bytes':ext['archive_bytes']}
    need(archive_storage.get('sha256')==ext['archive_sha256'] and
         archive_storage.get('bytes')==ext['archive_bytes'],'Selected inner archive identity differs')
    if archive_storage.get('kind')=='local-file':
        need(archive_storage.get('path')==str(archive),'Unexpected local archive source path')
        check_file(archive,ext['archive_sha256'],ext['archive_bytes'])
        index_archive=lambda destination:tar_index(archive,destination,max_bytes)
    else:
        need(archive_storage.get('kind')=='zip-member' and
             archive_storage.get('zip_member')=='public-common-delta.tar.zst','Unsupported inner archive source')
        zip_path=exact_absolute(archive_storage['artifact_zip'])
        index_archive=lambda destination:zip_tar_index(zip_path,archive_storage,destination,max_bytes)
    if reuse:
        need(payload.is_dir() and not payload.is_symlink(),'Missing prior payload directory')
        idx,_=index_archive(None)
        actual={str(p.relative_to(payload)) for p in payload.rglob('*') if p.is_file() or p.is_symlink()}
        moved=relocations.members(payload)
        need(set(moved)<=set(idx),'Relocated artifact is absent from the original archive')
        need(actual==set(idx)-set(moved),'Prior staged payload member set changed without exact relocation evidence')
        locations={name:relocations.resolve(payload/name,item) for name,item in idx.items()}
    else:
        payload.mkdir(parents=True,exist_ok=False); idx,_=index_archive(payload)
        need(not relocations.members(payload),'New staging cannot contain relocation mappings')
        locations={name:payload/name for name in idx}
    embedded=read_json(payload/'MANIFEST.json'); clean=dict(ext); clean.pop('archive_sha256');clean.pop('archive_bytes')
    need(embedded==clean,'Embedded/external delta manifests differ')
    expected={'MANIFEST.json','LICENSE','THIRD_PARTY_NOTICES.md','PREBUILD-PLAN.md'}
    for name in ['LICENSE','THIRD_PARTY_NOTICES.md','PREBUILD-PLAN.md']:
        check_file(payload/name,PINS[name]); check_file(checkpoint/name,PINS[name])
    need(ext['attribution_plan_sha256']==PINS['PREBUILD-PLAN.md'],'Attribution pin differs')
    need(ext['redistribution_notices']==[{'path':n,'sha256':PINS[n]} for n in ['LICENSE','THIRD_PARTY_NOTICES.md']],'License manifest differs')
    result={}
    for row in ext['modules']:
        n=row['module']; check_record(row,c['source_modules'],idx,lambda name:locations[name].read_bytes())
        expected.add('source/'+c['source_modules'][n]['path']);expected.update(expected_artifacts(n))
        rname='evidence/build-'+n+'.json'; lname='evidence/build-'+n+'.log'; expected.update([rname,lname])
        receipt=read_json(payload/rname); successful_receipt(receipt,(payload/lname).read_bytes(),target=n)
        need(receipt['log']==Path(lname).name,'Receipt log name differs')
        result[n]={'record':row,'kind':'delta','staged_root':str(payload),'archive':str(archive),'archive_sha256':ext['archive_sha256'],
                   'receipt_path':str(payload/rname),'receipt_sha256':sha(payload/rname),'log_path':str(payload/lname),'log_sha256':sha(payload/lname),
                   'artifact_locations':{name:str(locations[name]) for name in expected_artifacts(n)},
                   'archive_storage':archive_storage}
    stop=state.get('stop_reason')
    if isinstance(stop,dict):
        failed=stop['module'];need(failed in targets and failed not in fresh,'Invalid failed-module evidence')
        expected.update('evidence/build-'+failed+'.'+x for x in ['json','log'] if 'evidence/build-'+failed+'.'+x in idx)
    need(set(idx)==expected,'Unexpected/missing delta archive members: '+str(sorted(set(idx)^expected)))
    sr=read_json(checkpoint/'seed-normal-lake-validation.json')
    successful_receipt(sr,(checkpoint/'seed-normal-lake-validation.log').read_bytes(),seed_modules=seeds)
    pr=read_json(checkpoint/'public-source-policy.json'); pl=(checkpoint/'public-source-policy.log').read_bytes()
    checker=next(x['sha256'] for x in read_json(Path(__file__).parent/'TRUSTED-MANIFEST.json')['files'] if x['path']=='verifier/check_submission.py')
    need(pr['exit_code']==0 and pr['public_source_commit']==PUBLIC and pr['checker_sha256']==checker and pr['log_sha256']==hashlib.sha256(pl).hexdigest(),'Source-policy receipt differs/failed')
    old=read_json(checkpoint/'r43-terminal-observation.json')
    status=read_json(checkpoint/'r43-status-read-receipt.json')
    retired_head='4bc43f08829af82402b110fe9a36d5bb163cc9e2'
    need(old['id']==status['run_id']==48669512933 and old['status']==status['status']=='completed', 'Prior overlapping run was not terminal')
    need(old['head_sha']==status['head_sha']==retired_head and old['repository']['full_name']=='syscoin/PVUGC', 'Retired run identity differs')
    need(status['observation_sha256']==sha(checkpoint/'r43-terminal-observation.json'), 'Retired run observation hash differs')
    need(status['compiler_started'] is False and status['credential_written'] is False, 'Retired metadata scope invalid')
    need(status['url']=='https://api.github.com/repos/syscoin/PVUGC/actions/runs/48669512933' and
         status['conclusion']==old['conclusion'], 'Retired run metadata receipt differs')
    need(isinstance(status['observed_epoch'],(int,float)) and 0<status['observed_epoch']<=state['started']+5,
         'Retired run observation time invalid')
    need(isinstance(external_expected,dict) and len(external_expected)==98 and
         not (set(external_expected)&set(c['source_modules'])), 'External preparation scope must be exact noncandidate98')
    validate_external_preparation(checkpoint,external_expected)
    return result,ext

def closure_readiness(order, source_modules, pool, external):
    ready={};blocked={}
    for n in order:
        if n not in pool:continue
        row=pool[n];problems=[]
        for dep in row['record']['imports']:
            d=dep['module'];expected=dep['sha256']
            if d in source_modules:
                if d not in pool:problems.append({'import':d,'reason':'missing seed/prior delta artifact'});continue
                actual=next(x['sha256'] for x in pool[d]['record']['artifacts'] if x['path'].endswith('.olean'))
                if actual!=expected:problems.append({'import':d,'reason':'import object SHA256 differs','expected':expected,'actual':actual})
                if d not in ready:problems.append({'import':d,'reason':'dependency closure blocked'})
            else:
                e=external.get(d)
                if e is None or e['expected']!=expected or not e['compatible']:
                    problems.append({'import':d,'reason':'external import missing/different','recorded':expected,'local':e})
        if problems:blocked[n]=problems
        else:ready[n]=row
    return ready,blocked

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--package',type=Path,default=Path(__file__).parent)
    ap.add_argument('--public-source',type=Path,required=True,help='Exact public809 submission directory')
    ap.add_argument('--trusted-project',type=Path,required=True)
    ap.add_argument('--toolchain',type=Path,required=True)
    ap.add_argument('--checkpoint',nargs=2,action='append',default=[],metavar=('ARTIFACT_ZIP','ARTIFACT_METADATA_JSON'))
    ap.add_argument('--prior-report',type=Path,action='append',default=[],help='Revalidate the exact original ZIP/metadata inputs from this report')
    ap.add_argument('--relocation-receipt',type=Path,action='append',default=[],help='Explicit completed artifact move receipt; never a search path')
    ap.add_argument('--relocation-target-project',type=Path,help='Exact compiler-owner target project named in every move receipt')
    ap.add_argument('--archive-source-receipt',type=Path,action='append',default=[],help='Explicit completed retirement of redundant compressed copies into original ZIP-member sources')
    ap.add_argument('--stream-inner-from-zip',action='store_true',help='Use the exact authenticated ZIP member; new stages do not create redundant compressed copies')
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--max-uncompressed-bytes',type=int,default=4*1024**3)
    ap.add_argument('--preflight-only',action='store_true')
    a=ap.parse_args(); package=a.package.resolve(); out=a.output.resolve()
    forbidden_roots=[a.trusted_project.resolve(),a.public_source.resolve(),a.toolchain.resolve()]
    if a.relocation_target_project is not None:forbidden_roots.append(a.relocation_target_project.resolve())
    for forbidden in forbidden_roots:
        need(out!=forbidden and forbidden not in out.parents,'Output overlaps a source/toolchain/active project')
    need('.lake' not in out.parts and not any((p/'lakefile.lean').exists() or (p/'lakefile.toml').exists() for p in out.parents),
      'Output must not be inside any Lean project or cache')
    need(not out.exists(),'Output must be a new isolated directory');out.mkdir(parents=True)
    report={'kind':'ISOLATED_PUBLIC809_DELTA_STAGE_NOT_CERTIFICATE','run_id':RUN,'workflow_head':HEAD,'public_source_commit':PUBLIC,
      'validator_sha256':sha(__file__),'adopted':False,'Lean_executed':False,'traces_modified':False,'full_certificate':False,
      'official_verification':False,'inputs':[],'status':'IN_PROGRESS'}
    try:
        c,seed,trusted,external,deps=local_environment(package,a.public_source.resolve(),a.trusted_project.resolve(),a.toolchain.resolve())
        relocations=Relocations([p.resolve() for p in a.relocation_receipt],
            a.relocation_target_project.resolve() if a.relocation_target_project is not None else None)
        report['relocation_receipts']=relocations.receipts
        archive_sources=ArchiveSources([p.resolve() for p in a.archive_source_receipt])
        report['archive_source_receipts']=archive_sources.receipts
        pool=validate_seed(package,c,seed); seed_names=set(pool)
        inputs=[{'artifact_zip':str(Path(z).resolve()),'artifact_metadata':str(Path(m).resolve())} for z,m in a.checkpoint]
        for prior in a.prior_report:
            p=read_json(prior);need(p['run_id']==RUN and p['workflow_head']==HEAD,'Prior report belongs to another run')
            need(p['status']=='STAGED_VALIDATED_PENDING_OWNER_LAKE','Prior report was not a successful stage')
            need(p.get('validator_sha256') in SUPPORTED_STAGE_VALIDATORS|{sha(__file__)},
                 'Prior stage validator is not an explicitly supported version')
            for x in p['inputs']:
                need(all(k in x for k in ['checkpoint_root','payload_root']),'Prior report lacks reusable stage paths')
                inputs.append(x)
        unique=[];seen=set()
        for item in inputs:
            key=(item['artifact_zip'],item['artifact_metadata'])
            if key not in seen:unique.append(item);seen.add(key)
        if a.preflight_only:need(not unique,'Preflight-only cannot take checkpoints')
        else:need(unique,'At least one downloaded checkpoint is required')
        for i,item in enumerate(unique):
            z=item['artifact_zip'];m=item['artifact_metadata'];reuse='checkpoint_root' in item
            dest=Path(item['checkpoint_root']) if reuse else out/'checkpoints'/f'{i:03d}'
            payload=Path(item['payload_root']) if reuse else out/'payloads'/f'{i:03d}'
            expected_external={n:r['expected'] for n,r in external.items()}
            meta,archive_storage=unpack_checkpoint(Path(z),Path(m),dest,a.max_uncompressed_bytes,reuse,
              external_modules=expected_external,archive_sources=archive_sources,
              prior_storage=item.get('archive_storage'),stream_inner=a.stream_inner_from_zip)
            rows,manifest=validate_delta(dest,payload,c,seed,a.max_uncompressed_bytes,reuse,
              external_expected=expected_external,relocations=relocations,archive_storage=archive_storage)
            report['inputs'].append({'artifact_zip':z,'artifact_metadata':m,'artifact_id':meta['id'],'artifact_name':meta['name'],
              'artifact_zip_sha256':sha(z),'artifact_metadata_sha256':sha(m),'delta_archive_sha256':manifest['archive_sha256'],'modules':len(rows),
              'checkpoint_root':str(dest),'payload_root':str(payload),'revalidated_without_recopy':reuse,
              'archive_storage':archive_storage,
              'checkpoint_stop_reason':manifest['state'].get('stop_reason'),
              'complete_public_target':manifest['complete_target_built'],'full_certificate':False})
            for n,row in rows.items():
                if n in pool:need(pool[n]['record']==row['record'],f'Conflicting repeated module: {n}')
                else:pool[n]=row
        relocations.finish()
        archive_sources.finish()
        ready,blocked=closure_readiness(c['topological_order'],c['source_modules'],pool,external)
        report.update(status='PREFLIGHT_VALIDATED' if a.preflight_only else 'STAGED_VALIDATED_PENDING_OWNER_LAKE',
          source_modules_checked=774,delta_scope=624,seed_modules=150,dependencies=deps,external_imports=external,
          ready_seed_modules=sorted(seed_names&set(ready)),blocked_seed_modules={n:v for n,v in blocked.items() if n in seed_names},
          ready_delta_modules=[n for n in c['topological_order'] if n in ready and n not in seed_names],
          blocked_delta_modules={n:v for n,v in blocked.items() if n not in seed_names},
          missing_delta_modules=[n for n in c['topological_order'] if n not in pool],
          module_records=pool,owner_requirements=['Recheck source/import/artifact hashes immediately before any adoption.',
            'Adopt only a coherent closure under the sole compiler lock; do not overwrite incompatible objects.',
            'Preserve original trace/sidecar bytes and timestamps; run normal pinned Lake --rehash --no-build validation.',
            'This cache stage is not a full Solution, axiom audit, official verification, or promotion.'])
        save(out/'STAGED-MANIFEST.json',report)
        print(json.dumps({'status':report['status'],'report':str(out/'STAGED-MANIFEST.json'),'ready_seed':len(report['ready_seed_modules']),
          'ready_delta':len(report['ready_delta_modules']),'blocked_delta':len(report['blocked_delta_modules']),'missing_delta':len(report['missing_delta_modules'])}))
    except Exception as error:
        report.update(status='REJECTED_NO_ADOPTION',error=type(error).__name__+': '+str(error));save(out/'STAGED-MANIFEST.json',report)
        print(json.dumps({'status':report['status'],'error':report['error'],'report':str(out/'STAGED-MANIFEST.json')}));raise

if __name__=='__main__':main()
